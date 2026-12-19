"""Credential scans that a site connector runs, and adoption of what they find.

An administrator gives one read-only monitoring account and the ranges to sweep.
The connector probes management ports inside those ranges and runs the same fixed
identity read as the wizard's connection test. Nothing is enrolled until an
administrator adopts a result. The account is kept encrypted only until the scan
expires or is discarded, and is never returned by the API.
"""

import json
import os
import re
import secrets
from ipaddress import IPv4Address, IPv4Network

from fastapi import HTTPException
from pydantic import BaseModel, Field, SecretStr, field_validator
from sqlalchemy.exc import IntegrityError

import db
import platforms
import remote_results
import tenancy
from db import now, run
from drivers import permitted

PLATFORMS = platforms.with_capability(platforms.SCAN)
MAX_HOSTS = 1024
SCAN_SECONDS = 900  # how long one connector may hold a running scan
KEEP_SECONDS = 86400  # how long results and the encrypted account stay adoptable
ATTEMPTS = 2


class Scan(BaseModel):
    site: str = Field(min_length=1, max_length=80)
    username: str = Field(min_length=1, max_length=100)
    password: SecretStr = Field(min_length=1, max_length=512)
    platforms: list[str] = Field(min_length=1, max_length=len(PLATFORMS))
    networks: str = Field(default="", max_length=400)

    @field_validator("platforms")
    @classmethod
    def known(cls, value):
        if not set(value) <= set(PLATFORMS):
            raise ValueError("Unknown platform")
        return sorted(set(value), key=PLATFORMS.index)


class Adopt(BaseModel):
    addresses: list[IPv4Address] = Field(min_length=1, max_length=256)


def ranges(text):
    try:
        nets = [IPv4Network(n.strip()) for n in text.split(",") if n.strip()]
    except ValueError:
        raise HTTPException(422, "Use IPv4 networks such as 192.0.2.0/24.") from None
    return nets


def inside(net, allowed):
    return any(net.subnet_of(a) for a in ranges(allowed)) if allowed else False


def expire(c):
    # Past their adoption window, scans lose the account and their results.
    run(c, "DELETE FROM discovery_scans WHERE expires<=:t", t=now())


def public(c, row):
    found = run(
        c,
        """SELECT f.address,f.platform,f.status,f.reason,f.hostname,f.model,f.serial,
        f.release,f.device,d.id AS managed FROM discovery_found f
        LEFT JOIN devices d ON d.tenant=:t AND d.address=f.address
        WHERE f.scan=:s ORDER BY f.address""",
        t=row.tenant,
        s=row.id,
    ).mappings()
    t = now()
    if row.finished:
        state = row.outcome
    elif row.queued:
        state = "queued"
    elif row.lease_until and row.lease_until > t:
        state = "running"
    else:
        state = "queued"
    items = []
    for f in found:
        item = dict(f)
        item["adopted"] = bool(item.pop("device"))
        item["managed"] = bool(item["managed"])
        items.append(item)
    items.sort(key=lambda f: IPv4Address(f["address"]))
    return {
        "id": row.id,
        "site": row.site,
        "actor": row.actor,
        "networks": row.networks,
        "platforms": row.platforms.split(","),
        "created": row.created,
        "expires": row.expires,
        "finished": row.finished,
        "state": state,
        "scanned": row.scanned,
        "found": items,
    }


def visible(user):
    return {"tenant": user["tenant"], "scope": user["scope"] or ""}


def create(user, data):
    tenancy.require_admin(user)
    if user["scope"] and user["scope"] != data.site:
        raise HTTPException(403, "Site outside your scope")
    with db.engine.begin() as c:
        expire(c)
        site = run(
            c,
            """SELECT s.networks,o.networks AS parent,
            EXISTS(SELECT 1 FROM remote_sites r WHERE r.tenant=s.tenant AND r.site=s.name) AS remote
            FROM sites s JOIN organizations o ON o.id=s.tenant
            WHERE s.tenant=:t AND s.name=:s""",
            t=user["tenant"],
            s=data.site,
        ).first()
        if not site:
            raise HTTPException(404, "Site unavailable")
        if not site.remote:
            raise HTTPException(
                409, "Pair a site connector first. Scans run on the site's connector."
            )
        nets = ranges(data.networks or site.networks or "")
        if not nets:
            raise HTTPException(422, "Assign management networks to this site first.")
        if sum(n.num_addresses for n in nets) > MAX_HOSTS:
            raise HTTPException(422, f"Scan at most {MAX_HOSTS} addresses at a time.")
        for net in nets:
            if not inside(net, site.networks) or (
                site.parent and not inside(net, site.parent)
            ):
                raise HTTPException(
                    422, "Scan only inside the site's assigned management networks."
                )
            if not permitted(str(net.network_address)) or not permitted(
                str(net.broadcast_address)
            ):
                raise HTTPException(
                    422,
                    tenancy.outside_message(
                        [str(net)], tenancy.ranges(os.getenv("MANAGEMENT_CIDRS", ""))
                    ),
                )
        if run(
            c,
            """SELECT 1 FROM discovery_scans WHERE tenant=:t AND site=:s AND finished IS NULL""",
            t=user["tenant"],
            s=data.site,
        ).first():
            raise HTTPException(409, "A scan is already running at this site.")
        uid = secrets.token_hex(12)
        t = now()
        account = [data.username, data.password.get_secret_value()]
        run(
            c,
            """INSERT INTO discovery_scans(id,tenant,site,actor,secret,networks,platforms,created,expires)
            VALUES(:i,:t,:s,:a,:k,:n,:p,:made,:e)""",
            i=uid,
            t=user["tenant"],
            s=data.site,
            a=user["name"],
            k=db.vault().encrypt(json.dumps(account).encode()).decode(),
            n=",".join(map(str, nets)),
            p=",".join(data.platforms),
            made=t,
            e=t + KEEP_SECONDS,
        )
        tenancy.audit(
            c, user, "start discovery scan", ",".join(map(str, nets)), data.site
        )
    return {"id": uid}


def listing(user, site):
    tenancy.require_admin(user)
    with db.engine.begin() as c:
        expire(c)
        rows = run(
            c,
            """SELECT * FROM discovery_scans WHERE tenant=:tenant AND (:scope='' OR site=:scope)
            AND (:site='' OR site=:site) ORDER BY created DESC,id LIMIT 10""",
            site=site,
            **visible(user),
        ).all()
        return [public(c, r) for r in rows]


def owned(c, user, uid):
    row = run(
        c,
        """SELECT * FROM discovery_scans WHERE id=:i AND tenant=:tenant
        AND (:scope='' OR site=:scope)""",
        i=uid,
        **visible(user),
    ).first()
    if not row:
        raise HTTPException(404, "Scan unavailable")
    return row


def discard(user, uid):
    tenancy.require_admin(user)
    with db.engine.begin() as c:
        row = owned(c, user, uid)
        run(c, "DELETE FROM discovery_scans WHERE id=:i", i=uid)
        tenancy.audit(c, user, "discard discovery scan", uid, row.site)
    return True


def device_name(found, taken):
    base = re.sub(r"[^\w.-]", "-", found.hostname or "")[:56].strip("-.")
    base = base or "switch-" + found.address.replace(".", "-")
    name, n = base, 2
    while name in taken:
        name, n = f"{base}-{n}", n + 1
    taken.add(name)
    return name


def adopt(user, uid, data):
    """Enroll chosen scan results with the scan's account, through the normal checks."""
    tenancy.require_admin(user)
    wanted = {str(a) for a in data.addresses}
    created, skipped = [], []
    with db.engine.begin() as c:
        expire(c)
        scan = owned(c, user, uid)
        if not scan.secret:
            raise HTTPException(409, "This scan has expired. Run it again.")
        taken = {
            r[0]
            for r in run(
                c, "SELECT name FROM devices WHERE tenant=:t", t=user["tenant"]
            )
        }
        rows = run(
            c,
            """SELECT * FROM discovery_found WHERE scan=:s ORDER BY address""",
            s=uid,
        ).all()
        for found in rows:
            if found.address not in wanted:
                continue
            wanted.discard(found.address)
            if found.device or found.status not in ("online", "partial"):
                skipped.append({"address": found.address, "reason": "Not adoptable"})
                continue
            try:
                with c.begin_nested():
                    pool = tenancy.enrollment_target(
                        c, user, scan.site, found.address, create_site=False
                    )
                    device = secrets.token_hex(12)
                    name = device_name(found, taken)
                    run(
                        c,
                        """INSERT INTO devices(id,name,address,site,secret,tenant,platform,collector)
                        VALUES(:i,:n,:a,:s,:k,:t,:p,:pool)""",
                        i=device,
                        n=name,
                        a=found.address,
                        s=scan.site,
                        k=scan.secret,
                        t=user["tenant"],
                        p=found.platform,
                        pool=pool,
                    )
                    run(
                        c,
                        "UPDATE discovery_found SET device=:d WHERE scan=:s AND address=:a",
                        d=device,
                        s=uid,
                        a=found.address,
                    )
                    tenancy.audit(c, user, "adopt", device, scan.site)
                created.append({"address": found.address, "id": device, "name": name})
            except HTTPException as error:
                skipped.append({"address": found.address, "reason": error.detail})
            except IntegrityError:
                skipped.append(
                    {"address": found.address, "reason": "Already registered"}
                )
        skipped += [
            {"address": a, "reason": "Not in this scan"} for a in sorted(wanted)
        ]
    return {"created": created, "skipped": skipped}


# Hub side. These run inside the hub's exchange transaction.


def claim(c, remote):
    t = now()
    row = run(
        c,
        """SELECT id,secret,networks,platforms,attempts FROM discovery_scans
        WHERE tenant=:tn AND site=:s AND finished IS NULL AND expires>:t AND secret IS NOT NULL
        AND (queued=1 OR lease_until<=:t) ORDER BY created,id LIMIT 1""",
        tn=remote["tenant"],
        s=remote["site"],
        t=t,
    ).first()
    if not row:
        return None
    if row.attempts >= ATTEMPTS:
        # A connector took it and vanished twice. Stop rather than retry forever.
        run(
            c,
            "UPDATE discovery_scans SET finished=:t,outcome='failed' WHERE id=:i",
            t=t,
            i=row.id,
        )
        return None
    if not run(
        c,
        """UPDATE discovery_scans SET queued=0,attempts=attempts+1,remote_owner=:o,lease_until=:u
        WHERE id=:i AND finished IS NULL AND (queued=1 OR lease_until<=:t)""",
        o=remote["id"],
        u=t + SCAN_SECONDS,
        t=t,
        i=row.id,
    ).rowcount:
        return None
    nets = [
        n
        for n in row.networks.split(",")
        if all(
            permitted(str(edge))
            and permitted(str(edge), remote["networks"])
            and permitted(str(edge), remote["parent"])
            for edge in (
                IPv4Network(n).network_address,
                IPv4Network(n).broadcast_address,
            )
        )
    ]
    if not nets:
        run(
            c,
            "UPDATE discovery_scans SET finished=:t,outcome='failed' WHERE id=:i",
            t=t,
            i=row.id,
        )
        return None
    username, password = json.loads(db.vault().decrypt(row.secret.encode()))
    return {
        "id": row.id,
        "networks": ",".join(nets),
        "platforms": row.platforms.split(","),
        "username": username,
        "password": password,
    }


class Found(remote_results.Identity):
    address: str = Field(max_length=15)
    platform: str | None = None


class Report(remote_results.Record):
    scanned: int = Field(ge=0, le=MAX_HOSTS)
    found: list[Found] = Field(max_length=MAX_HOSTS)


def accept(c, remote, report, allowed):
    token = report["id"]
    if not isinstance(token, str) or len(token) > 64:
        raise ValueError()
    scan = run(
        c,
        """SELECT id,networks,platforms FROM discovery_scans WHERE id=:i AND tenant=:t
        AND site=:s AND remote_owner=:o AND finished IS NULL AND lease_until>:now""",
        i=token,
        t=remote["tenant"],
        s=remote["site"],
        o=remote["id"],
        now=now(),
    ).first()
    if not scan:
        return
    parsed = Report.model_validate(report["result"])
    nets = ranges(scan.networks)
    platforms = scan.platforms.split(",")
    for f in parsed.found:
        address = str(IPv4Address(f.address))
        if (
            not any(IPv4Address(address) in n for n in nets)
            or not allowed(remote, address)
            or (f.platform is not None and f.platform not in platforms)
            or (f.status != "error" and f.platform is None)
        ):
            continue
        run(
            c,
            """INSERT INTO discovery_found(scan,address,platform,status,reason,hostname,model,serial,release)
            SELECT :scan,:address,:platform,:status,:reason,:hostname,:model,:serial,:release
            WHERE NOT EXISTS(SELECT 1 FROM discovery_found WHERE scan=:scan AND address=:address)""",
            scan=scan.id,
            address=address,
            platform=f.platform,
            status=f.status,
            reason=f.reason,
            hostname=f.hostname,
            model=f.model,
            serial=f.serial,
            release=f.release,
        )
    run(
        c,
        "UPDATE discovery_scans SET finished=:t,outcome='complete',scanned=:n WHERE id=:i",
        t=now(),
        n=parsed.scanned,
        i=scan.id,
    )
