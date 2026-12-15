"""Site assignments and certificate-bound connector sessions in the full install."""

import hashlib
import secrets

from fastapi import HTTPException
from pydantic import BaseModel, Field

import db
import tenancy
from db import now, run

PAIR_SECONDS = 600
OFFLINE_SECONDS = 15


class Pair(BaseModel):
    site: str = Field(min_length=1, max_length=80)
    name: str = Field(pattern=r"^[\w.-]{1,64}$")


def digest(code):
    return hashlib.sha256(code.encode()).hexdigest()


def status(user, site):
    tenancy.require_admin(user, platform=True)
    with db.engine.connect() as c:
        params = {"tenant": user["tenant"], "site": site}
        remote = run(
            c,
            """SELECT EXISTS(SELECT 1 FROM remote_sites WHERE tenant=:tenant AND site=:site)
            FROM sites WHERE tenant=:tenant AND name=:site""",
            **params,
        ).scalar()
        if remote is None:
            raise HTTPException(404, "Site unavailable.")
        entries = []
        t = now()
        for item in run(
            c,
            """SELECT id,name,expires,last_seen,certificate,session_id FROM site_connectors
            WHERE tenant=:tenant AND site=:site AND revoked IS NULL ORDER BY name""",
            **params,
        ):
            if not item.certificate:
                state = "pending" if item.expires > t else "expired"
            elif item.session_id and item.last_seen > t - OFFLINE_SECONDS:
                state = "connected"
            else:
                state = "offline"
            entries.append(
                {
                    "id": item.id,
                    "name": item.name,
                    "state": state,
                    "last_seen": item.last_seen,
                    "expires": None if item.certificate else item.expires,
                    "fingerprint": item.certificate,
                }
            )
        return {"remote": bool(remote), "connectors": entries}


def lock_site(c, tenant, site):
    # Serialize changes with site edits, enrollment, and leases on existing devices.
    run(c, "UPDATE organizations SET name=name WHERE id='default'")
    networks = run(
        c,
        """UPDATE sites SET location=location WHERE tenant=:t AND name=:s RETURNING networks""",
        t=tenant,
        s=site,
    ).scalar()
    if networks is None:
        raise HTTPException(404, "Site unavailable.")
    run(c, "UPDATE devices SET site=site WHERE tenant=:t AND site=:s", t=tenant, s=site)
    return networks


def issue(user, data):
    tenancy.require_admin(user, platform=True)
    tenant, site = user["tenant"], data.site
    code = secrets.token_urlsafe(32)
    uid = secrets.token_hex(16)
    with db.engine.begin() as c:
        if not lock_site(c, tenant, site):
            raise HTTPException(422, "Assign management networks to this site first.")
        params = {"t": tenant, "s": site}
        t = now()
        if not run(
            c, "SELECT 1 FROM remote_sites WHERE tenant=:t AND site=:s", **params
        ).first():
            if run(
                c,
                """SELECT 1 FROM devices WHERE tenant=:t AND site=:s AND (
                    until_at>:now OR id IN (SELECT device FROM vpc_locks)
                    OR id IN (SELECT device FROM console_sessions WHERE expires>:now))
                    UNION ALL SELECT 1 FROM connection_checks WHERE tenant=:t AND site=:s AND expires>:now""",
                now=t,
                **params,
            ).first():
                raise HTTPException(
                    409,
                    "Wait for active polls, tests, console sessions or vPC changes to finish.",
                )
            run(c, "INSERT INTO remote_sites(tenant,site) VALUES(:t,:s)", **params)
            run(c, "UPDATE devices SET due=0 WHERE tenant=:t AND site=:s", **params)
        if run(
            c,
            """SELECT 1 FROM site_connectors WHERE tenant=:t AND site=:s
            AND name=:n AND revoked IS NULL""",
            n=data.name,
            **params,
        ).first():
            raise HTTPException(
                409, "Revoke the existing connector or choose another name."
            )
        run(
            c,
            """INSERT INTO site_connectors(id,tenant,site,name,expires,code_hash)
            VALUES(:i,:t,:s,:n,:e,:h)""",
            i=uid,
            n=data.name,
            e=t + PAIR_SECONDS,
            h=digest(code),
            **params,
        )
        tenancy.audit(c, user, "issue connector code", data.name, site)
    return {"id": uid, "code": code, "expires": t + PAIR_SECONDS}


def revoke(user, uid):
    tenancy.require_admin(user, platform=True)
    with db.engine.begin() as c:
        row = run(
            c,
            """UPDATE site_connectors SET revoked=:t,session_id=NULL,code_hash=NULL
            WHERE id=:i AND tenant=:tenant AND revoked IS NULL RETURNING name,site""",
            t=now(),
            i=uid,
            tenant=user["tenant"],
        ).first()
        if not row:
            raise HTTPException(404, "Connector unavailable.")
        # Keep a running device lease until timeout to avoid simultaneous reads.
        run(c, "DELETE FROM connection_checks WHERE remote_owner=:i", i=uid)
        tenancy.audit(c, user, "revoke connector", row.name, row.site)
    return True


def restore(user, site):
    tenancy.require_admin(user, platform=True)
    with db.engine.begin() as c:
        lock_site(c, user["tenant"], site)
        params = {"t": user["tenant"], "s": site}
        if run(
            c,
            """SELECT 1 FROM site_connectors WHERE tenant=:t AND site=:s AND revoked IS NULL""",
            **params,
        ).first():
            raise HTTPException(
                409, "Revoke all connectors before restoring the polling worker."
            )
        if not run(
            c, "DELETE FROM remote_sites WHERE tenant=:t AND site=:s", **params
        ).rowcount:
            raise HTTPException(404, "Remote site unavailable.")
        run(c, "DELETE FROM connection_checks WHERE tenant=:t AND site=:s", **params)
        tenancy.audit(c, user, "restore polling worker", site, site)
    return True


def authenticate(certificate, code):
    session = secrets.token_hex(24)
    with db.engine.begin() as c:
        row = run(
            c,
            """UPDATE site_connectors SET last_seen=:t,session_id=:k
            WHERE certificate=:cert AND revoked IS NULL RETURNING id""",
            t=now(),
            k=session,
            cert=certificate,
        ).first()
        if not row and code:
            row = run(
                c,
                """UPDATE site_connectors SET last_seen=:t,session_id=:k,
                code_hash=NULL,certificate=:cert WHERE code_hash=:h AND expires>:t AND revoked IS NULL
                RETURNING id,name,tenant,site""",
                h=digest(code),
                cert=certificate,
                k=session,
                t=now(),
            ).first()
            if row:
                tenancy.log(
                    c, "connector", "pair connector", row.name, row.tenant, row.site
                )
        if not row:
            raise PermissionError()
        return {"uid": row.id, "session": session}


def heartbeat(c, identity):
    row = run(
        c,
        """UPDATE site_connectors SET last_seen=:now
        WHERE id=:uid AND session_id=:session AND revoked IS NULL RETURNING id,tenant,site""",
        now=now(),
        **identity,
    ).first()
    if not row:
        raise PermissionError()
    site = run(
        c,
        """SELECT s.networks,o.collector,o.networks AS parent FROM remote_sites r
        JOIN sites s ON s.tenant=r.tenant AND s.name=r.site JOIN organizations o ON o.id=r.tenant
        WHERE r.tenant=:t AND r.site=:s""",
        t=row.tenant,
        s=row.site,
    ).first()
    if not site or not site.networks:
        raise PermissionError()
    return {**row._mapping, **site._mapping}


def disconnect(identity):
    with db.engine.begin() as c:
        run(
            c,
            "UPDATE site_connectors SET session_id=NULL WHERE id=:uid AND session_id=:session",
            **identity,
        )
