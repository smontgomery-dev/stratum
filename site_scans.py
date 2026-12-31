"""Security > Exposure scan: what is open at a site, from the internet and inside.

Two kinds of scan, both by an administrator or on a schedule:

- public: the site's own public address, looked at from outside. This server scans it, or
  a connector at another site of the organization when the server sits behind the same
  address and would only see itself.
- network: the site's management networks, scanned by its connector: which devices are
  there, what is open on them, and what is weak about it.

site_scan_probe.py does the looking and never signs in anywhere. The boundaries are here:
a public scan goes only to an address the site itself was seen with lately and that an
administrator confirmed to be theirs, and a network scan stays inside the site's
management networks, which the connector checks once more. site_scan_findings.py judges
the results when they are shown, with CVEs from NVD for the versions services report.
"""

import asyncio
import datetime
import importlib
import ipaddress
import json
import logging
import secrets
import time
from contextlib import suppress
from typing import Annotated, Literal

import httpx
from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy.exc import IntegrityError

import connectors
import db
import dbfailover
import mac_vendors
import reboots
import remote_results
import site_probe
import site_scan_findings as findings
import site_scan_probe as probe
import tenancy
import threat_intel
import wan
from db import now, run
from drivers import permitted

LOG = logging.getLogger(__name__)
DAY = 86400
QUEUE_SECONDS = 180  # for a connector or worker to take the scan
LEASE_SECONDS = 300  # without a word from whoever scans
LIMIT_SECONDS = probe.MAX_SECONDS + 1800
CURRENT = 3 * 3600  # how lately a site must have been seen with a public address
KEEP = 20  # scans kept per site and kind
AT_ONCE = 2  # scans this server runs side by side
ERRORS = ("blocked", "failed")
KNOWN = "service:"  # what NVD lists for a service version, in table threat_intel
EXPLOITED = "service_kev"
FRESH = 7 * DAY
WATCH = 7 * DAY  # how long a new device keeps its alert when nobody answers it
FORGET = 180 * DAY  # a device not seen for so long is new when it comes back

Count = Annotated[int, Field(ge=0, le=10**6)]
Short = Annotated[str, Field(max_length=200)]
Flags = Annotated[list[Annotated[str, Field(max_length=20)]], Field(max_length=8)]


class Start(BaseModel):
    model_config = ConfigDict(extra="forbid")
    site: str = Field(min_length=1, max_length=80)
    kind: Literal["network", "public"]
    networks: str = Field(default="", max_length=1000)
    skip: str = Field(default="", max_length=1000)
    address: str = Field(default="", max_length=45)
    mine: bool = False  # the public address belongs to this organization
    ports: Literal["common", "all"] = "common"
    vantage: str = Field(default="", max_length=64)  # a connector at another site


class Plan(BaseModel):
    model_config = ConfigDict(extra="forbid")
    site: str = Field(min_length=1, max_length=80)
    kind: Literal["network", "public"]
    every: Literal[0, 1, 7, 30]  # days, 0: no schedule
    hour: int = Field(default=2, ge=0, le=23)
    networks: str = Field(default="", max_length=1000)
    skip: str = Field(default="", max_length=1000)
    ports: Literal["common", "all"] = "common"


class Accept(BaseModel):
    model_config = ConfigDict(extra="forbid")
    site: str = Field(min_length=1, max_length=80)
    finding: str = Field(min_length=3, max_length=200)
    note: str = Field(default="", max_length=300)
    accepted: bool = True


class Known(BaseModel):
    model_config = ConfigDict(extra="forbid")
    site: str = Field(min_length=1, max_length=80)
    macs: list[Annotated[str, Field(max_length=17)]] = Field(max_length=5000)


# What a connector sends back. It is untrusted.


class Web(remote_results.Record):
    status: int = Field(ge=100, le=999)
    server: Short = ""
    powered: Short = ""
    title: Short = ""
    to: Short = ""
    flags: Flags = Field(default_factory=list)


class Tls(remote_results.Record):
    version: str = Field(default="", max_length=20)
    old: bool = False
    subject: Short = ""
    issuer: Short = ""
    own: bool = False
    expires: int | None = Field(default=None, ge=-(2**40), le=2**40)


class Service(remote_results.Record):
    port: int = Field(ge=1, le=65535)
    proto: Literal["tcp", "udp"]
    banner: Short = ""
    flags: Flags = Field(default_factory=list)
    http: Web | None = None
    tls: Tls | None = None


class Host(remote_results.Record):
    address: str = Field(max_length=15)
    name: Short | None = None
    mac: str | None = Field(default=None, pattern=r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
    seen: Literal["ping", "open", "refused", "public"]
    open: Count = 0
    services: list[Service] = Field(max_length=probe.KEEP + 2)


class Progress(remote_results.Record):
    phase: Literal["devices", "ports"]
    done: Count
    total: Count


class Report(remote_results.Record):
    id: str = Field(max_length=64)
    hosts: list[Host] = Field(default_factory=list, max_length=probe.SEND)
    progress: Progress | None = None
    done: bool = False
    scanned: Count = 0
    cut: bool = False
    error: Literal[ERRORS] | None = None  # type: ignore[valid-type]


# ------------------------------------------------------------------ what may be scanned


def networks(text, what="Use networks such as 192.0.2.0/24, separated by commas."):
    try:
        found = [ipaddress.IPv4Network(n.strip()) for n in text.split(",") if n.strip()]
    except ValueError:
        raise HTTPException(422, what) from None
    return list(ipaddress.collapse_addresses(found))


def joined(nets):
    return ",".join(map(str, nets))


def _site(c, tenant, site):
    row = run(
        c,
        """SELECT s.networks,o.networks AS parent,s.timezone,EXISTS(SELECT 1 FROM
        remote_sites r WHERE r.tenant=s.tenant AND r.site=s.name) AS remote
        FROM sites s JOIN organizations o ON o.id=s.tenant
        WHERE s.tenant=:t AND s.name=:s""",
        t=tenant,
        s=site,
    ).first()
    if not row:
        raise HTTPException(404, "Site unavailable")
    return row


def reachable(net, place):
    """Whether a network lies in the management networks of the site, of its
    organization and of this server."""
    if place.remote:
        limits = [tenancy.reach(place.networks, place.parent)]
    else:
        limits = [place.networks or "", place.parent or ""]
    return all(
        any(net.subnet_of(n) for n in tenancy.ranges(limit)) for limit in limits
    ) and (
        bool(place.remote)
        or all(
            permitted(str(edge))
            for edge in (net.network_address, net.broadcast_address)
        )
    )


def _range(place, text):
    """The networks to scan: the chosen ones, or all of the site's when none are."""
    nets = networks(text or place.networks or "")
    if not nets:
        raise HTTPException(
            422, "Give this site its management networks first, in Site settings."
        )
    if outside := [str(n) for n in nets if not reachable(n, place)]:
        raise HTTPException(
            422,
            f"{', '.join(outside[:3])} is not in this site's management networks. "
            "Add it in Site settings if it belongs to the site.",
        )
    if sum(n.num_addresses for n in nets) > probe.MAX_HOSTS:
        raise HTTPException(
            422,
            f"That is more than {probe.MAX_HOSTS} addresses. Choose the subnets to scan.",
        )
    return nets


def addresses(c, tenant, site, t):
    """The public addresses the site was seen with lately, the newest word first."""
    rows = run(
        c,
        """SELECT i.address,i.source,i.name AS provider,i.last_seen,o.actor,o.confirmed
        FROM site_isp i LEFT JOIN site_scan_owned o ON o.tenant=i.tenant AND
        o.site=i.site AND o.address=i.address WHERE i.tenant=:t AND i.site=:s
        AND i.last_seen>:cut ORDER BY i.last_seen DESC,i.address""",
        t=tenant,
        s=site,
        cut=t - CURRENT,
    ).mappings()
    return [
        dict(r) for r in rows if ":" not in r["address"] and wan.public(r["address"])
    ]


def vantages(c, tenant, site, address, t):
    """Connectors at other sites that look at this address from outside."""
    out = []
    for r in run(
        c,
        "SELECT id,name,site,runtime_api FROM site_connectors WHERE tenant=:t AND site<>:s AND revoked IS NULL ORDER BY site,name,id",
        t=tenant,
        s=site,
    ).all():
        if r.runtime_api == 1 or r.id not in {
            x.id for x in connectors.live(c, tenant, r.site, t)
        }:
            continue
        held = {a["address"] for a in addresses(c, tenant, r.site, t)}
        # A site whose own address is not known could be behind the same one.
        if held and address not in held:
            out.append({"id": r.id, "name": r.name, "site": r.site})
    return out


# ------------------------------------------------------------------ starting


def expire(c):
    """Close scans nobody took, or whose runner fell silent or never ends."""
    t = now()
    run(
        c,
        """UPDATE site_scans SET finished=:t,state='failed',progress=NULL,
        error=CASE WHEN state='queued' THEN 'waiting' ELSE 'lost' END
        WHERE finished IS NULL AND ((state='queued' AND created<=:cut AND NOT EXISTS(
          SELECT 1 FROM site_scans b WHERE b.runner=site_scans.runner AND b.state='running'))
          OR (state='running' AND (lease_until<=:t OR started<=:old)))""",
        t=t,
        cut=t - QUEUE_SECONDS,
        old=t - LIMIT_SECONDS,
    )


def _runner(c, tenant, site, place, t):
    """(connector id, name) for a network scan, or an HTTPException. '' is this server."""
    if not place.remote:
        return "", None
    uid = connectors.active(c, tenant, site, t)
    row = (
        uid
        and run(
            c, "SELECT name,runtime_api FROM site_connectors WHERE id=:i", i=uid
        ).first()
    )
    if not row:
        raise HTTPException(
            409,
            "This site's Stratum Relay is not connected. See Overview, Stratum Relays.",
        )
    if row.runtime_api == 1:
        raise HTTPException(
            409,
            "This site's Stratum Relay was installed before it could take new features by "
            "update. Install the current Stratum Relay on the site host once.",
        )
    return uid, row.name


def _insert(c, tenant, site, kind, target, runner, name, actor, **more):
    uid = secrets.token_hex(16)
    run(
        c,
        """INSERT INTO site_scans(id,tenant,site,kind,target,skip,ports,actor,planned,
        runner,connector,trust,state,created) VALUES(:i,:t,:s,:k,:target,:skip,:ports,:a,
        :planned,:r,:n,:trust,'queued',:now)""",
        i=uid,
        t=tenant,
        s=site,
        k=kind,
        target=target,
        a=actor,
        r=runner,
        n=name,
        now=now(),
        skip=more.get("skip", ""),
        ports=more.get("ports", "common"),
        planned=more.get("planned", 0),
        # Another site is outside by itself. This server finds out before it scans.
        trust="outside" if kind == "public" and runner else "unknown",
    )
    return uid


def _scoped(user, site):
    tenancy.require_admin(user)
    if user["scope"] and user["scope"] != site:
        raise HTTPException(403, "Site outside your scope")


def _ports(kind, ports):
    if kind == "network" and ports != "common":
        raise HTTPException(422, "Only a public address can be scanned on every port.")


def create(user, data):
    _scoped(user, data.site)
    _ports(data.kind, data.ports)
    tenant, t = user["tenant"], now()
    try:
        with db.engine.begin() as c:
            expire(c)
            place = _site(c, tenant, data.site)
            if data.kind == "network":
                target = joined(_range(place, data.networks))
                skip = joined(networks(data.skip))
                runner, name = _runner(c, tenant, data.site, place, t)
            else:
                target, skip = _own(c, user, data, t), ""
                runner, name = "", None
                if data.vantage:
                    if user["scope"]:
                        raise HTTPException(
                            403, "That Stratum Relay is outside your scope"
                        )
                    found = [
                        v
                        for v in vantages(c, tenant, data.site, target, t)
                        if v["id"] == data.vantage
                    ]
                    if not found:
                        raise HTTPException(
                            409,
                            "That Stratum Relay is not connected, or it is behind the same public address.",
                        )
                    runner, name = found[0]["id"], f"{found[0]['name']} ({found[0]['site']})"  # fmt: skip
            uid = _insert(
                c, tenant, data.site, data.kind, target, runner, name, user["name"],
                skip=skip, ports=data.ports,
            )  # fmt: skip
            tenancy.audit(
                c,
                user,
                "start exposure scan",
                target,
                data.site,
                {"kind": data.kind, "ports": data.ports, "from": name or "server"},
            )
    except IntegrityError:
        raise HTTPException(409, "This scan is already waiting or running.") from None
    return {"id": uid}


def _own(c, user, data, t):
    """The public address to scan. The site must hold it now, and somebody must have
    said that it is theirs: scanning a stranger's address is not ours to do."""
    seen = {a["address"]: a for a in addresses(c, user["tenant"], data.site, t)}
    found = seen.get(data.address.strip())
    if not found:
        raise HTTPException(
            422,
            "Stratum has not seen this site with that public address in the last hours, so it does not scan it.",
        )
    if not found["confirmed"]:
        if not data.mine:
            raise HTTPException(422, "Confirm that this public address is yours.")
        run(
            c,
            """INSERT INTO site_scan_owned(tenant,site,address,actor,confirmed)
            VALUES(:t,:s,:a,:u,:now) ON CONFLICT(tenant,site,address) DO NOTHING""",
            t=user["tenant"],
            s=data.site,
            a=found["address"],
            u=user["name"],
            now=t,
        )
        tenancy.audit(c, user, "confirm public address", found["address"], data.site)
    return found["address"]


def stop(user, uid):
    tenancy.require_admin(user)
    with db.engine.begin() as c:
        row = run(
            c,
            "SELECT site,target FROM site_scans WHERE id=:i AND tenant=:t",
            i=uid,
            t=user["tenant"],
        ).first()
        if not row or (user["scope"] and user["scope"] != row.site):
            raise HTTPException(404, "Scan unavailable")
        # The runner hears of it with its next report.
        if run(
            c,
            """UPDATE site_scans SET state='stopped',finished=:t,progress=NULL
            WHERE id=:i AND finished IS NULL""",
            t=now(),
            i=uid,
        ).rowcount:
            run(c, "DELETE FROM site_scan_hosts WHERE scan=:i", i=uid)
            tenancy.audit(c, user, "stop exposure scan", row.target, row.site)
    return {"ok": True}


# ------------------------------------------------------------------ schedule


def next_due(after, hour, zone, days=0):
    """The first time the site's clock shows this hour after a moment, or some days on."""
    tz = reboots.zone(zone) or datetime.UTC
    local = datetime.datetime.fromtimestamp(after, tz)
    day = local.date() + datetime.timedelta(days=days)
    for _ in range(3):
        at = datetime.datetime.combine(day, datetime.time(hour), tz)
        if at.timestamp() > after:
            return int(at.timestamp())
        day += datetime.timedelta(days=1)
    raise ValueError()


def save_plan(user, data):
    _scoped(user, data.site)
    _ports(data.kind, data.ports)
    key = {"t": user["tenant"], "s": data.site, "k": data.kind}
    with db.engine.begin() as c:
        place = _site(c, user["tenant"], data.site)
        run(c, "DELETE FROM site_scan_plans WHERE tenant=:t AND site=:s AND kind=:k", **key)  # fmt: skip
        if data.every:
            target = skip = ""
            if data.kind == "network":
                # Checked now, and again when it runs. Empty follows the site's networks.
                nets = _range(place, data.networks)
                target = joined(nets) if data.networks.strip() else ""
                skip = joined(networks(data.skip))
            elif not any(
                a["confirmed"] for a in addresses(c, key["t"], data.site, now())
            ):
                raise HTTPException(
                    409, "Scan the public address once by hand first, to confirm it."
                )
            run(
                c,
                """INSERT INTO site_scan_plans(tenant,site,kind,every,hour,target,skip,
                ports,due,actor,changed) VALUES(:t,:s,:k,:e,:h,:n,:skip,:p,:due,:a,:now)""",
                e=data.every,
                h=data.hour,
                n=target,
                skip=skip,
                p=data.ports,
                due=next_due(now(), data.hour, place.timezone),
                a=user["name"],
                now=now(),
                **key,
            )
        tenancy.audit(
            c,
            user,
            "schedule exposure scan" if data.every else "unschedule exposure scan",
            data.kind,
            data.site,
            {"every": data.every, "hour": data.hour} if data.every else None,
        )
    return {"ok": True}


def launch(c, t):
    """Start the scans that are due. A site that is away is scanned once it is back."""
    for r in run(
        c, "SELECT * FROM site_scan_plans WHERE due<=:t ORDER BY due,tenant,site", t=t
    ).all():
        try:
            place = _site(c, r.tenant, r.site)
            if r.kind == "network":
                targets = [joined(_range(place, r.target))]
                runner, name = _runner(c, r.tenant, r.site, place, t)
            else:
                # An address the site got since then needs somebody's word first.
                held = addresses(c, r.tenant, r.site, t)
                targets = [a["address"] for a in held if a["confirmed"]]
                runner, name = "", None
                if not targets:
                    continue
        except HTTPException:
            continue
        due = next_due(t, r.hour, place.timezone, r.every)
        if not run(
            c,
            """UPDATE site_scan_plans SET due=:new WHERE tenant=:t AND site=:s
            AND kind=:k AND due=:old""",
            new=due,
            old=r.due,
            t=r.tenant,
            s=r.site,
            k=r.kind,
        ).rowcount:
            continue
        for target in targets:
            if run(
                c,
                """SELECT 1 FROM site_scans WHERE tenant=:t AND site=:s AND kind=:k
                AND target=:n AND finished IS NULL""",
                t=r.tenant,
                s=r.site,
                k=r.kind,
                n=target,
            ).first():
                continue
            _insert(
                c, r.tenant, r.site, r.kind, target, runner, name, r.actor,
                skip=r.skip, ports=r.ports, planned=1,
            )  # fmt: skip


# ------------------------------------------------------------------ hub and worker


def _claim(c, runner):
    row = run(
        c,
        """SELECT * FROM site_scans WHERE state='queued' AND runner=:r
        ORDER BY created,id LIMIT 1""",
        r=runner,
    ).first()
    if not row:
        return None
    t = now()
    job = {"id": row.id, "kind": row.kind, "ports": row.ports}
    if row.kind == "public":
        # The line may have got another address since: that one is somebody else's now.
        held = {
            a["address"]
            for a in addresses(c, row.tenant, row.site, t)
            if a["confirmed"]
        }
        ok = row.target in held
        job["address"] = row.target
    else:
        nets = networks(row.target)
        place = _site(c, row.tenant, row.site)
        ok = all(reachable(n, place) for n in nets)
        job |= {
            "networks": list(map(str, nets)),
            "skip": list(map(str, networks(row.skip))),
        }
    if not ok:
        _finish(c, row, "failed", error="blocked")
        return None
    if not run(
        c,
        """UPDATE site_scans SET state='running',started=:t,lease_until=:u
        WHERE id=:i AND state='queued'""",
        t=t,
        u=t + LEASE_SECONDS,
        i=row.id,
    ).rowcount:
        return None
    return job


def exchange(c, remote, message, idle):
    """The scan part of a connector's exchange: take its report, and hand out a scan or
    the word to stop. Connectors from before this feature send no "site_scan" key."""
    if not isinstance(message, dict):
        return None
    report = message.get("report")
    if report is not None:
        if halt := accept(c, report, remote["id"]):
            return {"stop": halt}
        return None
    if not idle or message.get("busy") is not False:
        return None
    return _claim(c, remote["id"])


def accept(c, raw, runner=""):
    """Store what a runner found so far. Returns the scan's id when it should stop."""
    uid = raw.get("id") if isinstance(raw, dict) else None
    if not isinstance(uid, str) or len(uid) > 64:
        return None
    row = run(
        c,
        "SELECT * FROM site_scans WHERE id=:i AND state='running' AND runner=:r",
        i=uid,
        r=runner,
    ).first()
    t = now()
    if not row or row.started <= t - LIMIT_SECONDS:
        return uid
    try:
        report = Report.model_validate(raw)
        hosts = [(str(ipaddress.IPv4Address(h.address)), h) for h in report.hosts]
    except (ValidationError, ValueError):
        # Close the scan instead of the session: the site would send it again forever.
        _finish(c, row, "failed", error="failed")
        return uid
    nets = networks(row.target)
    for address, host in hosts:
        if not any(ipaddress.IPv4Address(address) in n for n in nets):
            continue
        run(
            c,
            """INSERT INTO site_scan_hosts(scan,address,data) VALUES(:i,:a,:d)
            ON CONFLICT(scan,address) DO UPDATE SET data=excluded.data""",
            i=uid,
            a=address,
            d=host.model_dump_json(exclude_defaults=True),
        )
    if report.error:
        _finish(c, row, "failed", error=report.error)
    elif report.done:
        if row.kind == "network":
            _remember(c, row, t)
        _finish(c, row, "done", scanned=report.scanned, cut=int(report.cut))
    else:
        run(
            c,
            "UPDATE site_scans SET lease_until=:u,progress=:p WHERE id=:i",
            u=t + LEASE_SECONDS,
            p=report.progress.model_dump_json() if report.progress else None,
            i=uid,
        )
    return None


def _remember(c, row, t):
    """Compare the devices of a finished scan with those known, by hardware address."""
    key = {"t": row.tenant, "s": row.site}
    hosts = {
        r.address: json.loads(r.data)
        for r in run(
            c, "SELECT address,data FROM site_scan_hosts WHERE scan=:i", i=row.id
        )
    }
    seen = {
        r.ip: r
        for r in run(
            c,
            """SELECT ip,mac,name,since FROM ip_sightings WHERE tenant=:t AND site=:s
            AND last_seen>:cut""",
            cut=t - DAY,
            **key,
        )
    }
    managed = {
        r.address
        for r in run(
            c, "SELECT address FROM devices WHERE tenant=:t AND site=:s", **key
        )
    }
    held = {
        r.mac
        for r in run(
            c, "SELECT mac FROM site_scan_devices WHERE tenant=:t AND site=:s", **key
        )
    }
    earlier = run(
        c,
        """SELECT id,target,skip,finished FROM site_scans WHERE tenant=:t AND site=:s
        AND kind='network' AND state='done' AND id<>:i ORDER BY finished DESC""",
        i=row.id,
        **key,
    ).all()
    areas = [(s, networks(s.target), networks(s.skip)) for s in earlier]
    for address, host in hosts.items():
        client = seen.get(address)
        mac = host.get("mac") or (client.mac if client else None)
        # A phone makes up a new hardware address for a network, or every day. Taking
        # each for a new device would only teach people to look away.
        if not mac or mac_vendors.private(mac):
            continue
        ip = ipaddress.IPv4Address(address)
        before = next(
            (
                s
                for s, nets, skip in areas
                if any(ip in n for n in nets) and not any(ip in n for n in skip)
            ),
            None,
        )
        known = (
            not before  # the first look at this subnet is the baseline
            or address in managed
            or bool(client and client.mac == mac and client.since <= before.finished)
            # Seen last time as well, only without its hardware address.
            or _unnamed(c, before.id, address)
        )
        run(
            c,
            """INSERT INTO site_scan_devices(tenant,site,mac,address,name,known,
            first_seen,last_seen) VALUES(:t,:s,:m,:a,:n,:k,:now,:now)
            ON CONFLICT(tenant,site,mac) DO UPDATE SET address=excluded.address,
            name=COALESCE(excluded.name,site_scan_devices.name),
            last_seen=excluded.last_seen""",
            m=mac,
            a=address,
            n=host.get("name") or (client.name if client else None),
            k=int(known or mac in held),
            now=t,
            **key,
        )
    run(
        c,
        "DELETE FROM site_scan_devices WHERE tenant=:t AND site=:s AND last_seen<:cut",
        cut=t - FORGET,
        **key,
    )


def _unnamed(c, scan, address):
    data = run(
        c,
        "SELECT data FROM site_scan_hosts WHERE scan=:i AND address=:a",
        i=scan,
        a=address,
    ).scalar()
    return bool(data) and not json.loads(data).get("mac")


def newcomers(c, tenant, site):
    """Devices that turned up since the baseline and that nobody confirmed yet."""
    return [
        dict(r)
        for r in run(
            c,
            """SELECT mac,address,name,first_seen,last_seen FROM site_scan_devices
            WHERE tenant=:t AND site=:s AND known=0 ORDER BY first_seen DESC,mac""",
            t=tenant,
            s=site,
        ).mappings()
    ]


def _other(module, function, c, tenant, site):
    """What a feature that may not be installed says about a site, or None."""
    with suppress(ImportError, AttributeError):
        return getattr(importlib.import_module(module), function)(c, tenant, site)
    return None


def _elsewhere(c, tenant, site):
    """MAC and IPv4 addresses that others answer for: switches, which have their own
    alert (lan_switches.py, where it is installed), and the connectors themselves."""
    out = {
        r.lan_address
        for r in run(
            c,
            "SELECT lan_address FROM site_connectors WHERE tenant=:t AND site=:s AND revoked IS NULL",
            t=tenant,
            s=site,
        )
        if r.lan_address
    }
    return out | set(_other("lan_switches", "listed", c, tenant, site) or ())


def _alarming(c, tenant, site):
    """New devices that raise an alert now."""
    fresh = [d for d in newcomers(c, tenant, site) if d["first_seen"] > now() - WATCH]
    skip = _elsewhere(c, tenant, site) if fresh else set()
    return [d for d in fresh if not {d["mac"], d["address"]} & skip]


def alerted(c, tenant, site):
    """MAC and IPv4 addresses of devices with an open new device alert, so that nobody
    else tells about the same device (lan_switches.py)."""
    on = run(
        c,
        """SELECT 1 FROM alert_rules WHERE tenant=:t AND site=:s AND kind='newcomer'
        AND channels<>'[]'""",
        t=tenant,
        s=site,
    ).first()
    found = _alarming(c, tenant, site) if on else []
    return {x for d in found for x in (d["mac"], d["address"])}


def confirm(user, data):
    """An administrator says that these new devices belong to the site."""
    _scoped(user, data.site)
    with db.engine.begin() as c:
        done = [
            mac
            for mac in dict.fromkeys(data.macs)
            if run(
                c,
                """UPDATE site_scan_devices SET known=1,actor=:a WHERE tenant=:t
                AND site=:s AND mac=:m AND known=0""",
                a=user["name"],
                t=user["tenant"],
                s=data.site,
                m=mac,
            ).rowcount
        ]
        if done:
            what = done[0] if len(done) == 1 else f"{len(done)} devices"
            tenancy.audit(
                c, user, "confirm new device", what, data.site, {"macs": done[:50]}
            )
    return {"confirmed": len(done)}


def _finish(c, row, state, error=None, scanned=None, cut=0):
    run(
        c,
        """UPDATE site_scans SET state=:s,finished=:t,error=:e,scanned=:n,cut=:cut,
        progress=NULL,lease_until=NULL WHERE id=:i""",
        s=state,
        t=now(),
        e=error,
        n=scanned,
        cut=cut,
        i=row.id,
    )
    if state != "done":
        run(c, "DELETE FROM site_scan_hosts WHERE scan=:i", i=row.id)
    run(
        c,
        """DELETE FROM site_scans WHERE tenant=:t AND site=:s AND kind=:k
        AND finished IS NOT NULL AND id NOT IN (SELECT id FROM site_scans WHERE tenant=:t
        AND site=:s AND kind=:k ORDER BY created DESC,id LIMIT :keep)""",
        t=row.tenant,
        s=row.site,
        k=row.kind,
        keep=KEEP,
    )


def _store(report):
    with db.engine.begin() as c:
        return accept(c, report)


def _take():
    with db.engine.begin() as c:
        return _claim(c, "")


def _outside(job, mine):
    """Remember whether this server really looks from outside."""
    if job["kind"] != "public":
        return
    with db.engine.begin() as c:
        run(
            c,
            "UPDATE site_scans SET trust=:v WHERE id=:i",
            v="unknown"
            if not mine
            else "same"
            if mine == job["address"]
            else "outside",
            i=job["id"],
        )


async def perform(job, runner=None, mine=site_probe.public_address, every=1.0):
    """Run one claimed scan on this server and store the devices as they are found."""
    runner = runner or probe.Runner(permitted)
    address = await asyncio.to_thread(mine) if job["kind"] == "public" else None
    await asyncio.to_thread(_outside, job, address)
    runner.start(job)
    while True:
        message = runner.message()
        report = message["report"]
        if report:
            if halt := await asyncio.to_thread(_store, report):
                runner.stop(halt)
                return
            runner.delivered(message)
            if report.get("done"):
                return
        await asyncio.sleep(every)


def _round():
    if dbfailover.mode() != "primary":
        return
    with db.engine.begin() as c:
        expire(c)
        launch(c, now())


async def worker(pool="local"):
    """Scans of this server, the schedule, and what NVD knows about found versions."""
    if pool != "local":
        return
    tasks: set[asyncio.Task] = set()
    lookup, turn = None, 0
    while True:
        try:
            if turn % 10 == 0:
                await asyncio.to_thread(_round)
            tasks = {x for x in tasks if not x.done()}
            job = await asyncio.to_thread(_take) if len(tasks) < AT_ONCE else None
            if job:
                tasks.add(asyncio.create_task(perform(job)))
            if turn % 60 == 0 and (lookup is None or lookup.done()):
                lookup = asyncio.create_task(asyncio.to_thread(learn_quietly))
        except Exception:  # noqa: BLE001 - retried on the next turn
            LOG.warning("Exposure scan check skipped")
        turn += 1
        await asyncio.sleep(3)


# ------------------------------------------------------------------ known vulnerabilities


def _versions(c):
    """The CPE name of every service version that scans found, everywhere."""
    out = set()
    for r in run(c, "SELECT data FROM site_scan_hosts"):
        for s in json.loads(r.data).get("services", []):
            out.update(p[2] for p in findings.products(s))
    return sorted(out)


def learn(transport=None, sleep=time.sleep):
    """Ask NVD about versions not asked about for a week. The name of a product and its
    version go out, nothing about who runs it. Returns how many were asked about."""
    if not threat_intel.enabled() or dbfailover.mode() != "primary":
        return 0
    t = now()
    with db.engine.connect() as c:
        known = {
            r.name[len(KNOWN) :]: r.fetched
            for r in run(
                c, "SELECT name,fetched FROM threat_intel WHERE name LIKE 'service:%'"
            )
        }
        due = [v for v in _versions(c) if known.get(v, 0) <= t - FRESH]
        marked = run(
            c, "SELECT fetched FROM threat_intel WHERE name=:n", n=EXPLOITED
        ).scalar()
    due = due[: threat_intel.MAX_QUERIES]
    if not due and (not known or (marked or 0) > t - DAY):
        return 0
    key = threat_intel.api_key()
    pause = 0.7 if key else 6.5
    with threat_intel._client(transport) as client:
        for cpe in due:
            records = threat_intel.fetch_nvd(client, cpe, sleep, key)
            sleep(pause)
            if not records:
                records = threat_intel.fetch_nvd_range(client, cpe, sleep, key)
                sleep(pause)
            kept = [
                {"id": r["id"], "score": r["score"], "summary": r["summary"][:240]}
                for r in records
            ]
            with db.engine.begin() as c:
                threat_intel._put(c, KNOWN + cpe, {"records": kept})
        with db.engine.connect() as c:
            ids = {
                r["id"]
                for row in run(
                    c, "SELECT body FROM threat_intel WHERE name LIKE 'service:%'"
                )
                for r in json.loads(row.body)["records"]
            }
        kev = threat_intel.fetch_kev(client, ids)["items"] if ids else {}
        epss = threat_intel.fetch_epss(client, ids) if ids else {}
        with db.engine.begin() as c:
            threat_intel._put(
                c, EXPLOITED, {"kev": sorted(kev), "epss": {k: v[0] for k, v in epss.items()}}
            )  # fmt: skip
    return len(due)


def learn_quietly():
    try:
        learn()
    except (httpx.HTTPError, ValueError, KeyError) as exc:
        LOG.info("Service versions not looked up: %s", type(exc).__name__)


def _cves(c, hosts):
    """{CPE name: records} for the versions these devices report."""
    names = {p[2] for h in hosts for s in h["services"] for p in findings.products(s)}
    if not names:
        return {}
    extra, _ = threat_intel._get(c, EXPLOITED)
    extra = extra or {}
    kev, epss = set(extra.get("kev", [])), extra.get("epss", {})
    out = {}
    for name in names:
        body, _ = threat_intel._get(c, KNOWN + name)
        out[name] = [
            r | {"kev": r["id"] in kev, "epss": epss.get(r["id"])}
            for r in (body or {}).get("records", [])
        ]
    return out


# ------------------------------------------------------------------ results


def _load(row):
    host = Host.model_validate(json.loads(row.data)).model_dump()
    host["address"] = row.address
    for s in host["services"]:
        for part in ("http", "tls"):
            if not s[part]:
                s.pop(part)
    return host


def current(c, tenant, site, until=None):
    """What is open now, as far as scans know: per address the newest scan that looked at
    it. A device or port is new when the scan before that one did not have it. until: as
    it was known at that moment."""
    scans = run(
        c,
        """SELECT id,kind,target,skip,ports,finished,cut,trust FROM site_scans
        WHERE tenant=:t AND site=:s AND state='done' AND finished<=:u
        ORDER BY finished DESC,id""",
        t=tenant,
        s=site,
        u=until or 2**40,
    ).all()
    rows: dict[str, dict] = {s.id: {} for s in scans}
    for r in run(
        c,
        """SELECT h.scan,h.address,h.data FROM site_scan_hosts h JOIN site_scans s
        ON s.id=h.scan WHERE s.tenant=:t AND s.site=:s AND s.state='done'""",
        t=tenant,
        s=site,
    ):
        if r.scan in rows:
            rows[r.scan][r.address] = r
    areas = {s.id: (networks(s.target), networks(s.skip)) for s in scans}

    def looked(s, address):
        """Whether a scan would have found something at this address."""
        if address in rows[s.id]:
            return True
        ip = ipaddress.IPv4Address(address)
        nets, skip = areas[s.id]
        return (
            not s.cut and any(ip in n for n in nets) and not any(ip in n for n in skip)
        )

    out = []
    for kind in ("public", "network"):
        mine = [s for s in scans if s.kind == kind]
        everybody = {a for s in mine for a in rows[s.id]}
        for address in everybody:
            seen = [s for s in mine if looked(s, address)]
            # A look from behind the same address never replaces one from outside.
            seen.sort(key=lambda s: kind == "public" and s.trust == "same")
            newest = seen[0]
            if address not in rows[newest.id]:
                continue  # gone since
            host = _load(rows[newest.id][address])
            before = None
            for s in seen[1:]:
                # Compared only with a scan that looked at the same ports.
                if s.ports == newest.ports:
                    before = _load(rows[s.id][address]) if address in rows[s.id] else {"services": []}  # fmt: skip
                    break
            if newest.ports == "common":
                # Ports only a scan of every port looks at stay known from that one.
                full = next((s for s in seen if s.ports == "all"), None)
                if full and address in rows[full.id]:
                    host["services"] += [
                        s | {"at": full.finished}
                        for s in _load(rows[full.id][address])["services"]
                        if s["proto"] == "tcp" and s["port"] not in probe.COMMON
                    ]
                    host["services"].sort(key=lambda s: (s["proto"], s["port"]))
            if before is not None:
                had = {(s["proto"], s["port"]) for s in before["services"]}
                host["new"] = not before["services"] and address not in {
                    a for s in seen[1:] for a in rows[s.id]
                }
                for s in host["services"]:
                    s["new"] = "at" not in s and (s["proto"], s["port"]) not in had
            out.append(
                host
                | {
                    "kind": kind,
                    "at": newest.finished,
                    "trust": newest.trust if kind == "public" else None,
                }
            )
    out.sort(key=lambda h: (h["kind"] != "public", ipaddress.IPv4Address(h["address"])))
    return out


def judged(c, tenant, site, until=None):
    """Every device with its findings. An accepted finding says who accepted it."""
    hosts = current(c, tenant, site, until)
    # Decoy services (decoys.py) are open on purpose and hold nothing.
    decoys = _other("decoys", "open_ports", c, tenant, site) or {}
    for h in hosts:
        bait = decoys.get(h["address"], ()) if h["kind"] == "network" else ()
        kept = [
            s for s in h["services"] if s["proto"] != "tcp" or s["port"] not in bait
        ]
        h["open"] -= len(h["services"]) - len(kept)
        h["services"] = kept
    cves = _cves(c, hosts)
    key = {"t": tenant, "s": site}
    accepted = {
        r["finding"]: dict(r)
        for r in run(
            c,
            """SELECT finding,note,actor,created FROM site_scan_accepted
            WHERE tenant=:t AND site=:s""",
            **key,
        ).mappings()
    }
    t = now()
    for h in hosts:
        for s in h["services"]:
            s["name"] = findings.service(s)
        h["findings"] = findings.judge(h, h["kind"] == "public", t, cves)
        for f in h["findings"]:
            f["id"] = f"{h['kind']}/{h['address']}/{f['proto']}{f['port']}/{f['code']}"
            f["accepted"] = accepted.get(f["id"])
            f["new"] = any(
                s.get("new")
                for s in h["services"]
                if (s["proto"], s["port"]) == (f["proto"], f["port"])
            )
    return hosts


def _identify(c, tenant, site, hosts):
    """Names, makers and what Stratum already knows about each device."""
    key = {"t": tenant, "s": site}
    managed = {
        r.address: r
        for r in run(
            c, "SELECT id,name,address FROM devices WHERE tenant=:t AND site=:s", **key
        )
    }
    seen = {
        r.ip: r
        for r in run(
            c,
            "SELECT ip,mac,name FROM ip_sightings WHERE tenant=:t AND site=:s AND last_seen>:cut",
            cut=now() - 7 * DAY,
            **key,
        )
    }
    for h in hosts:
        if h["kind"] == "public":
            h["what"] = "Public address"
            continue
        device, client = managed.get(h["address"]), seen.get(h["address"])
        h["device"] = device.id if device else None
        h["mac"] = h["mac"] or (client.mac if client else None)
        h["name"] = (
            (device.name if device else None)
            or h["name"]
            or (client.name if client else None)
        )
        h["vendor"] = mac_vendors.name(h["mac"]) if h["mac"] else None
        h["what"] = findings.guess(h, bool(device), h["vendor"] or "")
        h["known"] = bool(device or client)


def counts(hosts):
    out = {"high": 0, "medium": 0, "low": 0, "accepted": 0}
    for h in hosts:
        if h["trust"] == "same":
            continue  # a public scan that only saw itself proves nothing
        for f in h["findings"]:
            out["accepted" if f["accepted"] else f["severity"]] += 1
    return out


def results(user, site):
    """Devices, open ports and findings of a site."""
    _scoped(user, site)
    with db.engine.connect() as c:
        _site(c, user["tenant"], site)
        hosts = judged(c, user["tenant"], site)
        _identify(c, user["tenant"], site, hosts)
        fresh = newcomers(c, user["tenant"], site)
    for d in fresh:
        d["vendor"] = mac_vendors.name(d["mac"])
    return {
        "hosts": hosts,
        "new": fresh,
        "counts": counts(hosts),
        "lookup": threat_intel.enabled(),
    }


def summary(user, site=""):
    """Counts only, for the Security overview: of one site, or of all in scope."""
    if user["scope"] and site and site != user["scope"]:
        raise HTTPException(403, "Site unavailable")
    site = site or user["scope"] or ""
    out = {"scanned": 0, "last_finished": None, "open_public": 0, "devices": 0}
    out |= counts([])
    out["alerts"] = alerts = []
    with db.engine.connect() as c:
        for r in run(
            c,
            """SELECT site,max(finished) AS at FROM site_scans WHERE tenant=:t
            AND (:s='' OR site=:s) AND state='done' GROUP BY site""",
            t=user["tenant"],
            s=site,
        ).all():
            hosts = judged(c, user["tenant"], r.site)
            out["scanned"] += 1
            out["last_finished"] = max(out["last_finished"] or 0, r.at)
            for h in hosts:
                if h["trust"] != "same":
                    serious = [
                        f for f in h["findings"]
                        if f["severity"] == "high" and not f["accepted"]
                    ]  # fmt: skip
                    alerts += [
                        {
                            "site": r.site, "item": f["id"], "severity": "high",
                            "title": f["title"], "address": h["address"], "port": f["port"],
                        }
                        for f in serious
                    ]  # fmt: skip
                if h["kind"] == "network":
                    out["devices"] += 1
                    continue
                if h["trust"] == "same":
                    continue
                # An open port somebody accepted needs no second look.
                fine = {f["port"] for f in h["findings"] if f["accepted"]}
                waiting = [
                    s for s in h["services"] if s["proto"] == "tcp" and s["port"] not in fine
                ]  # fmt: skip
                out["open_public"] += len(waiting)
                # A port with a serious finding is one alert, not two.
                told = {f["port"] for f in serious}
                alerts += [
                    {
                        "site": r.site,
                        "item": f"public/{h['address']}/tcp{s['port']}",
                        "severity": "medium",
                        "title": f"{s['name']} is open to the internet",
                        "address": h["address"],
                        "port": s["port"],
                    }
                    for s in waiting
                    if s["port"] not in told
                ]
            for k, v in counts(hosts).items():
                out[k] += v
    return out


def _subnets(c, tenant, site, place):
    """The subnets Stratum knows at the site, and whether they may be scanned."""
    out, seen = [], set()
    for r in run(
        c,
        """SELECT prefix,name,vlan FROM ipam_subnets WHERE tenant=:t AND site=:s
        AND hidden=0 ORDER BY prefix""",
        t=tenant,
        s=site,
    ):
        try:
            net = ipaddress.IPv4Network(r.prefix)
        except ValueError:
            continue
        if net.num_addresses < 4 or net.num_addresses > probe.MAX_HOSTS:
            continue
        seen.add(str(net))
        out.append(
            {
                "prefix": str(net),
                "name": r.name or (f"VLAN {r.vlan}" if r.vlan else ""),
                "size": net.num_addresses,
                "allowed": reachable(net, place),
            }
        )
    for net in tenancy.ranges(place.networks or ""):
        held = any(ipaddress.IPv4Network(x["prefix"]).subnet_of(net) for x in out)
        if str(net) not in seen and not held:
            out.append(
                {
                    "prefix": str(net),
                    "name": "",
                    "size": net.num_addresses,
                    "allowed": reachable(net, place),
                }
            )
    return sorted(out, key=lambda x: ipaddress.IPv4Network(x["prefix"]))


def report(user, site):
    """What can be scanned at a site, by whom, the schedule and the last scans."""
    _scoped(user, site)
    tenant, t = user["tenant"], now()
    key = {"t": tenant, "s": site}
    with db.engine.begin() as c:
        expire(c)
        place = _site(c, tenant, site)
        try:
            name = _runner(c, tenant, site, place, t)[1]
            problem = None
        except HTTPException as error:
            name, problem = None, error.detail
        public = addresses(c, tenant, site, t)
        for a in public:
            a["confirmed"] = bool(a["confirmed"])
            a["vantages"] = (
                [] if user["scope"] else vantages(c, tenant, site, a["address"], t)
            )
        plans = {
            r["kind"]: dict(r)
            for r in run(
                c,
                """SELECT kind,every,hour,target,skip,ports,due,actor FROM
                site_scan_plans WHERE tenant=:t AND site=:s""",
                **key,
            ).mappings()
        }
        scans = [
            dict(r)
            | {
                "progress": json.loads(r["progress"]) if r["progress"] else None,
                "cut": bool(r["cut"]),
                "planned": bool(r["planned"]),
            }
            for r in run(
                c,
                """SELECT id,kind,target,skip,ports,actor,planned,runner,connector,trust,
                state,created,started,finished,progress,scanned,cut,error,
                (SELECT count(*) FROM site_scan_hosts h WHERE h.scan=site_scans.id) AS found
                FROM site_scans WHERE tenant=:t AND site=:s ORDER BY created DESC,id""",
                **key,
            ).mappings()
        ]
        subnets = _subnets(c, tenant, site, place)
    return {
        "remote": bool(place.remote),
        "connector": name,
        "problem": problem,
        "networks": place.networks,
        "limit": probe.MAX_HOSTS,
        "timezone": place.timezone if reboots.zone(place.timezone) else "UTC",
        "subnets": subnets,
        "public": public,
        "plans": plans,
        "scans": scans,
        "stamp": t,
    }


def accept_finding(user, data):
    """Mark a finding as meant to be so, or take that back."""
    _scoped(user, data.site)
    key = {"t": user["tenant"], "s": data.site, "f": data.finding}
    with db.engine.begin() as c:
        run(c, "DELETE FROM site_scan_accepted WHERE tenant=:t AND site=:s AND finding=:f", **key)  # fmt: skip
        title = data.finding
        if data.accepted:
            found = [
                f
                for h in judged(c, user["tenant"], data.site)
                for f in h["findings"]
                if f["id"] == data.finding
            ]
            if not found:
                raise HTTPException(404, "Finding unavailable")
            title = found[0]["title"]
            run(
                c,
                """INSERT INTO site_scan_accepted(tenant,site,finding,title,note,actor,
                created) VALUES(:t,:s,:f,:title,:n,:a,:now)""",
                title=title,
                n=data.note.strip(),
                a=user["name"],
                now=now(),
                **key,
            )
        tenancy.audit(
            c,
            user,
            "accept exposure finding" if data.accepted else "reopen exposure finding",
            data.finding,
            data.site,
        )
    return {"ok": True}


# ------------------------------------------------------------------ incidents


def incident_events(c, tenant, since, until):
    """Findings that a scan in this time was the first to see, for incidents.py. The
    first scan of a site tells how things are, not what happened, so it gives none."""
    for d in run(
        c,
        """SELECT * FROM site_scan_devices WHERE tenant=:t AND known=0
        AND first_seen>=:a AND first_seen<=:b ORDER BY first_seen,mac""",
        t=tenant,
        a=since,
        b=until,
    ).mappings():
        yield {
            "site": d["site"],
            "key": f"new/{d['mac']}",
            "at": d["first_seen"],
            "last": d["last_seen"],
            "severity": "low",
            "title": "New device on the network",
            "text": "A network scan saw it for the first time.",
            "ip": d["address"],
            "mac": d["mac"],
            "page": "exposure",
        }
    sites: dict[str, list[int]] = {}
    for r in run(
        c,
        """SELECT DISTINCT site,finished FROM site_scans WHERE tenant=:t
        AND state='done' AND finished>=:a ORDER BY site,finished""",
        t=tenant,
        a=since,
    ):
        sites.setdefault(r.site, []).append(r.finished)
    for site, times in sites.items():
        then = {at: judged(c, tenant, site, at) for at in times}
        held = {
            at: {f["id"] for h in hosts for f in h["findings"]}
            for at, hosts in then.items()
        }
        for at in times:
            if at > until:
                break
            for h in then[at]:
                if h["at"] != at or h["trust"] == "same":
                    continue
                for f in h["findings"]:
                    if not f["new"] or f["accepted"]:
                        continue
                    yield {
                        "site": site,
                        "key": f"{f['id']}/{at}",
                        "at": at,
                        "last": at,
                        "ended": next(
                            (x for x in times if x > at and f["id"] not in held[x]),
                            None,
                        ),
                        "severity": f["severity"],
                        "title": f["title"],
                        "text": f["why"],
                        "ip": h["address"],
                        "mac": h["mac"],
                        "page": "exposure",
                    }


# ------------------------------------------------------------------ alerts

_told: dict[tuple, tuple[list, dict]] = {}


def alerts(c, tenant, site, old=None):
    """key, label, down, words: each serious finding on a public address, and one alert
    per kind of serious finding inside, with how many devices have it. Not for what
    somebody accepted. old: the keys of the last look, to say when one is gone."""
    key = {"t": tenant, "s": site}
    marks = [
        *run(
            c,
            """SELECT count(*),max(finished) FROM site_scans WHERE tenant=:t AND site=:s
            AND state='done'""",
            **key,
        ).one(),
        *run(
            c,
            """SELECT count(*),max(created) FROM site_scan_accepted WHERE tenant=:t
            AND site=:s""",
            **key,
        ).one(),
        run(c, "SELECT fetched FROM threat_intel WHERE name=:n", n=EXPLOITED).scalar(),
    ]
    held = (id(db.engine), tenant, site)
    if held not in _told or _told[held][0] != marks:
        found: dict[str, str] = {}
        inside: dict[tuple, set] = {}
        for h in judged(c, tenant, site) if marks[0] else ():
            for f in h["findings"]:
                if f["severity"] != "high" or f["accepted"] or h["trust"] == "same":
                    continue
                if h["kind"] == "public":
                    found[f["id"]] = f"{h['address']} · {f['title']}"
                else:
                    inside.setdefault((f["code"], f["title"]), set()).add(h["address"])
        for (code, title), where in inside.items():
            many = f"{len(where)} devices" if len(where) > 1 else min(where)
            found[f"network/{code}/{title}"] = f"{title} · {many}"
        _told[held] = (marks, found)
    found = _told[held][1]
    for uid, label in found.items():
        yield uid, label, True, (" · see Security › Exposure scan", "")
    for uid, down in (old or {}).items():
        if down and uid[0] != "~" and uid not in found:
            parts = uid.split("/", 3)
            label = parts[-1] if parts[0] == "network" else " · ".join(parts[1:3])
            yield uid, label, False, ("", " · no longer found, or accepted")


def device_alerts(c, tenant, site, old=None):
    """key, label, down, words: each new device, until somebody knows it or a week on."""
    held = {}
    for d in _alarming(c, tenant, site):
        maker = mac_vendors.name(d["mac"])
        name = " · ".join(filter(None, (d["name"], maker, d["address"])))
        held[d["mac"]] = name
        yield d["mac"], name, True, (" · see Security › Exposure scan", "")
    for uid, down in (old or {}).items():
        if down and uid[0] != "~" and uid not in held:
            yield uid, uid, False, ("", " · confirmed, or a week old")
