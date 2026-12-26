"""Troubleshooting > Ping test: can a site's connector reach a device, and how well.

An administrator picks a connector and a device of the site, or types an address. That
connector sends one ping a second (ping_probe.py) and reports the answers in its normal
exchanges with the hub, so the page fills while the test runs. A site without a connector
is polled by the Stratum server, so there the server pings, and only the site's devices.
"""

import asyncio
import ipaddress
import json
import logging
import secrets
from typing import Annotated, Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy.exc import IntegrityError

import connectors
import db
import ping_probe
import remote_results
import site_probe
import synthetic_probe
import tenancy
from db import now, run
from drivers import permitted

QUEUE_SECONDS = 45  # for a connector or worker to take the test
SPARE_SECONDS = 60  # to finish after the last ping, with room for a dropped hub link
KEEP = 50  # tests kept per site
AT_ONCE = 8  # tests the server runs side by side, one per site
ERRORS = ("blocked", "icmp", "route", "failed")

Took = Annotated[int, Field(ge=0, le=100_000)]


class Start(BaseModel):
    model_config = ConfigDict(extra="forbid")
    site: str = Field(min_length=1, max_length=80)
    connector: str | None = Field(default=None, max_length=64)
    device: str | None = Field(default=None, max_length=64)
    address: str | None = Field(default=None, max_length=64)
    count: Literal[ping_probe.COUNTS] = 10  # type: ignore[valid-type]
    size: Literal[ping_probe.SIZES] = 56  # type: ignore[valid-type]


class Report(remote_results.Record):
    """What a connector sends back. It is untrusted."""

    id: str = Field(max_length=64)
    replies: list[Took | None] = Field(
        default_factory=list, max_length=ping_probe.COUNTS[-1]
    )
    port: Literal[ping_probe.PORTS] | None = None  # type: ignore[valid-type]
    done: bool = False
    error: Literal[ERRORS] | None = None  # type: ignore[valid-type]


# ------------------------------------------------------------------ starting


def ipv4(value):
    """The address when it is a plain IPv4 address. Cloud devices have none."""
    try:
        return str(ipaddress.IPv4Address((value or "").strip()))
    except ValueError:
        return None


def expire(c):
    """Close tests nobody took, or that never reported back."""
    t = now()
    run(
        c,
        """UPDATE ping_tests SET finished=:t,state='failed',
        error=CASE WHEN state='queued' THEN 'waiting' ELSE 'lost' END
        WHERE finished IS NULL AND ((state='queued' AND created<=:cut)
          OR (state='running' AND lease_until<=:t))""",
        t=t,
        cut=t - QUEUE_SECONDS,
    )


def _site(c, tenant, site):
    """{remote, networks, parent} of a site, or None."""
    return run(
        c,
        """SELECT s.networks,o.networks AS parent,EXISTS(SELECT 1 FROM remote_sites r
        WHERE r.tenant=s.tenant AND r.site=s.name) AS remote
        FROM sites s JOIN organizations o ON o.id=s.tenant
        WHERE s.tenant=:t AND s.name=:s""",
        t=tenant,
        s=site,
    ).first()


def _target(c, user, data, place):
    """(device id, its name, address), or an HTTPException."""
    if data.device:
        row = run(
            c,
            "SELECT id,name,address FROM devices WHERE id=:i AND tenant=:t AND site=:s",
            i=data.device,
            t=user["tenant"],
            s=data.site,
        ).first()
        if not row:
            raise HTTPException(404, "Device not found")
        uid, name, address = row.id, row.name, ipv4(row.address)
        if not address:
            raise HTTPException(
                409, f"{name} is managed through a cloud and has no address to ping."
            )
    else:
        if not place.remote:
            raise HTTPException(
                409,
                "Choose a device. Other addresses can be pinged from a Stratum Sensor.",
            )
        uid, name, address = None, None, ipv4(data.address)
        if not address:
            raise HTTPException(422, "Enter an IPv4 address, such as 10.0.0.20.")

    def inside(ip):
        # The networks of the site and its organization, as connector_hub.allowed.
        limits = [n or "" for n in (place.networks, place.parent) if n or place.remote]
        return all(permitted(ip, n) for n in [None, *limits])

    if not synthetic_probe.usable(address, inside):
        raise HTTPException(
            422, f"{address} is not in this site's management networks."
        )
    return uid, name, address


def create(user, data):
    tenancy.require_admin(user)
    if user["scope"] and user["scope"] != data.site:
        raise HTTPException(403, "Site outside your scope")
    uid, t = secrets.token_hex(16), now()
    try:
        with db.engine.begin() as c:
            expire(c)
            place = _site(c, user["tenant"], data.site)
            if not place:
                raise HTTPException(404, "Site unavailable")
            runner, connector = "", None
            if place.remote:
                live = [r.id for r in connectors.live(c, user["tenant"], data.site, t)]
                runner = data.connector or (live[0] if live else "")
                if runner not in live:
                    raise HTTPException(
                        409,
                        "This Stratum Sensor is not connected, so it cannot ping. "
                        "See Site settings, Stratum Sensors.",
                    )
                connector = run(
                    c, "SELECT name FROM site_connectors WHERE id=:i", i=runner
                ).scalar()
            device, name, address = _target(c, user, data, place)
            run(
                c,
                """INSERT INTO ping_tests(id,tenant,site,actor,runner,connector,device,
                name,address,count,size,state,created)
                VALUES(:i,:t,:s,:a,:r,:n,:d,:dn,:ip,:count,:size,'queued',:now)""",
                i=uid,
                t=user["tenant"],
                s=data.site,
                a=user["name"],
                r=runner,
                n=connector,
                d=device,
                dn=name,
                ip=address,
                count=data.count,
                size=data.size,
                now=t,
            )
            tenancy.audit(
                c, user, f"ping test to {address}", name or address, data.site
            )
            run(
                c,
                """DELETE FROM ping_tests WHERE tenant=:t AND site=:s
                AND finished IS NOT NULL AND id NOT IN (SELECT id FROM ping_tests
                WHERE tenant=:t AND site=:s ORDER BY created DESC,id LIMIT :keep)""",
                t=user["tenant"],
                s=data.site,
                keep=KEEP,
            )
    except IntegrityError:
        raise HTTPException(409, "A ping test is already running there.") from None
    return {"id": uid}


# ------------------------------------------------------------ hub and worker


def _claim(c, row, owner):
    t = now()
    if (
        not row
        or not run(
            c,
            """UPDATE ping_tests SET state='running',started=:t,lease_until=:u
            WHERE id=:i AND runner=:o AND state='queued'""",
            t=t,
            u=t + row.count + SPARE_SECONDS,
            o=owner,
            i=row.id,
        ).rowcount
    ):
        return None
    return {"id": row.id, "address": row.address, "count": row.count, "size": row.size}


def claim(c, remote):
    """The waiting test of this very connector. A standby pings too when asked."""
    row = run(
        c,
        """SELECT id,address,count AS count,size FROM ping_tests WHERE state='queued'
        AND runner=:o AND tenant=:t AND site=:s AND created>:cut""",
        o=remote["id"],
        t=remote["tenant"],
        s=remote["site"],
        cut=now() - QUEUE_SECONDS,
    ).first()
    return _claim(c, row, remote["id"])


def claim_here(c, pool):
    """The oldest waiting test to a device that this server polls itself."""
    row = run(
        c,
        """SELECT p.id,p.address,p.count AS count,p.size FROM ping_tests p
        JOIN devices d ON d.id=p.device WHERE p.state='queued' AND p.runner=''
        AND p.created>:cut AND d.collector=:pool ORDER BY p.created,p.id LIMIT 1""",
        cut=now() - QUEUE_SECONDS,
        pool=pool,
    ).first()
    return _claim(c, row, "")


def exchange(c, remote, message, idle):
    """The ping part of a connector's exchange: take its report, maybe hand out a
    test. Connectors from before this feature send no "ping" key and get none."""
    if not isinstance(message, dict):
        return None
    if message.get("report") is not None:
        accept(c, message["report"], remote["id"])
    if not idle or message.get("busy") is not False:
        return None
    return claim(c, remote)


def accept(c, raw, owner=""):
    """Store the answers so far, the end or a failure of a test this runner holds."""
    uid = raw.get("id") if isinstance(raw, dict) else None
    if not isinstance(uid, str) or len(uid) > 64:
        return
    held = run(
        c,
        """SELECT count AS count FROM ping_tests WHERE id=:i AND state='running'
        AND runner=:o AND lease_until>:t""",
        i=uid,
        o=owner,
        t=now(),
    ).first()
    if not held:
        return
    try:
        report = Report.model_validate(raw)
        size = len(report.replies)
        if size > held.count or (report.done and size != held.count):
            raise ValueError()
    except (ValidationError, ValueError):
        # Close the test instead of the session: the site would send it again forever.
        report = Report(id=uid, error="failed")
    ended = report.done or report.error
    run(
        c,
        """UPDATE ping_tests SET state=:s,finished=:f,port=:p,error=:e,
        replies=CASE WHEN :r='[]' THEN replies ELSE :r END WHERE id=:i""",
        s="failed" if report.error else "done" if report.done else "running",
        f=now() if ended else None,
        p=report.port,
        e=report.error,
        r=json.dumps(report.replies),
        i=uid,
    )


def _take(pool):
    with db.engine.begin() as c:
        return claim_here(c, pool)


def _store(report):
    with db.engine.begin() as c:
        accept(c, report)


async def perform(job, runner=None):
    """Run one claimed test on this server and store the answers as they arrive."""
    runner = runner or ping_probe.Runner(permitted)
    runner.start(job)
    while True:
        message = runner.message()
        report = message["report"]
        if report:
            await asyncio.to_thread(_store, report)
            runner.delivered(message)
            if report.get("done") or report.get("error"):
                return
        await asyncio.sleep(0.5)


async def worker(pool):
    tasks: set[asyncio.Task] = set()
    while True:
        try:
            tasks = {t for t in tasks if not t.done()}
            job = await asyncio.to_thread(_take, pool) if len(tasks) < AT_ONCE else None
            if job:
                tasks.add(asyncio.create_task(perform(job)))
                continue
        except Exception:  # noqa: BLE001 - retried on the next turn
            logging.getLogger(__name__).warning("Ping test check skipped")
        await asyncio.sleep(1)


# --------------------------------------------------------------------- console


def shown(row):
    """A test as the page gets it. Times in milliseconds."""
    replies = json.loads(row["replies"])
    sent, lost, average, low, high, jitter = site_probe.figures(
        [None if r is None else r / 1e4 for r in replies]
    )

    def ms(tenths):
        return None if tenths is None else tenths / 10

    return {k: v for k, v in row.items() if k != "replies"} | {
        "replies": [ms(r) for r in replies],
        "sent": sent,
        "lost": lost,
        "average_ms": ms(average),
        "low_ms": ms(low),
        "high_ms": ms(high),
        "jitter_ms": ms(jitter),
    }


def report(user, site=""):
    """The chosen site's tests, newest first, and where from and where to ping."""
    tenancy.require_admin(user)
    if user["scope"] and site and site != user["scope"]:
        raise HTTPException(403, "Site unavailable")
    site = site or user["scope"] or ""
    scope = {"t": user["tenant"], "s": site}
    t = now()
    with db.engine.begin() as c:
        expire(c)
        place = _site(c, user["tenant"], site)
        if not place:
            return {"runner": None, "connectors": [], "devices": [], "tests": []}
        live = [r.id for r in connectors.live(c, user["tenant"], site, t)]
        paired = run(
            c,
            """SELECT id,name FROM site_connectors WHERE tenant=:t AND site=:s
            AND revoked IS NULL ORDER BY priority,name,id""",
            **scope,
        ).all()
        devices = run(
            c,
            "SELECT id,name,address FROM devices WHERE tenant=:t AND site=:s",
            **scope,
        ).all()
        rows = run(
            c,
            """SELECT id,actor,runner,connector,device,name,address,count,size,state,
            created,started,finished,replies,port,error FROM ping_tests
            WHERE tenant=:t AND site=:s ORDER BY created DESC,id""",
            **scope,
        ).mappings()
        tests = [shown(dict(r)) for r in rows]
    return {
        "runner": "connector" if place.remote else "server",
        "connectors": [
            {"id": r.id, "name": r.name, "connected": r.id in live} for r in paired
        ],
        "devices": sorted(
            (
                {"id": d.id, "name": d.name, "address": ipv4(d.address)}
                for d in devices
                if ipv4(d.address)
            ),
            key=lambda d: d["name"].casefold(),
        ),
        "tests": tests,
    }
