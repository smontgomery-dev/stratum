"""Troubleshooting > Speed test: how fast a site's internet connection is.

An administrator starts a test for one site. The site's connector runs it
(wan_speed.py), so it measures the site's own line, and reports progress and the
result in its normal exchanges with the hub. A site without a connector is
reached from the Stratum server itself: the server runs the test, and the console
says that the result is the server's connection.

A test fills the line for up to about 20 seconds, so it is never started by
itself: one test per site at a time, by administrators, with a pause in between.
"""

import asyncio
import json
import logging
import os
import secrets
from typing import Literal
from urllib.request import getproxies

from fastapi import HTTPException
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy.exc import IntegrityError

import connectors
import db
import remote_results
import tenancy
import wan
import wan_speed
from db import now, run

QUEUE_SECONDS = 45  # for a connector or worker to take the test
LEASE_SECONDS = 120  # to finish it, with room for a dropped hub link
PAUSE_SECONDS = 60  # between two tests of a site
KEEP = 100  # tests kept per site
SHOWN = 30
ERRORS = (
    "unreachable",
    "tls",
    "untrusted",
    "clock",
    "proxy",
    "server",
    "limited",
    "interrupted",
    "failed",
)


class Start(BaseModel):
    site: str = Field(min_length=1, max_length=80)
    light: bool = False


Rate = Field(default=None, ge=0, le=1_000_000)
Delay = Field(default=None, ge=0, le=60_000)


class Result(remote_results.Record):
    down_mbps: float | None = Rate
    up_mbps: float | None = Rate
    latency_ms: float | None = Delay
    jitter_ms: float | None = Delay
    down_latency_ms: float | None = Delay
    up_latency_ms: float | None = Delay
    limited: bool = False
    waits: int = Field(default=0, ge=0, le=100_000)  # not sent before 2026-12-23
    bytes: int = Field(ge=0, le=10**12)
    server: str = Field(max_length=120)
    colo: str | None = Field(default=None, pattern=r"^[A-Z]{3}$")
    ip: str | None = Field(default=None, max_length=45)


class Progress(remote_results.Record):
    phase: Literal["latency", "down", "up"]
    mbps: float | None = Rate


class Report(remote_results.Record):
    id: str = Field(max_length=64)
    progress: Progress | None = None
    result: Result | None = None
    error: Literal[ERRORS] | None = None  # type: ignore[valid-type]
    issuer: str | None = Field(default=None, max_length=120)


def server():
    """Where tests run against: Cloudflare, or STRATUM_SPEEDTEST_URL."""
    return wan_speed.endpoint(os.getenv("STRATUM_SPEEDTEST_URL", "").strip() or None)


def expire(c):
    """Close tests nobody took, or that never reported back."""
    t = now()
    run(
        c,
        """UPDATE speed_tests SET finished=:t,state='failed',progress=NULL,
        error=CASE WHEN state='queued' THEN 'waiting' ELSE 'lost' END
        WHERE finished IS NULL AND ((state='queued' AND created<=:cut)
          OR (state='running' AND lease_until<=:t))""",
        t=t,
        cut=t - QUEUE_SECONDS,
    )


def create(user, data):
    tenancy.require_admin(user)
    if user["scope"] and user["scope"] != data.site:
        raise HTTPException(403, "Site outside your scope")
    try:
        server()
    except ValueError as error:
        raise HTTPException(409, f"STRATUM_SPEEDTEST_URL: {error}") from None
    scope = {"tenant": user["tenant"], "site": data.site}
    uid, t = secrets.token_hex(16), now()
    try:
        with db.engine.begin() as c:
            expire(c)
            remote = run(
                c,
                """SELECT EXISTS(SELECT 1 FROM remote_sites r WHERE r.tenant=s.tenant
                AND r.site=s.name) AS remote FROM sites s
                WHERE s.tenant=:tenant AND s.name=:site""",
                **scope,
            ).first()
            if not remote:
                raise HTTPException(404, "Site unavailable")
            if remote.remote:
                ready(c, user["tenant"], data.site, t)
            last = run(
                c,
                """SELECT max(finished) FROM speed_tests WHERE tenant=:tenant
                AND site=:site AND state='done'""",
                **scope,
            ).scalar()
            if last and last > t - PAUSE_SECONDS:
                raise HTTPException(
                    429,
                    f"Wait {last + PAUSE_SECONDS - t} seconds before the next test at this site.",
                )
            run(
                c,
                """INSERT INTO speed_tests(id,tenant,site,actor,light,state,runner,created)
                VALUES(:i,:tenant,:site,:a,:light,'queued',:runner,:t)""",
                i=uid,
                a=user["name"],
                light=int(data.light),
                runner="connector" if remote.remote else "server",
                t=t,
                **scope,
            )
            tenancy.audit(c, user, "run speed test", data.site, data.site)
    except IntegrityError:
        raise HTTPException(
            409, "A speed test is already running at this site."
        ) from None
    return {"id": uid}


def ready(c, tenant, site, t):
    """Refuse at once when no connector at the site could run the test."""
    live = connectors.live(c, tenant, site, t)
    if not live:
        raise HTTPException(
            409,
            "This site's Stratum Sensor is not connected, so nothing at the site can run "
            "the test. See Site settings, Stratum Sensors.",
        )
    launchers = [
        run(c, "SELECT runtime_api FROM site_connectors WHERE id=:i", i=r.id).scalar()
        for r in live
    ]
    if all(api == 1 for api in launchers):
        raise HTTPException(
            409,
            "This site's Stratum Sensor was installed before it could take new features by "
            "update. Install the current Stratum Sensor on the site host once.",
        )


# ------------------------------------------------------------ hub and worker


def claim(c, remote=None):
    """The next waiting test for this connector, or for the server without one."""
    row = run(
        c,
        """SELECT id,light FROM speed_tests WHERE state='queued' AND created>:cut
        AND runner=:runner AND (:tenant='' OR (tenant=:tenant AND site=:site))
        ORDER BY created,id LIMIT 1""",
        cut=now() - QUEUE_SECONDS,
        runner="connector" if remote else "server",
        tenant=remote["tenant"] if remote else "",
        site=remote["site"] if remote else "",
    ).first()
    if not row:
        return None
    t = now()
    name = None
    if remote:
        name = run(
            c, "SELECT name FROM site_connectors WHERE id=:i", i=remote["id"]
        ).scalar()
    if not run(
        c,
        """UPDATE speed_tests SET state='running',started=:t,lease_until=:u,
        remote_owner=:o,connector=:n WHERE id=:i AND state='queued'""",
        t=t,
        u=t + LEASE_SECONDS,
        o=remote["id"] if remote else None,
        n=name,
        i=row.id,
    ).rowcount:
        return None
    return {"id": row.id, "url": server(), "light": bool(row.light)}


def exchange(c, remote, message, idle):
    """The speed part of a connector's exchange: take its report, maybe hand out a
    test. Connectors from before this feature send no "speed" key and get none."""
    if not isinstance(message, dict):
        return None
    if message.get("report") is not None:
        accept(c, message["report"], remote["id"])
    if not idle or message.get("busy") is not False:
        return None
    return claim(c, remote)


def accept(c, raw, owner=None):
    """Store a progress line, a result or a failure of a test this runner holds."""
    uid = raw.get("id") if isinstance(raw, dict) else None
    if not isinstance(uid, str) or len(uid) > 64:
        return
    held = run(
        c,
        """SELECT id,tenant,site FROM speed_tests WHERE id=:i AND state='running'
        AND lease_until>:t AND ((:o='' AND remote_owner IS NULL) OR remote_owner=:o)""",
        i=uid,
        t=now(),
        o=owner or "",
    ).first()
    if not held:
        return
    try:
        report = Report.model_validate(raw)
    except ValidationError:
        # Close the test instead of the session: the site would send it again forever.
        report = Report(id=uid, error="failed")
    if report.result:
        result = report.result.model_dump()
        result["ip"] = wan.public(result["ip"])
        result["link"] = link(c, held.tenant, held.site, result["ip"])
        finish(c, held, "done", result=json.dumps(result))
    elif report.error:
        # "untrusted|Issuer": the column keeps the code and who issued the certificate.
        error = f"{report.error}|{report.issuer}" if report.issuer else report.error
        finish(c, held, "failed", error=error)
    elif report.progress:
        run(
            c,
            "UPDATE speed_tests SET progress=:p WHERE id=:i",
            p=report.progress.model_dump_json(),
            i=uid,
        )


def link(c, tenant, site, ip):
    """The WAN link the test left through, when a firewall reports that address."""
    if not ip:
        return None
    row = (
        run(
            c,
            """SELECT w.name,w.main,w.isp FROM wan_links w JOIN devices d ON d.id=w.device
            WHERE d.tenant=:t AND d.site=:s AND w.public_ip=:ip
            ORDER BY w.last_seen DESC LIMIT 1""",
            t=tenant,
            s=site,
            ip=ip,
        )
        .mappings()
        .first()
    )
    return dict(row, main=bool(row["main"])) if row else None


def finish(c, held, state, result=None, error=None):
    run(
        c,
        """UPDATE speed_tests SET state=:s,finished=:t,result=:r,error=:e,progress=NULL,
        lease_until=NULL WHERE id=:i""",
        s=state,
        t=now(),
        r=result,
        e=error,
        i=held.id,
    )
    run(
        c,
        """DELETE FROM speed_tests WHERE tenant=:t AND site=:s AND finished IS NOT NULL
        AND id NOT IN (SELECT id FROM speed_tests WHERE tenant=:t AND site=:s
        ORDER BY created DESC,id LIMIT :keep)""",
        t=held.tenant,
        s=held.site,
        keep=KEEP,
    )


def _take():
    with db.engine.begin() as c:
        return claim(c)


def _store(report):
    with db.engine.begin() as c:
        accept(c, report)


async def once(runner=None):
    """Run one waiting test on this server. False when there is none."""
    job = await asyncio.to_thread(_take)
    if not job:
        return False
    runner = runner or wan_speed.Runner()
    runner.start(job, getproxies().get("https"))
    while True:
        message = runner.message()
        if message["report"]:
            await asyncio.to_thread(_store, message["report"])
            if "progress" not in message["report"]:
                return True
        await asyncio.sleep(1)


async def worker():
    while True:
        try:
            await once()
        except Exception:  # noqa: BLE001 - retried on the next turn
            logging.getLogger(__name__).warning("Speed test check skipped")
        await asyncio.sleep(2)


# --------------------------------------------------------------------- console


def report(user, site=""):
    """The chosen site's tests, newest first, and who would run the next one."""
    if user["scope"] and site and site != user["scope"]:
        raise HTTPException(403, "Site unavailable")
    site = site or user["scope"] or ""
    scope = {"tenant": user["tenant"], "site": site}
    t = now()
    with db.engine.begin() as c:
        expire(c)
        known = run(
            c,
            """SELECT EXISTS(SELECT 1 FROM remote_sites r WHERE r.tenant=s.tenant
            AND r.site=s.name) AS remote FROM sites s
            WHERE s.tenant=:tenant AND s.name=:site""",
            **scope,
        ).first()
        if not known:
            return {"runner": None, "connected": False, "tests": []}
        rows = (
            run(
                c,
                """SELECT id,actor,light,state,runner,connector,created,started,finished,
            progress,result,error FROM speed_tests WHERE tenant=:tenant AND site=:site
            ORDER BY created DESC,id LIMIT :n""",
                n=SHOWN,
                **scope,
            )
            .mappings()
            .all()
        )
        live = known.remote and connectors.live(c, user["tenant"], site, t)
    tests = []
    for r in rows:
        item = dict(r, light=bool(r["light"]))
        code, _, issuer = (r["error"] or "").partition("|")
        item |= {"error": code or None, "issuer": issuer or None}
        for part in ("progress", "result"):
            item[part] = json.loads(r[part]) if r[part] else None
        if item["result"] and user.get("monitor_only"):
            # As in wan.report: how the line does, not its address.
            item["result"]["ip"] = None
        tests.append(item)
    try:
        host = server().removeprefix("https://")
    except ValueError:
        host = None
    return {
        "runner": "connector" if known.remote else "server",
        "connected": bool(live) or not known.remote,
        "server": host,
        "stamp": t,
        "tests": tests,
    }
