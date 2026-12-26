"""Real device tests and the lab checklist (Administration › Device testing).

An administrator starts a test on a device. Whoever polls that device runs it at once
(device_capture.run_test): the central worker, or the site connector at a connector
site. It makes the same reads as a poll and changes nothing. The report that comes
back holds states, counts and field names; what the device sent comes back already
without private data and is stored encrypted for KEEP days (device_captures).

A report from a connector is untrusted: only known checks, states and codes are kept,
and the capture must fit its shape and size.

The lab checklist (LAB) names what a read cannot prove: changes, restarts, alerts,
traffic. An administrator tries those by hand and records what happened.
"""

import asyncio
import json
import logging
import re
import secrets
import zlib
from typing import Annotated, Any, Literal

from cryptography.fernet import InvalidToken
from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, ValidationError

import config_reader
import config_restore
import db
import device_capture
import platforms
import routing
from db import now, run
from drivers import RESTARTS
from tenancy import audit, require_admin, scope

# A test nobody picked up, and one that never reported back.
WAIT = 3 * 60
LIMIT = device_capture.TIMEOUT + 90
KEEP = 30 * 86400
PER_DEVICE = 10
SIZE = 6 * 1024 * 1024
OPEN = ("queued", "running")

FAILED = {
    "outside": "The device is outside the permitted management networks.",
    "unsupported": "The Stratum Sensor does not know this platform yet. It updates itself to this server's version; try again after it has.",
    "failed": "The test stopped on an unexpected answer. Nothing was kept.",
    "credentials": "The stored sign-in could not be read. Edit the device and enter it again.",
    "malformed": "The Stratum Sensor sent a report this server does not accept.",
}
WAITED = "No polling worker picked up the test. Check that the worker is running."
WAITED_SITE = "The Stratum Sensor did not pick up the test. Check that it is connected. A Stratum Sensor older than this server updates itself first."
SILENT = "The test was started but never reported back."

THROUGH = {
    "fortiswitch": "This switch is read through its FortiGate. Test the FortiGate.",
    "fortiap": "This access point is read through its FortiGate. Test the FortiGate.",
    "unifi-device": "This device is read through its UniFi console. Test the console.",
}
MERAKI = "Meraki devices are read from the Meraki cloud, not from the device."


def support(platform):
    """'' when this platform can be tested, otherwise why not."""
    if platform in THROUGH:
        return THROUGH[platform]
    if platform.startswith("meraki"):
        return MERAKI
    return "" if platform in platforms.REGISTRY else "Unknown platform."


def wanted(platform):
    """The parts of a test for a platform (device_capture.evaluate)."""
    p = platforms.REGISTRY[platform]
    parts = {
        "switch": ["ports"],
        "firewall": ["ports", "firewall"],
        "controller": ["wireless"],
        "ups": ["ups"],
        "host": ["host"],
    }.get(p.role, [])
    if p.role in ("switch", "firewall") and p.has(platforms.DISCOVERY):
        parts.append("neighbors")
    if p.has(platforms.ROUTING) and routing.enabled():
        parts.append("routing")
    if p.has(platforms.BACKUP):
        parts.append("backup")
    return parts


# ------------------------------------------------------------------ lab checklist


def _with(capability):
    return lambda p: p.has(capability)


def _role(*roles):
    return lambda p: p.role in roles


# (id, applies, changes the device). The words are in device_tests.js.
LAB: dict[str, tuple] = {
    "clients": (_with(platforms.DISCOVERY), False),
    "traffic": (_role("switch", "firewall"), False),
    "backup": (_with(platforms.BACKUP), False),
    "syslog": (_role("switch", "firewall", "controller"), False),
    "flows": (
        lambda p: p.role == "firewall" or p.id in ("iosxe", "nxos", "eos"),
        False,
    ),
    "wifi": (_role("controller"), False),
    "vpn": (_role("firewall"), False),
    "vms": (_role("host"), False),
    "unplug": (_role("switch", "firewall"), True),
    "console": (lambda p: p.role == "switch" and p.id != "snmp", False),
    "port": (_with(platforms.PORT_CONFIG), True),
    "save": (_with(platforms.SAVE_CONFIG), True),
    "restart": (lambda p: p.id in RESTARTS, True),
    "firmware": (lambda p: p.id == "iosxe", True),
    # Added with the hardening pass of 2026-12-23: the write paths of that week.
    "rollout": (lambda p: p.id == "iosxe", True),
    "capture": (lambda p: p.id == "iosxe", False),
    "approval": (_with(platforms.PORT_CONFIG), True),
    "phone": (_with(platforms.PORT_CONFIG), True),
    "restore": (lambda p: p.id in config_restore.CLI, True),
    "battery": (_role("ups"), True),
}


def lab_items(platform):
    p = platforms.REGISTRY.get(platform)
    if p is None or support(platform):
        return []
    return [name for name, (applies, _) in LAB.items() if applies(p)]


# ------------------------------------------------------------------ what a report may hold

Text = Annotated[str, Field(max_length=300)]
State = Literal["pass", "partial", "empty", "unread", "fail", "release", "hostkey"]
Name = Literal[
    "connect", "identity", "release", "uptime", "ports", "neighbors", "macs",
    "routing", "aps", "stations", "ssids", "health", "vpn", "wan", "fortiswitches",
    "ups", "vms", "vswitches", "vmtraffic", "backup",
]  # fmt: skip


class Check(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    state: State
    count: int | None = Field(default=None, ge=0, le=10**7)
    missing: list[
        Literal["model", "serial", "release", "hostname", "charge", "runtime", "load"]
    ] = Field(default_factory=list, max_length=8)
    code: str | None = None


class Exchange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Literal["http", "ssh", "snmp"]
    command: str = Field(default="", max_length=2000)
    status: int | Literal["ok", "failed"] | None = None
    size: int = Field(ge=0, le=10**9)
    ms: int = Field(ge=0, le=10**7)
    method: str = Field(default="", max_length=10)
    path: str = Field(default="", max_length=2000)
    query: str = Field(default="", max_length=2000)
    type: str = Field(default="", max_length=100)
    note: str = Field(default="", max_length=100)
    trimmed: bool = False
    body: Any = Field(default=None, alias="json")
    text: str | None = None
    snmp: dict[str, Any] | None = None


class Report(BaseModel):
    model_config = ConfigDict(extra="forbid")
    code: Literal["done", "outside", "unsupported", "failed"]
    status: Literal["online", "partial", "error"] | None = None
    reason: Text | None = None
    model: Text | None = None
    release: Text | None = None
    seconds: float = Field(default=0, ge=0, le=10**4)
    checks: dict[Name, Check] = Field(default_factory=dict)
    exchanges: list[Exchange] = Field(
        default_factory=list, max_length=device_capture.EXCHANGES
    )


class Verdict(BaseModel):
    model_config = ConfigDict(extra="forbid")
    verdict: Literal["matches", "differs"] | None
    note: str = Field(default="", max_length=1000)


class LabResult(BaseModel):
    model_config = ConfigDict(extra="forbid")
    device: str = Field(min_length=1, max_length=64)
    item: str = Field(max_length=40)
    outcome: Literal["works", "problem"]
    note: str = Field(default="", max_length=1000)


# ------------------------------------------------------------------ starting a test


def _device(c, user, uid):
    row = (
        run(
            c,
            """SELECT id,name,site,platform,parent,latest FROM devices WHERE id=:i
            AND tenant=:tenant AND (:scope='' OR site=:scope)""",
            i=uid,
            **scope(user),
        )
        .mappings()
        .first()
    )
    if not row:
        raise HTTPException(404, "Device not found")
    return row


def start(user, uid):
    require_admin(user)
    expire()
    with db.engine.begin() as c:
        d = _device(c, user, uid)
        problem = support(d["platform"])
        if problem:
            raise HTTPException(409, problem)
        # Two administrators can press the button at once: the device row decides.
        run(c, "UPDATE devices SET name=name WHERE id=:i", i=uid)
        if run(
            c,
            "SELECT 1 FROM device_tests WHERE device=:i AND state IN ('queued','running')",
            i=uid,
        ).first():
            raise HTTPException(409, "A test of this device is already running.")
        test = secrets.token_hex(12)
        run(
            c,
            """INSERT INTO device_tests(id,tenant,site,device,name,platform,state,actor,requested)
            VALUES(:id,:t,:s,:d,:n,:p,'queued',:a,:now)""",
            id=test,
            t=user["tenant"],
            s=d["site"],
            d=uid,
            n=d["name"],
            p=d["platform"],
            a=user["name"],
            now=now(),
        )
        audit(c, user, "device test started", uid, d["site"])
        old = run(
            c,
            """SELECT id FROM device_tests WHERE device=:d
            ORDER BY requested DESC,id LIMIT 100 OFFSET :n""",
            d=uid,
            n=PER_DEVICE,
        ).scalars()
        for stale in old.all():
            run(c, "DELETE FROM device_tests WHERE id=:i", i=stale)
    return {"id": test}


# ------------------------------------------------------------------ running it


def next_job(c, pool, remote=None):
    """The oldest waiting test this poller serves, with what the poller needs."""
    place = (
        "d.tenant=:t AND d.site=:s"
        if remote
        else """NOT EXISTS (SELECT 1 FROM remote_sites r
            WHERE r.tenant=d.tenant AND r.site=d.site)"""
    )
    row = (
        run(
            c,
            f"""SELECT x.id,x.device,d.name,d.site,d.address,d.secret,d.platform,
            o.name AS organization FROM device_tests x
            JOIN devices d ON d.id=x.device JOIN organizations o ON o.id=d.tenant
            WHERE x.state='queued' AND x.requested>:cut AND d.collector=:pool AND {place}
            ORDER BY x.requested,x.id LIMIT 1""",
            pool=pool,
            cut=now() - WAIT,
            **({"t": remote["tenant"], "s": remote["site"]} if remote else {}),
        )
        .mappings()
        .first()
    )
    if not row:
        return None
    if not run(
        c,
        "UPDATE device_tests SET state='running',started=:t,owner=:o WHERE id=:i AND state='queued'",
        t=now(),
        o=remote["id"] if remote else None,
        i=row["id"],
    ).rowcount:
        return None
    try:
        username, password = json.loads(db.vault().decrypt(row["secret"].encode()))
    except (ValueError, TypeError, InvalidToken):
        fail(c, row["id"], FAILED["credentials"])
        return None
    return {
        "id": row["id"],
        "platform": row["platform"],
        "address": row["address"],
        "username": username,
        "password": password,
        "wanted": wanted(row["platform"]),
        "host_key": routing.host_key(c, row["device"]),
        # Replaced wherever the device repeats them.
        "private": [row["name"], row["site"], row["organization"]],
    }


def fail(c, uid, reason):
    run(
        c,
        """UPDATE device_tests SET state='failed',reason=:r,finished=:t
        WHERE id=:i AND state IN ('queued','running')""",
        r=reason[:300],
        t=now(),
        i=uid,
    )


def finish(c, uid, outcome, owner=None):
    """Store a report. outcome comes from a connector and is checked field by field."""
    row = (
        run(
            c,
            """SELECT id,platform,owner FROM device_tests WHERE id=:i AND state='running'""",
            i=uid,
        )
        .mappings()
        .first()
    )
    if not row or row["owner"] != owner:
        return
    try:
        report = Report.model_validate(outcome)
        for check in report.checks.values():
            if check.code is not None and check.code not in config_reader.REASONS:
                raise ValueError("code")
        exchanges = [
            e.model_dump(by_alias=True, exclude_defaults=True)
            | {"kind": e.kind, "status": e.status, "size": e.size, "ms": e.ms}
            for e in report.exchanges
        ]
        content = json.dumps(exchanges)
        if len(content) > SIZE:
            raise ValueError("size")
    except (ValidationError, ValueError, TypeError, RecursionError):
        fail(c, uid, FAILED["malformed"])
        return
    if report.code != "done":
        fail(c, uid, FAILED[report.code])
        return
    t = now()
    summary = {
        "status": report.status,
        "reason": report.reason,
        "seconds": report.seconds,
        "checks": {
            k: v.model_dump(exclude_defaults=True) for k, v in report.checks.items()
        },
    }
    run(
        c,
        """UPDATE device_tests SET state='done',finished=:t,model=:m,release=:v,report=:r
        WHERE id=:i""",
        t=t,
        m=report.model,
        v=report.release,
        r=json.dumps(summary),
        i=uid,
    )
    run(
        c,
        "INSERT INTO device_captures(test,stored,content) VALUES(:i,:t,:sealed)",
        i=uid,
        t=t,
        sealed=db.vault().encrypt(zlib.compress(content.encode())).decode(),
    )


def expire():
    """Tests nobody ran, tests that never came back, and captures past their time."""
    t = now()
    with db.engine.begin() as c:
        for test in (
            run(
                c,
                """SELECT x.id,x.state,EXISTS(SELECT 1 FROM remote_sites r WHERE
                r.tenant=x.tenant AND r.site=x.site) AS remote FROM device_tests x
                WHERE (x.state='queued' AND x.requested<=:w)
                OR (x.state='running' AND x.started<=:l)""",
                w=t - WAIT,
                l=t - LIMIT,
            )
            .mappings()
            .all()
        ):
            waited = WAITED_SITE if test["remote"] else WAITED
            fail(c, test["id"], waited if test["state"] == "queued" else SILENT)
        run(c, "DELETE FROM device_captures WHERE stored<=:t", t=t - KEEP)


def _take(pool):
    with db.engine.begin() as c:
        return next_job(c, pool)


def _store(uid, outcome):
    with db.engine.begin() as c:
        finish(c, uid, outcome)


async def once(pool, transport=None):
    """Run one waiting test of a centrally polled device."""
    job = await asyncio.to_thread(_take, pool)
    if not job:
        return False
    outcome: dict = {"code": "failed"}
    try:
        outcome = await device_capture.run_test(
            job["platform"],
            job["address"],
            [job["username"], job["password"]],
            job,
            transport,
        )
    finally:
        await asyncio.to_thread(_store, job["id"], outcome)
    return True


async def worker(pool):
    ticks = 0
    while True:
        try:
            if ticks % 60 == 0:
                await asyncio.to_thread(expire)
            ticks += 1
            if await once(pool):
                continue
        except Exception:  # noqa: BLE001 - keep the worker alive after transient database failures
            logging.getLogger(__name__).warning("Device test skipped")
        await asyncio.sleep(1)


# ------------------------------------------------------------------ reading


FIELDS = """x.id,x.site,x.device,x.name,x.platform,x.state,x.actor,x.requested,x.started,
x.finished,x.reason,x.model,x.release,x.report,x.verdict,x.note,x.judged_by,x.judged,
EXISTS(SELECT 1 FROM device_captures k WHERE k.test=x.id) AS captured"""


def _shown(row):
    row = dict(row)
    row["captured"] = bool(row["captured"])
    row["report"] = json.loads(row["report"]) if row["report"] else None
    return row


def _test(c, user, uid):
    row = (
        run(
            c,
            f"""SELECT {FIELDS} FROM device_tests x WHERE x.id=:i AND x.tenant=:tenant
            AND (:scope='' OR x.site=:scope)""",
            i=uid,
            **scope(user),
        )
        .mappings()
        .first()
    )
    if not row:
        raise HTTPException(404, "Test not found")
    return _shown(row)


def _exchanges(c, uid):
    sealed = run(c, "SELECT content FROM device_captures WHERE test=:i", i=uid).scalar()
    if not sealed:
        return None
    try:
        return json.loads(zlib.decompress(db.vault().decrypt(sealed.encode())))
    except (InvalidToken, zlib.error, ValueError):
        return None


def listing(user):
    """Every test and lab result in reach, and what can be tested."""
    require_admin(user)
    expire()
    with db.engine.connect() as c:
        rows = (
            run(
                c,
                f"""SELECT {FIELDS} FROM device_tests x WHERE x.tenant=:tenant
                AND (:scope='' OR x.site=:scope) ORDER BY x.requested DESC,x.id LIMIT 500""",
                **scope(user),
            )
            .mappings()
            .all()
        )
        results = (
            run(
                c,
                """SELECT id,site,item,device,name,platform,release,outcome,note,actor,stamp
                FROM lab_results WHERE tenant=:tenant AND (:scope='' OR site=:scope)
                ORDER BY stamp DESC,id LIMIT 1000""",
                **scope(user),
            )
            .mappings()
            .all()
        )
        used = run(
            c,
            """SELECT DISTINCT platform FROM devices WHERE tenant=:tenant
            AND (:scope='' OR site=:scope)""",
            **scope(user),
        ).scalars()
        shown = {
            *used.all(),
            *(r["platform"] for r in rows),
            *(r["platform"] for r in results),
        }
    return {
        "tests": [_shown(r) for r in rows],
        "results": [dict(r) for r in results],
        "platforms": {
            p: {"blocked": support(p), "items": lab_items(p)} for p in sorted(shown)
        },
        "changes": [name for name, (_, writes) in LAB.items() if writes],
        "keep_days": KEEP // 86400,
    }


def details(user, uid):
    """One test with every exchange, without the replies themselves."""
    require_admin(user)
    expire()
    with db.engine.connect() as c:
        test = _test(c, user, uid)
        exchanges = _exchanges(c, uid)
    test["exchanges"] = (
        None
        if exchanges is None
        else [
            {k: v for k, v in e.items() if k not in ("json", "text", "snmp")}
            for e in exchanges
        ]
    )
    return test


def exchange(user, uid, number):
    """One reply as it was kept."""
    require_admin(user)
    with db.engine.connect() as c:
        _test(c, user, uid)
        exchanges = _exchanges(c, uid)
    if exchanges is None or not 0 <= number < len(exchanges):
        raise HTTPException(404, "This reply is no longer kept.")
    return exchanges[number]


def capture(user, uid):
    """(file name, the capture file) to hand to whoever works on the parser."""
    require_admin(user)
    with db.engine.begin() as c:
        test = _test(c, user, uid)
        exchanges = _exchanges(c, uid)
        if exchanges is None:
            raise HTTPException(404, "The capture of this test is no longer kept.")
        audit(c, user, "device capture downloaded", test["device"] or "", test["site"])
    # Not who tested it, or which device, site or organization it was.
    content = {
        "format": device_capture.FORMAT,
        "platform": test["platform"],
        "model": test["model"],
        "release": test["release"],
        "wanted": wanted(test["platform"]),
        "status": test["report"]["status"],
        "checks": test["report"]["checks"],
        "exchanges": exchanges,
    }
    release = re.sub(r"[^A-Za-z0-9.]+", "-", str(test["release"] or "unknown"))
    name = f"capture-{test['platform']}-{release.strip('-.')[:40]}-{uid[:6]}.json"
    return name, json.dumps(content, indent=1, ensure_ascii=False)


# ------------------------------------------------------------------ judging


def judge(user, uid, data):
    require_admin(user)
    with db.engine.begin() as c:
        test = _test(c, user, uid)
        if test["state"] != "done":
            raise HTTPException(409, "This test has no result to compare.")
        run(
            c,
            """UPDATE device_tests SET verdict=:v,note=:n,judged_by=:a,judged=:t WHERE id=:i""",
            v=data.verdict,
            n=data.note.strip() if data.verdict else "",
            a=user["name"] if data.verdict else None,
            t=now() if data.verdict else None,
            i=uid,
        )
        audit(c, user, "device test compared", test["device"] or "", test["site"])
        return _test(c, user, uid)


def remove(user, uid):
    require_admin(user)
    with db.engine.begin() as c:
        test = _test(c, user, uid)
        if test["state"] in OPEN:
            raise HTTPException(409, "Wait until the test has finished.")
        run(c, "DELETE FROM device_tests WHERE id=:i", i=uid)
        audit(c, user, "device test removed", test["device"] or "", test["site"])
    return {"removed": True}


def record(user, data):
    """What happened when an administrator tried a checklist item on a device."""
    require_admin(user)
    with db.engine.begin() as c:
        d = _device(c, user, data.device)
        if data.item not in lab_items(d["platform"]):
            raise HTTPException(422, "This item does not apply to this device.")
        if data.outcome == "problem" and not data.note.strip():
            raise HTTPException(422, "Say what went wrong.")
        try:
            release = json.loads(d["latest"] or "{}").get("release")
        except ValueError:
            release = None
        uid = secrets.token_hex(12)
        run(
            c,
            """INSERT INTO lab_results(id,tenant,site,item,device,name,platform,release,outcome,
            note,actor,stamp) VALUES(:id,:t,:s,:i,:d,:n,:p,:r,:o,:w,:a,:now)""",
            id=uid,
            t=user["tenant"],
            s=d["site"],
            i=data.item,
            d=d["id"],
            n=d["name"],
            p=d["platform"],
            r=release,
            o=data.outcome,
            w=data.note.strip(),
            a=user["name"],
            now=now(),
        )
        audit(c, user, f"lab checklist: {data.item} {data.outcome}", d["id"], d["site"])
    return {"id": uid}


def forget(user, uid):
    require_admin(user)
    with db.engine.begin() as c:
        row = run(
            c,
            """SELECT device,site FROM lab_results WHERE id=:i AND tenant=:tenant
            AND (:scope='' OR site=:scope)""",
            i=uid,
            **scope(user),
        ).first()
        if not row:
            raise HTTPException(404, "Result not found")
        run(c, "DELETE FROM lab_results WHERE id=:i", i=uid)
        audit(c, user, "lab checklist: result removed", row[0] or "", row[1])
    return {"removed": True}
