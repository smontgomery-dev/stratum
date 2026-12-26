"""Troubleshooting > Packet capture: capture for up to a minute and download a pcap.

An administrator starts a capture on a network card of a site connector's host, or on
a port of a Catalyst switch. Whoever is near runs it at once (packet_probe.py): that
connector, or for a switch at a site without one the central worker. The packets come
back in the connector's normal exchange, are checked, and are stored encrypted for
KEEP days.

Captured packets can hold passwords and private content, so every step here needs an
administrator with access to the site, and starting, opening, downloading and removing
a capture are all in the audit log.

A capture on a switch changes no configuration, but it uses the switch's processor. It
stays off until an operator turns it on in Settings > Device writes.
"""

import asyncio
import ipaddress
import json
import logging
import re
import secrets
import time
from collections import Counter
from typing import Literal

from cryptography.fernet import InvalidToken
from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy.exc import IntegrityError

import config_save
import connectors
import db
import drivers
import packet_probe
import routing
from db import now, run
from tenancy import audit, require_admin, scope

# Seconds for a connector or worker to take a capture, and to finish the longest one.
WAIT = 60
LEASE = packet_probe.TIMEOUT + 60
KEEP = 7 * 86400
PER_SITE = 30
SHOWN = 500
SETTING = "capture"
PLATFORMS = ("iosxe",)

FAILED = {
    "windows": "Windows Stratum Sensors cannot capture packets. Use a Linux Stratum Sensor, or a switch port.",
    "permission": "This Stratum Sensor may not capture yet. Turn on the capture service on its host once.",
    "system": "The Stratum Sensor's host cannot capture packets.",
    "interface": "The interface is not there, or it went down.",
    "running": "Another capture is already running on this host.",
    "outside": "The switch is outside the permitted management networks.",
    "ssh_key": "The switch's SSH key is not confirmed, or it changed. Open Routing on the device page and trust its SSH key, then try again.",
    "login": "The switch refused the SSH login.",
    "refused": "The switch account may not capture packets. It needs privilege 15.",
    "unreachable": "The SSH connection to the switch failed or was interrupted.",
    "release": "This switch does not know the packet capture commands.",
    "busy": "Another packet capture is running on this switch. A switch runs one at a time.",
    "rejected": "The switch did not accept the capture on this port.",
    "unread": "The switch captured packets, but its answer could not be read.",
    "unsupported": "The Stratum Sensor is too old to capture. It updates itself to this server's version; try again after it has.",
    "credentials": "The stored sign-in could not be read. Edit the device and enter it again.",
    "malformed": "The capture that came back was damaged, so it was not kept.",
    "failed": "The capture stopped on an unexpected error. Nothing was kept.",
    "off": "Packet capture on switches was turned off before this one started.",
    "waiting": "Nothing picked up the capture. Check that the Stratum Sensor, or the worker on the Stratum server, is running.",
    "lost": "The capture was started but never reported back.",
}
LEFT = f" The capture point {packet_probe.NAME} may still be on the switch. Remove it with: no monitor capture {packet_probe.NAME}"


class Start(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source: Literal["connector", "switch"]
    target: str = Field(min_length=1, max_length=64)
    interface: str = Field(min_length=1, max_length=64)
    seconds: int = 30
    packets: int = 1000
    length: int = packet_probe.LENGTHS[0]
    protocol: Literal["any", "tcp", "udp", "icmp", "arp"] = "any"
    host: str | None = Field(default=None, max_length=64)
    port: int | None = None


class Report(BaseModel):
    """What a connector sends back. It is untrusted."""

    model_config = ConfigDict(extra="forbid", strict=True)
    code: str = Field(max_length=20)
    file: str | None = None
    stopped: Literal["time", "packets", "size", "interface"] = "time"
    dropped: int = Field(default=0, ge=0, le=2**32)
    seen: int | None = Field(default=None, ge=0, le=packet_probe.PACKETS[1])
    untimed: bool = False
    left: bool = False


class Card(BaseModel):
    model_config = ConfigDict(extra="ignore", strict=True)
    name: str = Field(pattern=f"^{packet_probe.IFACE.pattern}$")
    address: str | None = Field(default=None, max_length=15)
    up: bool
    physical: bool
    # Newer connectors also say these. copy: seconds since a mirror's packet came.
    speed: int | None = Field(default=None, ge=0, le=1_000_000)
    mac: str | None = Field(default=None, max_length=17)
    copied: int | None = Field(default=None, ge=0, alias="copy")


class Sources(BaseModel):
    model_config = ConfigDict(extra="ignore", strict=True)
    ready: bool
    reason: Literal["windows", "permission", "system"] | None = None
    interfaces: list[Card] = Field(default_factory=list, max_length=32)
    # It can read whatever a mirror sends to any card (packet_probe.ALL).
    wide: bool = False


# ------------------------------------------------------------------ starting


def _checked(data):
    try:
        return packet_probe.settings(data.model_dump())
    except ValueError as error:
        text = {
            "protocol": "Choose a protocol from the list.",
            "length": "Choose how much of each packet to keep.",
            "port": "ICMP and ARP have no ports. Clear the port or choose another protocol.",
            "range": "Use 5 to 60 seconds, 10 to 10,000 packets and ports 1 to 65535.",
        }.get(str(error), "Enter one IP address or MAC address.")
        raise HTTPException(422, text) from None


def _ports(row):
    """{name in the console: name on the switch} of the ports that can be captured."""
    try:
        reported = json.loads(row["latest"] or "{}").get("ports") or []
    except ValueError:
        return {}
    named = {}
    for port in reported:
        name = port.get("name")
        full = drivers.port_name(row["platform"], name)
        if full and not drivers.port_channel(full):
            named[name] = full
    return named


def _place(c, user, data):
    """(site, name, interface) of what the capture runs on, or an HTTPException."""
    if data.source == "switch":
        row = (
            run(
                c,
                """SELECT id,name,site,platform,latest FROM devices WHERE id=:i
                AND tenant=:tenant AND (:scope='' OR site=:scope)""",
                i=data.target,
                **scope(user),
            )
            .mappings()
            .first()
        )
        if not row:
            raise HTTPException(404, "Device not found")
        if row["platform"] not in PLATFORMS:
            raise HTTPException(
                409, "Captures on a switch port need a Catalyst switch with IOS XE."
            )
        if not config_save.enabled(c, SETTING):
            raise HTTPException(
                409,
                "Packet capture on switches is off. A platform administrator can turn it on in Settings › Device writes.",
            )
        if data.interface not in _ports(row):
            raise HTTPException(422, "Choose one of the switch's own ports.")
        if not drivers.ssh_key_line(routing.host_key(c, row["id"])):
            raise HTTPException(409, FAILED["ssh_key"])
        remote = run(
            c,
            "SELECT 1 FROM remote_sites WHERE tenant=:t AND site=:s",
            t=user["tenant"],
            s=row["site"],
        ).first()
        if remote and not connectors.live(c, user["tenant"], row["site"], now()):
            raise HTTPException(409, "This site's Stratum Sensor is not connected.")
        return row["site"], row["name"], data.interface
    row = (
        run(
            c,
            """SELECT id,name,site,capture FROM site_connectors WHERE id=:i
            AND tenant=:tenant AND (:scope='' OR site=:scope) AND revoked IS NULL""",
            i=data.target,
            **scope(user),
        )
        .mappings()
        .first()
    )
    if not row:
        raise HTTPException(404, "Stratum Sensor not found")
    if row["id"] not in {
        r.id for r in connectors.live(c, user["tenant"], row["site"], now())
    }:
        raise HTTPException(409, "This Stratum Sensor is not connected.")
    able = _sources(row["capture"])
    if not able["ready"]:
        raise HTTPException(409, FAILED[able["reason"] or "unsupported"])
    if data.interface not in {i["name"] for i in able["interfaces"]}:
        raise HTTPException(422, "Choose one of the Stratum Sensor's network cards.")
    return row["site"], row["name"], data.interface


def start(user, data):
    require_admin(user)
    job = _checked(data)
    expire()
    uid, t = secrets.token_hex(12), now()
    try:
        with db.engine.begin() as c:
            site, name, interface = _place(c, user, data)
            if data.source == "switch":
                job["packets"] = min(job["packets"], packet_probe.SWITCH_PACKETS)
            run(
                c,
                """INSERT INTO packet_captures(id,tenant,site,source,target,name,interface,
                settings,state,actor,requested)
                VALUES(:i,:t,:s,:o,:g,:n,:f,:j,'queued',:a,:now)""",
                i=uid,
                t=user["tenant"],
                s=site,
                o=data.source,
                g=data.target,
                n=name,
                f=interface,
                j=json.dumps(job),
                a=user["name"],
                now=t,
            )
            audit(c, user, f"packet capture started on {interface}", data.target, site)
            old = run(
                c,
                """SELECT id FROM packet_captures WHERE tenant=:t AND site=:s
                AND state IN ('done','failed')
                ORDER BY requested DESC,id LIMIT 100 OFFSET :n""",
                t=user["tenant"],
                s=site,
                n=PER_SITE - 1,
            ).scalars()
            for stale in old.all():
                run(c, "DELETE FROM packet_captures WHERE id=:i", i=stale)
    except IntegrityError:
        raise HTTPException(409, "A capture is already running there.") from None
    return {"id": uid}


# ------------------------------------------------------------------ running


def _claim(c, row, owner):
    return bool(
        run(
            c,
            """UPDATE packet_captures SET state='running',started=:t,owner=:o
            WHERE id=:i AND state='queued'""",
            t=now(),
            o=owner,
            i=row["id"],
        ).rowcount
    )


def next_card(c, remote):
    """The waiting capture on this very connector's network card."""
    row = (
        run(
            c,
            """SELECT id,interface,settings FROM packet_captures WHERE state='queued'
            AND source='connector' AND target=:o AND tenant=:t AND site=:s
            AND requested>:cut ORDER BY requested,id LIMIT 1""",
            o=remote["id"],
            t=remote["tenant"],
            s=remote["site"],
            cut=now() - WAIT,
        )
        .mappings()
        .first()
    )
    if not row or not _claim(c, row, remote["id"]):
        return None
    return {
        **json.loads(row["settings"]),
        "id": row["id"],
        "source": "connector",
        "interface": row["interface"],
    }


def next_port(c, pool, remote=None):
    """The oldest waiting capture on a switch this poller serves."""
    place = (
        "d.tenant=:t AND d.site=:s"
        if remote
        else """NOT EXISTS (SELECT 1 FROM remote_sites r
            WHERE r.tenant=d.tenant AND r.site=d.site)"""
    )
    row = (
        run(
            c,
            f"""SELECT x.id,x.interface,x.settings,x.target,d.address,d.secret,d.platform,
            d.latest FROM packet_captures x
            JOIN devices d ON d.id=x.target AND d.tenant=x.tenant AND d.site=x.site
            WHERE x.state='queued' AND x.source='switch' AND x.requested>:cut
            AND d.collector=:pool AND {place} ORDER BY x.requested,x.id LIMIT 1""",
            pool=pool,
            cut=now() - WAIT,
            **({"t": remote["tenant"], "s": remote["site"]} if remote else {}),
        )
        .mappings()
        .first()
    )
    if not row or not _claim(c, row, remote["id"] if remote else None):
        return None
    if not config_save.enabled(c, SETTING):
        fail(c, row["id"], "off")
        return None
    port = _ports(row).get(row["interface"])
    if not port:
        fail(c, row["id"], "interface")
        return None
    try:
        username, password = json.loads(db.vault().decrypt(row["secret"].encode()))
    except (ValueError, TypeError, InvalidToken):
        fail(c, row["id"], "credentials")
        return None
    return {
        **json.loads(row["settings"]),
        "id": row["id"],
        "source": "switch",
        "interface": port,
        "address": row["address"],
        "username": username,
        "password": password,
        "host_key": drivers.ssh_key_line(routing.host_key(c, row["target"])),
    }


def fail(c, uid, code, left=False):
    run(
        c,
        """UPDATE packet_captures SET state='failed',reason=:r,finished=:t
        WHERE id=:i AND state IN ('queued','running')""",
        r=FAILED.get(code, FAILED["failed"]) + (LEFT if left else ""),
        t=now(),
        i=uid,
    )


def _summary(packets, job):
    """Counts for the list. The packets themselves stay in the encrypted file."""
    protocols: Counter[str] = Counter()
    pairs: Counter[tuple[str, ...]] = Counter()
    for _, size, frame in packets:
        seen = packet_probe.decode(frame)
        protocols[seen["protocol"]] += 1
        pairs[tuple(sorted((seen["src"], seen["dst"])))] += size
    span = packets[-1][0] - packets[0][0] if packets else 0
    return {
        "packets": len(packets),
        "bytes": sum(size for _, size, _ in packets),
        "span_ms": max(0, span // 1000),
        "protocols": protocols.most_common(8),
        "pairs": [[*pair, size] for pair, size in pairs.most_common(5)],
        "cut": any(size > len(frame) for _, size, frame in packets),
    }


def finish(c, uid, outcome, owner=None):
    """Store what came back, once every packet of the file was read."""
    row = (
        run(
            c,
            "SELECT id,owner,settings FROM packet_captures WHERE id=:i AND state='running'",
            i=uid,
        )
        .mappings()
        .first()
    )
    if not row or row["owner"] != owner:
        return
    try:
        report = Report.model_validate(outcome)
        if report.code != "done":
            fail(c, uid, report.code, report.left)
            return
        job = json.loads(row["settings"])
        packets = packet_probe.read_pcap(packet_probe.unpack(report.file))
    except (ValidationError, ValueError, TypeError):
        fail(c, uid, "malformed")
        return
    t = now()
    summary = _summary(packets, job) | {
        "stopped": report.stopped,
        "dropped": report.dropped,
        "seen": report.seen,
        "untimed": report.untimed,
        "left": report.left,
    }
    run(
        c,
        "UPDATE packet_captures SET state='done',finished=:t,summary=:s WHERE id=:i",
        t=t,
        s=json.dumps(summary),
        i=uid,
    )
    run(
        c,
        "INSERT INTO packet_files(capture,stored,content) VALUES(:i,:t,:sealed)",
        i=uid,
        t=t,
        # Written again from what was read: nothing else a connector sent is kept.
        sealed=db.vault().encrypt(packet_probe.pcap(packets, job["length"])).decode(),
    )


def expire():
    """Captures nobody ran or that never came back, and those past their time."""
    t = now()
    with db.engine.begin() as c:
        for uid, state in run(
            c,
            """SELECT id,state FROM packet_captures WHERE
            (state='queued' AND requested<=:w) OR (state='running' AND started<=:l)""",
            w=t - WAIT,
            l=t - LEASE,
        ).all():
            fail(c, uid, "waiting" if state == "queued" else "lost")
        run(c, "DELETE FROM packet_captures WHERE requested<=:t", t=t - KEEP)


def report_sources(c, remote, value):
    """Keep what a connector says it can capture on. True when it said something."""
    if value is None:
        return False
    try:
        able = Sources.model_validate(value)
        for card in able.interfaces:
            if card.address:
                ipaddress.IPv4Address(card.address)
    except (ValidationError, ValueError):
        return False
    run(
        c,
        "UPDATE site_connectors SET capture=:v WHERE id=:i",
        v=able.model_dump_json(),
        i=remote["id"],
    )
    return True


def _take(pool):
    with db.engine.begin() as c:
        return next_port(c, pool)


def _store(uid, outcome):
    with db.engine.begin() as c:
        finish(c, uid, outcome)


async def once(pool):
    """Run one waiting capture on a switch the server polls itself."""
    job = await asyncio.to_thread(_take, pool)
    if not job:
        return False
    outcome: dict = {"code": "failed"}
    try:
        outcome = await packet_probe.run_capture(job)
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
            logging.getLogger(__name__).warning("Packet capture skipped")
        await asyncio.sleep(1)


# ------------------------------------------------------------------ reading


FIELDS = """id,site,source,target,name,interface,settings,state,actor,requested,started,
finished,reason,summary"""


def _sources(text):
    if not text:
        return {"ready": False, "reason": None, "interfaces": []}
    return json.loads(text)


def _shown(row):
    row = dict(row)
    row["settings"] = json.loads(row["settings"])
    row["summary"] = json.loads(row["summary"]) if row["summary"] else None
    return row


def listing(user, site):
    """The captures of a site, and what a new one could run on."""
    require_admin(user)
    if user["scope"] and site != user["scope"]:
        raise HTTPException(403, "Site outside your scope")
    expire()
    where = {"tenant": user["tenant"], "site": site}
    t = now()
    with db.engine.connect() as c:
        rows = run(
            c,
            f"""SELECT {FIELDS} FROM packet_captures WHERE tenant=:tenant AND site=:site
            ORDER BY requested DESC,id""",
            **where,
        ).mappings()
        captures = [_shown(r) for r in rows]
        live = {r.id for r in connectors.live(c, user["tenant"], site, t)}
        cards = [
            {
                "id": r["id"],
                "name": r["name"],
                "connected": r["id"] in live,
                "kind": r["runtime_kind"],
                **_sources(r["capture"]),
            }
            for r in run(
                c,
                """SELECT id,name,runtime_kind,capture FROM site_connectors
                WHERE tenant=:tenant AND site=:site AND revoked IS NULL
                AND certificate IS NOT NULL ORDER BY priority,name,id""",
                **where,
            )
            .mappings()
            .all()
        ]
        switches = [
            {
                "id": r["id"],
                "name": r["name"],
                "ports": list(_ports(r)),
                "trusted": bool(drivers.ssh_key_line(routing.host_key(c, r["id"]))),
            }
            for r in run(
                c,
                """SELECT id,name,platform,latest FROM devices WHERE tenant=:tenant
                AND site=:site AND platform='iosxe' ORDER BY name,id""",
                **where,
            )
            .mappings()
            .all()
        ]
        on = config_save.enabled(c, SETTING)
    return {
        "captures": captures,
        "connectors": cards,
        "switches": switches,
        "switches_on": on,
        "keep_days": KEEP // 86400,
        "stamp": t,
    }


def _capture(c, user, uid):
    row = (
        run(
            c,
            f"""SELECT {FIELDS} FROM packet_captures WHERE id=:i AND tenant=:tenant
            AND (:scope='' OR site=:scope)""",
            i=uid,
            **scope(user),
        )
        .mappings()
        .first()
    )
    if not row:
        raise HTTPException(404, "Capture not found")
    return _shown(row)


def _file(c, uid):
    sealed = run(c, "SELECT content FROM packet_files WHERE capture=:i", i=uid).scalar()
    try:
        return db.vault().decrypt((sealed or "").encode())
    except InvalidToken:
        raise HTTPException(
            404, "The packets of this capture are not available."
        ) from None


def details(user, uid):
    """One capture with its first packets, decoded."""
    require_admin(user)
    with db.engine.begin() as c:
        row = _capture(c, user, uid)
        if row["state"] != "done":
            return row
        packets = packet_probe.read_pcap(_file(c, uid))
        audit(c, user, "packet capture opened", row["target"], row["site"])
    first = packets[0][0] if packets else 0
    row["packets"] = [
        {
            "ms": round((stamp - first) / 1000, 3),
            "size": size,
            **{k: seen[k] for k in ("src", "dst", "protocol", "vlan", "info")},
        }
        for stamp, size, frame in packets[:SHOWN]
        for seen in (packet_probe.decode(frame),)
    ]
    return row


def download(user, uid):
    """(file name, pcap)."""
    require_admin(user)
    with db.engine.begin() as c:
        row = _capture(c, user, uid)
        body = _file(c, uid)
        audit(c, user, "packet capture downloaded", row["target"], row["site"])
    label = re.sub(r"[^A-Za-z0-9]+", "-", f"{row['name']}-{row['interface']}").strip(
        "-"
    )
    stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime(row["requested"]))
    return f"{label[:80]}-{stamp}.pcap", body


def remove(user, uid):
    require_admin(user)
    with db.engine.begin() as c:
        row = _capture(c, user, uid)
        if row["state"] in ("queued", "running"):
            raise HTTPException(409, "Wait until the capture has finished.")
        run(c, "DELETE FROM packet_captures WHERE id=:i", i=uid)
        audit(c, user, "packet capture removed", row["target"], row["site"])
    return {"removed": True}
