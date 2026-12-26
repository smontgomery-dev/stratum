"""What each site connector receives: syslog, SNMP traps, flow records, DHCP, RADIUS.

For an administrator who looks at a connector because something does not show up.
The connector counts every packet that reaches one of its listeners, taken or
refused (site_receiver.Activity), and sends those counts with its exchange. Here
they are kept, one row per connector (migration 116), and put next to the state of
the listener itself, which the connector already reports elsewhere (receiver_ports
and flow_analysis).

Only counts, sender addresses, times and reasons are kept, never a message. The
counts start again when the connector restarts; the time something was last heard
does not.

A new kind of listener needs a line in KINDS, and the calls described at
site_receiver.Activity. Its rows then appear by themselves.
"""

import ipaddress
import json
import re

from fastapi import HTTPException

import db
import flow_analysis
import hub_traffic
import receiver_ports
from db import now, run

# kind: (name, protocol, how it is turned on when the connector does not listen)
KINDS = {
    "udp": ("Syslog", "UDP", "Syslog is off on this Stratum Sensor."),
    "tls": ("Syslog over TLS", "TCP", "Syslog over TLS is off on this Stratum Sensor."),
    "tcp": (
        "Syslog over TCP",
        "TCP",
        "Off unless the Stratum Sensor's own settings turn it on. Use TLS or UDP instead.",
    ),
    "snmp": ("SNMP traps", "UDP", "SNMP traps are off on this Stratum Sensor."),
    "netflow": (
        "NetFlow and IPFIX",
        "UDP",
        "Turn on flow analysis for this site in Flow analysis.",
    ),
    "sflow": ("sFlow", "UDP", "Turn on flow analysis for this site in Flow analysis."),
    "radius": ("RADIUS sign-ins", "UDP", ""),
    "radius-acct": (
        "RADIUS accounting",
        "UDP",
        "Turn it on for this site in Authentication, under RADIUS servers and certificates.",
    ),
    "dhcp": (
        "DHCP requests",
        "UDP",
        "Optional. Turned on in the Stratum Sensor's own settings.",
    ),
}
# Listed only when a connector reports them.
UNLISTED = ("tcp", "radius")
SYSLOG = ("udp", "tls", "tcp")
RECENT = 600  # "receiving" when something came in the last ten minutes
HOUR = 3600
MAX_REPORT = 60_000

# What to do about a refusal, by the reason the connector gives.
HELP = {
    "outside management ranges": "The sender is not in this site's management networks. Add its network in the site's settings.",
    "rate limited": "The sender sends more than the Stratum Sensor takes from one device. Lower its logging level.",
    "buffer full": "Messages arrived faster than they could be forwarded, so the oldest were dropped.",
    "too many connections": "Too many devices are connected at once over TCP or TLS.",
    "too many devices": "More devices send flow records than one Stratum Sensor keeps track of.",
    "malformed": "This is not the kind of traffic this port expects. Check what the device sends here.",
    "SNMP malformed": "This is not an SNMP trap. Check what the device sends to this port.",
    "SNMP credentials not set": "This site has no SNMPv3 trap user yet. Set one up in Syslog, under Receivers.",
    "SNMP no credentials": "This site has no SNMPv3 trap user yet. Set one up in Syslog, under Receivers.",
    "SNMP v1/v2c refused": "The device sends SNMP v1 or v2c traps. Set it to SNMPv3 with authentication and encryption.",
    "SNMP not authPriv": "The device sends SNMPv3 without encryption. Set its trap user to authPriv.",
    "SNMP not encrypted": "The device sends SNMPv3 without encryption. Set its trap user to authPriv.",
    "SNMP unknown user": "The trap user on the device has another name than the one set in Stratum.",
    "SNMP wrong auth protocol": "The authentication protocol differs between the device and Stratum.",
    "SNMP authentication failed": "The authentication password differs between the device and Stratum.",
    "SNMP decryption failed": "The encryption password or protocol differs between the device and Stratum.",
    "SNMP outside time window": "The device's SNMP engine time does not fit. This usually passes after its next trap.",
    "SNMP informs not supported": "The device sends informs. Set it to send traps.",
    "DHCP malformed": "This is not a client DHCP request.",
    "wrong shared secret": "The shared secret differs between the device and Stratum.",
    "too many senders": "More devices send RADIUS accounting than one Stratum Sensor keeps track of.",
    "not accounting": "This is RADIUS, but not accounting. Send only accounting to this port. Sign-ins stay with the RADIUS server.",
}


# ------------------------------------------------------------------ from the connector


def _count(value) -> int:
    return value if type(value) is int and 0 <= value < 1 << 53 else 0


def _words(value) -> str:
    return re.sub(r"[^\w ./:,()'-]", "", value)[:60] if isinstance(value, str) else ""


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _list(value) -> list:
    return value if isinstance(value, list) else []


def clean(payload, moment: int) -> dict:
    """The report as it is stored: known kinds and fields only, and every time in
    the hub's clock."""
    clock = _count(payload.get("clock")) or moment

    def time(value):
        value = _count(value)
        return min(moment, value + moment - clock) if value else None

    kinds = {}
    for kind, given in _dict(payload.get("kinds")).items():
        if kind not in KINDS or not isinstance(given, dict):
            continue
        senders = []
        for s in _list(given.get("senders"))[:24]:
            try:
                address = str(ipaddress.ip_address(s["address"]))
            except (ValueError, KeyError, TypeError):
                continue
            senders.append(
                {
                    "address": address,
                    "received": _count(s.get("received")),
                    "refused": _count(s.get("refused")),
                    "last": time(s.get("last")),
                    "last_refused": time(s.get("last_refused")),
                    "reason": _words(s.get("reason")),
                }
            )
        kinds[kind] = {
            "received": _count(given.get("received")),
            "refused": _count(given.get("refused")),
            "bytes": _count(given.get("bytes")),
            "last": time(given.get("last")),
            "last_refused": time(given.get("last_refused")),
            "reasons": {
                _words(k): _count(v)
                for k, v in list(_dict(given.get("reasons")).items())[:8]
                if _words(k)
            },
            "minutes": [_count(n) for n in _list(given.get("minutes"))[-60:]],
            "missed": [_count(n) for n in _list(given.get("missed"))[-60:]],
            "senders": senders,
            "sender_count": _count(given.get("sender_count")),
        }
    ports = {}
    for kind, given in _dict(payload.get("ports")).items():
        if kind in KINDS and isinstance(given, dict):
            port = _count(given.get("port"))
            ports[kind] = {
                "port": port if 0 < port < 65536 else None,
                "problem": _words(given.get("problem")),
            }
    return {"since": time(payload.get("since")), "kinds": kinds, "ports": ports}


def accept_from_site(c, remote, payload) -> None:
    """The counts one exchange carried. A report that does not fit is ignored."""
    if not isinstance(payload, dict):
        return
    moment = now()
    report = clean(payload, moment)
    if remote["id"] in hub_traffic.TALLY:
        # Traps and RADIUS packets with a wrong password are found out here only.
        since = _count(payload.get("since"))
        hub_traffic.tally(remote["id"]).fold(report["kinds"], since, moment)
    text = json.dumps(report, separators=(",", ":"))
    if len(text) > MAX_REPORT:
        return
    before = run(
        c, "SELECT heard FROM connector_listeners WHERE connector=:i", i=remote["id"]
    ).scalar()
    # Kept over a restart of the connector, which counts from zero again.
    heard = _dict(json.loads(before or "{}"))
    for kind, held in report["kinds"].items():
        old = _dict(heard.get(kind))
        heard[kind] = {k: held[k] or old.get(k) for k in ("last", "last_refused")}
    run(
        c,
        """INSERT INTO connector_listeners(connector,report,heard,updated)
        VALUES(:i,:r,:h,:t) ON CONFLICT(connector) DO UPDATE SET
        report=excluded.report,heard=excluded.heard,updated=excluded.updated""",
        i=remote["id"],
        r=text,
        h=json.dumps(heard, separators=(",", ":")),
        t=moment,
    )


# ------------------------------------------------------------------ for the console


def _states(row, intake, flows, reported) -> dict:
    """{kind: (state, sentence, port)} of each listener the connector has or should
    have. States: ready, pending, failed."""
    ports = receiver_ports.describe(row)
    names = {"own": "ready", "applied": "ready", "pending": "pending"}
    out = {}
    for kind, field in receiver_ports.FIELDS.items():
        item = ports[field]
        if item["state"] != "off":
            out[kind] = (
                names.get(item["state"], "failed"),
                item["text"],
                item["port"],
            )
    listening, failed = _dict(intake.get("listening")), _dict(intake.get("failed"))
    shown = _dict(intake.get("ports")) or listening
    for kind in ("tls", "tcp", "dhcp"):
        port = shown.get(kind) if type(shown.get(kind)) is int else None
        if kind in listening:
            protocol = KINDS[kind][1]
            out[kind] = ("ready", f"Listening on {protocol} {port}.", port)
        elif failed.get(kind) == "Not published on the host":
            continue  # a Docker host that keeps it closed: off, not broken
        elif isinstance(failed.get(kind), str):
            out[kind] = ("failed", failed[kind][:160] + ".", port)
    if flows and flows["state"] != "off":
        state = {"ready": "ready", "pending": "pending"}.get(flows["state"], "failed")
        for kind in ("netflow", "sflow"):
            port = flows["ports"].get(kind)
            text = f"Listening on UDP {port}." if state == "ready" else flows["text"]
            out[kind] = (state, text, port)
    for kind, item in reported.items():
        if kind in KINDS and kind not in out:
            if item["problem"]:
                out[kind] = ("failed", item["problem"] + ".", item["port"])
            elif item["port"]:
                text = f"Listening on {KINDS[kind][1]} {item['port']}."
                out[kind] = ("ready", text, item["port"])
    return out


def _verdict(state, held, online, t) -> str:
    """One word on what an administrator wants to know first."""
    if not online:
        return "offline"
    last, refused = held["last"] or 0, held["last_refused"] or 0
    if last > t - RECENT:
        return "receiving"
    if refused > t - HOUR and refused > last:
        return "refused"
    if state in ("failed", "pending"):
        return state
    return "quiet" if last else "silent"


EMPTY: dict = {
    "received": 0,
    "refused": 0,
    "bytes": 0,
    "last": None,
    "last_refused": None,
    "reasons": {},
    "minutes": [],
    "missed": [],
    "senders": [],
    "sender_count": 0,
}


def view(user, site="", connector=""):
    """What every connector the administrator can see receives, per kind."""
    from tenancy import require_admin

    require_admin(user)
    if user["scope"] and site and site != user["scope"]:
        raise HTTPException(403, "Site unavailable")
    t = now()
    params = {"t": user["tenant"], "s": site or "", "scope": user["scope"] or ""}
    where = """x.tenant=:t AND (:s='' OR x.site=:s) AND (:scope='' OR x.site=:scope)"""
    with db.engine.connect() as c:
        rows = [
            dict(r)
            for r in run(
                c,
                f"""SELECT {receiver_ports.COLUMNS},l.report,l.heard,l.updated AS counted
                FROM site_connectors k LEFT JOIN syslog_receivers r ON r.name=k.id
                LEFT JOIN connector_listeners l ON l.connector=k.id
                WHERE {where.replace("x.", "k.")} AND (:id='' OR k.id=:id)
                AND k.revoked IS NULL AND k.certificate IS NOT NULL
                ORDER BY k.site,k.priority,k.expires,k.id""",
                id=connector or "",
                **params,
            ).mappings()
        ]
        flows = {
            item["id"]: item
            for listed in flow_analysis._receivers(c, user, site).values()
            for item in listed
        }
        names: dict[tuple, dict] = {}
        for r in run(
            c,
            f"""SELECT x.site,x.address,x.name FROM firewalls x WHERE {where}""",
            **params,
        ):
            names[r.site, r.address] = {"name": r.name, "device": None}
        for r in run(
            c,
            f"""SELECT x.site,x.address,x.name,x.id FROM devices x WHERE {where}
            AND (x.parent IS NULL OR x.platform IN ('meraki-ms','meraki-mx'))""",
            **params,
        ):
            names[r.site, r.address] = {"name": r.name, "device": r.id}
    return {"connectors": [_describe(row, flows.get(row["id"]), names, t) for row in rows]}  # fmt: skip


def _describe(row, flows, names, t):
    from connectors import OFFLINE_SECONDS

    report = json.loads(row["report"] or "{}")
    heard = json.loads(row["heard"] or "{}")
    try:
        intake = _dict(json.loads(row["status"] or "{}"))
    except ValueError:
        intake = {}
    online = bool(row["session_id"] and (row["last_seen"] or 0) > t - OFFLINE_SECONDS)
    # Counts from before this session belong to a version that may not send any.
    counted = bool(row["counted"]) and (
        not online or row["counted"] >= (row["connected_at"] or 0)
    )
    counts = _dict(report.get("kinds")) if counted else {}
    states = _states(row, intake, flows, _dict(report.get("ports")) if counted else {})
    listed, off = [], []
    for kind, (label, protocol, enable) in KINDS.items():
        held = {**EMPTY, **_dict(counts.get(kind))}
        for key in ("last", "last_refused"):
            held[key] = held[key] or _dict(heard.get(kind)).get(key)
        if kind not in states:
            if kind not in UNLISTED:
                off.append({"kind": kind, "label": label, "text": enable})
            continue
        state, text, port = states[kind]
        reasons = [
            {"reason": k, "count": n, "help": HELP.get(k, "")}
            for k, n in sorted(held.pop("reasons").items(), key=lambda i: -i[1])
        ]
        senders = [
            {**s, **names.get((row["site"], s["address"]), {"name": None, "device": None})}
            for s in held.pop("senders")
        ]  # fmt: skip
        listed.append(
            {
                "kind": kind,
                "label": label,
                "protocol": protocol,
                "port": port,
                "state": state,
                "text": text,
                "verdict": _verdict(state, held, online, t),
                **held,
                "hour": sum(held["minutes"]),
                "hour_refused": sum(held["missed"]),
                "reasons": reasons,
                # Syslog and traps from an address that is no device are not kept.
                "senders": [
                    {**s, "unknown": not s["name"] and kind in (*SYSLOG, "snmp")}
                    for s in senders
                ],
            }
        )
    return {
        "id": row["id"],
        "name": row["name"],
        "site": row["site"],
        "address": row["lan_address"],
        "online": online,
        "last_seen": row["last_seen"],
        "counted": counted,
        "since": report.get("since") if counted else None,
        "updated": row["counted"],
        "listeners": listed,
        "off": off,
    }
