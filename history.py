"""Long history: what every poll adds up to over weeks, months and years.

A poll result is large and is kept for days (``samples``). This module adds each one
to small rows per device (migration 096): per 5 minutes as the poll is stored, and from
those per hour and per day, a few minutes later. Charts read the finest rows that cover
their period, so a year is as quick to draw as a day.

Kept per row are the poll results by status; the device's own figures (processor,
memory, clients, UPS load and others, ``FIGURES``); the traffic of each port that was
up; and the traffic of each virtual adapter. A port that is missing from a row was down.

Client traffic (``talkers.py``) is added up per hour and day in ``client_traffic``.

It also holds how long every kind of history is kept, which a platform administrator
changes in Settings › History. Nothing here contacts a device.
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time

from fastapi import HTTPException
from pydantic import BaseModel, Field

import backups
import db
from db import now, run

LOG = logging.getLogger(__name__)
FINE, HOUR, DAY = 300, 3600, 86400
POINTS = 400  # the most points a chart gets
SPANS = 5 * 366 * 24  # the longest period, in hours

# ------------------------------------------------------------------ how long


class Kind(BaseModel):
    title: str
    text: str
    tables: tuple[tuple[str, str, int], ...]  # table, time column, step or 0
    compact: int  # default days with the bundled or onboard database
    roomy: int  # default days with an external PostgreSQL server
    low: int
    high: int
    env: str = ""


KINDS = {
    "polls": Kind(
        title="Full poll results",
        text="Every poll as the device answered it. Link history and recommendations read it. The largest by far.",
        tables=(("samples", "stamp", 0), ("esxi_traffic", "stamp", 0)),
        compact=7,
        roomy=7,
        low=1,
        high=400,
        env="STRATUM_SAMPLE_DAYS",
    ),
    "detail": Kind(
        title="Devices and ports, every 5 minutes",
        text="Port traffic, processor, memory, clients and more, for looking closely at a past day.",
        tables=(("history", "bucket", FINE),),
        compact=14,
        roomy=30,
        low=3,
        high=400,
    ),
    "hourly": Kind(
        title="Devices and ports, hourly",
        text="The same figures per hour, with the highest value in each.",
        tables=(("history", "bucket", HOUR),),
        compact=180,
        roomy=730,
        low=35,
        high=1830,
    ),
    "daily": Kind(
        title="Devices and ports, daily",
        text="The same figures per day, for trends over years.",
        tables=(("history", "bucket", DAY),),
        compact=1830,
        roomy=1830,
        low=90,
        high=3660,
    ),
    "clients": Kind(
        title="Client traffic",
        text="What each client sent and received per day. The hours of the last 35 days are kept as well.",
        tables=(("client_traffic", "bucket", DAY),),
        compact=180,
        roomy=730,
        low=35,
        high=1830,
    ),
    "internet": Kind(
        title="Internet connections",
        text="Availability, latency, jitter, packet loss and outages of every site and WAN link.",
        tables=(
            ("site_ping_history", "bucket", 0),
            ("wan_history", "bucket", 0),
            ("site_outages", "ended", 0),
        ),
        compact=400,
        roomy=1830,
        low=30,
        high=3660,
    ),
    "signal": Kind(
        title="Wi-Fi signal of each client",
        text="One reading per client and poll.",
        tables=(("client_observations", "stamp", 0),),
        compact=1,
        roomy=7,
        low=1,
        high=30,
    ),
    "issues": Kind(
        title="Ended issues",
        text="Issues that are over, with the changes behind them, and restarts of devices. Open issues always stay.",
        tables=(
            ("issues", "closed", 0),
            ("issue_changes", "stamp", 0),
            ("device_restarts", "seen", 0),
        ),
        compact=90,
        roomy=400,
        low=7,
        high=1830,
    ),
    "incidents": Kind(
        title="Incidents",
        text="Overview › Incidents: what happened together at a site, with its notes. What still goes on always stays.",
        tables=(("incidents", "last_at", 0), ("incident_events", "last", 0)),
        compact=400,
        roomy=1830,
        low=30,
        high=3660,
    ),
    "syslog": Kind(
        title="Syslog and traps",
        text="Every message devices sent.",
        tables=(("syslog_messages", "stamp", 0),),
        compact=30,
        roomy=30,
        low=1,
        high=400,
        env="STRATUM_SYSLOG_DAYS",
    ),
    "firewall": Kind(
        title="Firewall logs",
        text="Connections, DNS lookups and applications per 10 minutes, and firewall events.",
        tables=(
            ("firewall_flows", "bucket", 0),
            ("firewall_dns", "bucket", 0),
            ("firewall_apps", "bucket", 0),
            ("firewall_events", "stamp", 0),
        ),
        compact=7,
        roomy=30,
        low=1,
        high=400,
        env="STRATUM_FIREWALL_DAYS",
    ),
    "flows": Kind(
        title="Flow analysis",
        text="Talkers, applications and conversations per interface and hour, from NetFlow and sFlow. Two days are also kept per 5 minutes.",
        tables=(("flow_usage", "bucket", HOUR),),
        compact=30,
        roomy=90,
        low=3,
        high=400,
    ),
    "decrypted": Kind(
        title="Decrypted traffic",
        text="Security › Decrypted traffic and Intrusion detection: who used which site, per 10 minutes, and what was found. Never the contents.",
        tables=(
            ("decrypted_usage", "bucket", 0),
            ("decrypted_findings", "last_seen", 0),
            ("intrusion_matches", "last_seen", 0),
            ("intrusion_gaps", "ended", 0),
        ),
        compact=7,
        roomy=30,
        low=1,
        high=90,
    ),
    "dns": Kind(
        title="DNS lookups",
        text="Security › DNS lookups: which client asked a DNS server with a DHCP/DNS agent for which name, per hour, the names on a threat list, and what DNS blocking stopped.",
        tables=(
            ("dns_lookups", "bucket", 0),
            ("dns_threats", "last_seen", 0),
            ("dns_blocked", "last_seen", 0),
        ),
        compact=7,
        roomy=30,
        low=1,
        high=400,
    ),
    "authentication": Kind(
        title="Network sign-ins",
        text="The Authentication pages: sign-ins that passed or failed per 10 minutes, sessions that ended, and the checks of RADIUS servers.",
        tables=(
            ("radius_events", "bucket", 0),
            ("radius_checks", "bucket", 0),
        ),
        compact=30,
        roomy=90,
        low=3,
        high=400,
    ),
    "calls": Kind(
        title="Call quality",
        text="Troubleshooting › Call quality: who was on a voice or video call, when, and how well each minute went. Never what was said.",
        tables=(("calls", "last_at", 0),),
        compact=30,
        roomy=90,
        low=1,
        high=400,
    ),
    "behavior": Kind(
        title="Normal behavior of devices",
        text="Security › Suspicious clients: how much each device sends and how many addresses it contacts, per hour, and which services it uses. What is unusual is compared with this.",
        tables=(
            ("behavior_hours", "bucket", 0),
            ("behavior_services", "last_seen", 0),
            ("behavior_findings", "last_seen", 0),
        ),
        compact=30,
        roomy=60,
        low=14,
        high=180,
    ),
    "decoys": Kind(
        title="Decoys",
        text="Stratum Deception: which address touched a fake service, when, and what it tried. Never what was typed there.",
        tables=(("decoy_hits", "last_seen", 0), ("decoy_visits", "at", 0)),
        compact=90,
        roomy=400,
        low=7,
        high=1830,
    ),
    "vpn": Kind(
        title="Client VPN",
        text="Who was connected to a firewall's client VPN, from where and for how long. Connected users always stay.",
        tables=(("vpn_sessions", "seen", 0),),
        compact=90,
        roomy=400,
        low=7,
        high=1830,
    ),
    "connectors": Kind(
        title="Stratum Relay traffic",
        text="What each Stratum Relay sent the hub, per 10 minutes.",
        tables=(("connector_traffic", "bucket", 0),),
        compact=35,
        roomy=400,
        low=8,
        high=1830,
    ),
    "connector_days": Kind(
        title="Stratum Relay traffic, daily",
        text="What each Stratum Relay sent and received per day, by type. The projected traffic of a site is based on it.",
        tables=(("connector_days", "bucket", 0),),
        compact=400,
        roomy=1830,
        low=35,
        high=3660,
    ),
    "synthetics": Kind(
        title="Synthetic monitoring",
        text="Every check at every site per hour, and each slow or failed run. All runs are kept for three days.",
        tables=(("synthetic_hours", "bucket", 0), ("synthetic_results", "at", 0)),
        compact=180,
        roomy=400,
        low=7,
        high=1830,
    ),
    "places": Kind(
        title="Where clients were",
        text="Each stay of a client on a port, access point or host, with its IP address. Search looks here.",
        tables=(("client_places", "last_seen", 0),),
        compact=90,
        roomy=400,
        low=7,
        high=1830,
    ),
    "scopes": Kind(
        title="DHCP scope use",
        text="How many addresses of each DHCP scope were in use, per hour.",
        tables=(("dhcp_usage", "bucket", 0),),
        compact=400,
        roomy=1830,
        low=30,
        high=1830,
    ),
    "configs": Kind(
        title="Configuration versions",
        text="Saved configurations. The newest 10 of every device and versions marked Keep always stay.",
        tables=(("config_versions", "stamp", 0),),
        compact=1830,
        roomy=1830,
        low=30,
        high=3660,
    ),
    "audit": Kind(
        title="Audit log",
        text="Who signed in, and who changed what. Shown on Administration › Audit log.",
        tables=(("audit", "stamp", 0),),
        compact=1830,
        roomy=1830,
        low=365,
        high=3660,
    ),
    "reports": Kind(
        title="Weekly reports",
        text="The PDF reports of every organization.",
        tables=(("reports", "created", 0), ("report_files", "", 0)),
        compact=400,
        roomy=1830,
        low=30,
        high=3660,
    ),
    "events": Kind(
        title="System log",
        text="Stratum's own warnings, errors and key events.",
        tables=(("app_events", "stamp", 0),),
        compact=30,
        roomy=30,
        low=1,
        high=400,
        env="STRATUM_EVENT_DAYS",
    ),
}
CLIENT_HOURS = 35 * DAY  # hourly client rows: enough for a 30-day view


def external():
    """Whether the main database is a server of its own, with room for more."""
    try:
        return db.remote(getattr(db.engine, "primary", db.engine).url)
    except Exception:  # noqa: BLE001 - only picks a default
        return False


def default(name):
    kind = KINDS[name]
    try:
        days = float(os.environ[kind.env])
        if 0 < days < float("inf"):
            return min(kind.high, max(kind.low, days))
    except (KeyError, ValueError):
        pass
    return kind.roomy if external() else kind.compact


_held: dict = {"until": 0.0, "engine": None, "days": {}}
_lock = threading.Lock()


def forget():
    """Read the settings again at the next use."""
    _held["engine"] = None


def chosen():
    """The days an administrator chose, by name, read again every minute.

    The first read waits, because pruning by a default could remove history someone
    chose to keep. Later ones are done by one caller while the others use what is held."""
    if _held["engine"] is db.engine and time.monotonic() < _held["until"]:
        return _held["days"]
    with _lock:
        first = _held["engine"] is not db.engine
        if not first and time.monotonic() < _held["until"]:
            return _held["days"]
        _held["until"] = time.monotonic() + 60
        if first:
            _held["days"] = _read_days()
            _held["engine"] = db.engine
            return _held["days"]
    try:
        _held["days"] = _read_days()
    except Exception:  # noqa: BLE001 - the last known choice stands
        LOG.warning("History settings could not be read again")
    return _held["days"]


def _read_days():
    with db.engine.connect() as c:
        return dict(run(c, "SELECT name,days FROM history_settings").all())


def days(name):
    kind = KINDS[name]
    picked = chosen().get(name)
    return default(name) if picked is None else min(kind.high, max(kind.low, picked))


def seconds(name):
    return int(days(name) * DAY)


# ------------------------------------------------------------------ what a poll adds

# name: where a poll result has it. The first that is a number counts.
FIGURES = {
    "cpu": (
        ("health", "cpu"),
        ("esxi", "cpu_pct"),
        ("unifi_member", "cpu_pct"),
        ("fortiswitch", "cpu"),
    ),
    "memory": (
        ("health", "memory"),
        ("esxi", "memory_pct"),
        ("unifi_member", "memory_pct"),
        ("fortiswitch", "memory"),
    ),
    "disk": (("health", "disk"),),
    "sessions": (("health", "sessions"),),
    "tunnels": (("health", "tunnels"),),
    "remote_users": (("health", "remote_users"),),
    "clients": (
        ("clients",),
        ("unifi_member", "clients"),
        ("meraki_member", "clients"),
        ("fortinet", "wireless_clients"),
    ),
    "aps": (("joined_aps",),),
    "learned": (("learned_count",),),
    "machines": (("esxi", "running"),),
    "load": (("ups", "load"),),
    "charge": (("ups", "charge"),),
    "watts": (("ups", "watts"),),
    "runtime": (("ups", "runtime"),),
    "battery_temp": (("ups", "battery_temp"),),
    "in_volts": (("ups", "in_volts"),),
    "poe": (),  # watts of all stack members together, see figures()
    "device_rx": (("unifi_member", "rx_bps"),),
    "device_tx": (("unifi_member", "tx_bps"),),
}
UP = ("up", "connected")
STATUSES = ("online", "partial", "error")


def _number(value):
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    return value if 0 <= value < 2**62 else None


def figures(result):
    """{name: [readings, sum, highest, lowest]} of one poll result."""
    found = {}
    for name, places in FIGURES.items():
        for place in places:
            value = result
            for key in place:
                value = value.get(key) if isinstance(value, dict) else None
            value = _number(value)
            if value is not None:
                value = round(value, 1)
                found[name] = [1, value, value, value]
                break
    ports = result.get("ports")
    if isinstance(ports, list) and ports:
        up = sum(_up(p) for p in ports)
        found["ports_up"] = [1, up, up, up]
    units = [u for u in result.get("poe") or [] if isinstance(u, dict)]
    used = {str(u.get("unit")): _number(u.get("used")) for u in units}
    if used and None not in used.values():
        total = round(sum(used.values()), 1)
        found["poe"] = [1, total, total, total]
        if len(used) > 1:  # each member has a budget of its own (capacity.py)
            for unit, watts in used.items():
                found["poe/" + unit] = [1, watts, watts, watts]
    unifi = result.get("unifi")
    for r in (unifi.get("dhcp") if isinstance(unifi, dict) else None) or []:
        used = _number(r.get("used"))
        if used is not None:  # addresses in use in one range (capacity.py)
            found["dhcp/" + str(r["scope"])] = [1, used, used, used]
    return found


def _up(port):
    return isinstance(port, dict) and str(port.get("state") or "").lower() in UP


def port_figures(result):
    """{port: [readings, in, out, highest in, highest out, polls up, speed]}, in bits
    per second. Ports that were down and carried nothing are left out."""
    from recommendations import speed_bps

    found = {}
    for p in result.get("ports") or []:
        if not isinstance(p, dict) or not isinstance(p.get("port"), str):
            continue
        rx, tx = _number(p.get("rx_bps")), _number(p.get("tx_bps"))
        up = int(_up(p))
        if not up and not rx and not tx:
            continue
        known = rx is not None or tx is not None
        rx, tx = round(rx or 0), round(tx or 0)
        try:
            speed = round(speed_bps(p.get("speed")) or 0)
        except (TypeError, ValueError):
            speed = 0
        found[p["port"][:80]] = [int(known), rx, tx, rx, tx, up, speed]
    return found


def merge_figures(into, more):
    for name, (n, total, high, low) in more.items():
        held = into.get(name)
        if held is None:
            into[name] = [n, total, high, low]
        else:
            held[0] += n
            held[1] = round(held[1] + total, 1)
            held[2], held[3] = max(held[2], high), min(held[3], low)
    return into


def merge_ports(into, more):
    for name, new in more.items():
        held = into.get(name)
        if held is None:
            into[name] = list(new)
            continue
        for i in (0, 1, 2, 5):
            held[i] += new[i]
        held[3], held[4] = max(held[3], new[3]), max(held[4], new[4])
        held[6] = new[6] or held[6]  # the latest known speed
    return into


MERGE = {"metrics": merge_figures, "ports": merge_ports, "adapters": merge_ports}


def adapter_figures(data, covered):
    """A row of virtual.py's traffic as adapters. Weighted by the seconds it covers."""
    from virtual import KB

    found = {}
    for name, (rx, tx, rx_max, tx_max) in data.items():
        rx, tx, rx_max, tx_max = (
            round((n or 0) * KB) for n in (rx, tx, rx_max, tx_max)
        )
        found[name] = [covered, rx * covered, tx * covered, rx_max, tx_max, 0, 0]
    return found


def _dump(value):
    return json.dumps(value, separators=(",", ":")) if value else None


def _load(value):
    return json.loads(value) if value else {}


def _write(c, device, step, bucket, counts, parts, rolled, replace="excluded"):
    run(
        c,
        """INSERT INTO history(device,step,bucket,online,partial,error,metrics,ports,adapters,rolled)
        VALUES(:d,:s,:b,:online,:partial,:error,:metrics,:ports,:adapters,:rolled)
        ON CONFLICT(device,step,bucket) DO """
        + (
            "NOTHING"
            if replace is None
            else """UPDATE SET online=excluded.online,
        partial=excluded.partial,error=excluded.error,metrics=excluded.metrics,
        ports=excluded.ports,adapters=excluded.adapters,rolled=excluded.rolled"""
        ),
        d=device,
        s=step,
        b=bucket,
        rolled=rolled,
        **dict(zip(STATUSES, counts, strict=True)),
        **{k: _dump(parts.get(k)) for k in MERGE},
    )


def add(c, device, stamp, *, status=None, result=None, adapters=None):
    """Add one poll to its 5 minutes. A device is polled by one worker at a time."""
    bucket = stamp - stamp % FINE
    held = (
        run(
            c,
            """SELECT online,partial,error,metrics,ports,adapters FROM history
            WHERE device=:d AND step=:s AND bucket=:b""",
            d=device,
            s=FINE,
            b=bucket,
        )
        .mappings()
        .first()
    )
    counts = [held[k] if held else 0 for k in STATUSES]
    parts = {k: _load(held[k]) if held else {} for k in MERGE}
    _count(counts, parts, status, result, adapters)
    _write(c, device, FINE, bucket, counts, parts, 0)


def _count(counts, parts, status, result, adapters):
    if status in STATUSES:
        counts[STATUSES.index(status)] += 1
    # Old values that come with a failed poll are not a new reading.
    if isinstance(result, dict) and status in ("online", "partial"):
        merge_figures(parts["metrics"], figures(result))
        merge_ports(parts["ports"], port_figures(result))
    if adapters:
        merge_ports(parts["adapters"], adapters)


def poll(c, device, stamp, payload, status):
    """From poll.store_sample. History must never cost the poll result."""
    try:
        with c.begin_nested():
            add(c, device, stamp, status=status, result=json.loads(payload))
    except Exception:  # noqa: BLE001
        LOG.warning("Long history of a poll skipped")


def traffic(c, device, stamp, data, covered):
    """From virtual.record, inside its own savepoint."""
    if data and covered:
        add(c, device, stamp, adapters=adapter_figures(data, covered))


# ------------------------------------------------------------------ the worker


def _add_up(rows):
    counts, parts = [0, 0, 0], {k: {} for k in MERGE}
    for r in rows:
        for i, k in enumerate(STATUSES):
            counts[i] += r[k]
        for k, merge in MERGE.items():
            merge(parts[k], _load(r[k]))
    return counts, parts


def _rows(c, device, step, start, end):
    return (
        run(
            c,
            """SELECT bucket,online,partial,error,metrics,ports,adapters FROM history
            WHERE device=:d AND step=:s AND bucket>=:a AND bucket<:b ORDER BY bucket""",
            d=device,
            s=step,
            a=start,
            b=end,
        )
        .mappings()
        .all()
    )


def roll(limit=None):
    """Add changed 5-minute rows into their hour and day. Safe to repeat: an hour or
    day is always worked out again from all of its rows."""
    done = 0
    with db.engine.connect() as c:
        waiting = [
            r[0] for r in run(c, "SELECT DISTINCT device FROM history WHERE rolled=0")
        ]
    for device in waiting[:limit]:
        with db.engine.begin() as c:
            # Marked first. A poll that adds to a row after this marks it again.
            hours = sorted(
                {
                    r[0] - r[0] % HOUR
                    for r in run(
                        c,
                        """UPDATE history SET rolled=1 WHERE device=:d AND step=:s
                        AND rolled=0 RETURNING bucket""",
                        d=device,
                        s=FINE,
                    )
                }
            )
            for step, part, starts in (
                (HOUR, FINE, hours),
                (DAY, HOUR, sorted({h - h % DAY for h in hours})),
            ):
                for start in starts:
                    rows = _rows(c, device, part, start, start + step)
                    _write(c, device, step, start, *_add_up(rows), 1)
        done += 1
    return done


INSERTED = (
    "ON CONFLICT(device,step,bucket,client) DO UPDATE SET rx=excluded.rx,tx=excluded.tx"
)


def roll_clients(t=None):
    """Client bytes per hour and day, from the day of detail talkers.py keeps."""
    from talkers import KEEP

    t = t or now()
    with db.engine.begin() as c:
        last = progress(c, "clients")
        whole = progress(c, "clients_whole")
        # Hours still complete in talker_usage. Once a day all of them are added up
        # again, which also takes in what an onboard fallback collected.
        first = t - KEEP + HOUR
        first += -first % HOUR
        full = not last or not whole or t - int(whole) >= DAY - HOUR
        start = first if full else max(first, int(last) - int(last) % HOUR - HOUR)
        if not full and start > t:
            return
        run(
            c,
            f"""INSERT INTO client_traffic(device,step,bucket,client,rx,tx)
            SELECT device,{HOUR},stamp-stamp%{HOUR},client,SUM(rx),SUM(tx) FROM talker_usage
            WHERE stamp>=:a GROUP BY 1,3,4 {INSERTED}""",
            a=start,
        )
        run(
            c,
            f"""INSERT INTO client_traffic(device,step,bucket,client,rx,tx)
            SELECT device,{DAY},bucket-bucket%{DAY},client,SUM(rx),SUM(tx) FROM client_traffic
            WHERE step={HOUR} AND bucket>=:a GROUP BY 1,3,4 {INSERTED}""",
            a=start - start % DAY,
        )
        run(
            c,
            """INSERT INTO client_names(device,client,identity,last_seen)
            SELECT u.device,u.client,MAX(u.identity),u.stamp FROM talker_usage u
            JOIN (SELECT device,client,MAX(stamp) AS stamp FROM talker_usage
              WHERE stamp>=:a GROUP BY device,client) n
            ON n.device=u.device AND n.client=u.client AND n.stamp=u.stamp
            WHERE u.stamp>=:a GROUP BY u.device,u.client,u.stamp
            ON CONFLICT(device,client) DO UPDATE SET identity=excluded.identity,
            last_seen=excluded.last_seen""",
            a=start,
        )
        note(c, "clients", t)
        if full:
            note(c, "clients_whole", t)


def progress(c, name):
    return run(c, "SELECT value FROM history_progress WHERE name=:n", n=name).scalar()


def note(c, name, value):
    run(
        c,
        """INSERT INTO history_progress(name,value) VALUES(:n,:v)
        ON CONFLICT(name) DO UPDATE SET value=excluded.value""",
        n=name,
        v=str(value),
    )


def fill(pause=0.02):
    """Once: add up the polls stored before this version, one device at a time.

    Only 5-minute rows that do not exist yet are written, so polls that arrive
    meanwhile are never counted twice."""
    with db.engine.begin() as c:
        held = progress(c, "filled")
        if held == "done":
            return 0
        until = progress(c, "fill_until")
        if until is None:
            until = now() - now() % FINE
            note(c, "fill_until", until)
        devices = [
            r[0]
            for r in run(
                c, "SELECT id FROM devices WHERE id>:a ORDER BY id", a=held or ""
            )
        ]
    start = now() - min(seconds("polls"), seconds("detail"))
    import dbfailover

    for device in devices:
        if dbfailover.mode() != "primary":
            return 0  # Goes on where it stopped at a later turn.
        _fill_device(device, start, int(until), pause)
    with db.engine.begin() as c:
        note(c, "filled", "done")
    return len(devices)


def _fill_device(device, start, until, pause):
    while start < until:
        end = min(until, start - start % (6 * HOUR) + 6 * HOUR)
        with db.engine.begin() as c:
            key = {"d": device, "a": start, "b": end}
            polls = run(
                c,
                """SELECT stamp,status,payload FROM samples
                WHERE device=:d AND stamp>=:a AND stamp<:b ORDER BY stamp""",
                **key,
            ).all()
            machines = run(
                c,
                """SELECT stamp,seconds,data FROM esxi_traffic
                WHERE device=:d AND stamp>=:a AND stamp<:b ORDER BY stamp""",
                **key,
            ).all()
            buckets: dict = {}

            def spot(stamp, held=buckets):
                return held.setdefault(
                    stamp - stamp % FINE, ([0, 0, 0], {k: {} for k in MERGE})
                )

            for r in polls:
                try:
                    result = json.loads(r.payload)
                    _count(
                        *spot(r.stamp), r.status or result.get("status"), result, None
                    )
                except (ValueError, TypeError, AttributeError):
                    continue
            for r in machines:
                _count(
                    *spot(r.stamp),
                    None,
                    None,
                    adapter_figures(json.loads(r.data), r.seconds),
                )
            for bucket, (counts, parts) in buckets.items():
                _write(c, device, FINE, bucket, counts, parts, 0, replace=None)
            if end >= until:
                note(c, "filled", device)
        start = end
        time.sleep(pause)  # polls come first


def _prune(table, column, cut, *, where="", batch=6 * HOUR, batches=400):
    """Delete oldest first in short, separately committed batches."""
    removed = 0
    for _ in range(batches):
        with db.engine.begin() as c:
            oldest = run(
                c, f"SELECT MIN({column}) FROM {table} WHERE 1=1 {where}"
            ).scalar()
            if oldest is None or oldest >= cut:
                break
            removed += run(
                c,
                f"DELETE FROM {table} WHERE {column}<:upper {where}",
                upper=min(cut, oldest + batch),
            ).rowcount
    return removed


def prune(t=None):
    """What is past its time. Poll results, issues, syslog, firewall logs and the
    system log are pruned by the modules that write them."""
    import behavior
    import call_quality
    import decoys
    import incidents
    import reports
    import timeline
    import vpn_clients  # imports this module; resolve at call time

    t = t or now()
    removed = 0
    for name, step in (("detail", FINE), ("hourly", HOUR), ("daily", DAY)):
        removed += _prune(
            "history",
            "bucket",
            t - seconds(name),
            where=f"AND step={step}",
            batch=max(6 * HOUR, 7 * step),
        )
    for name, step in (("hourly", HOUR), ("daily", DAY)):
        removed += _prune(
            "link_history",
            "bucket",
            t - seconds(name),
            where=f"AND step={step}",
            batch=7 * step,
        )
    removed += _prune(
        "client_traffic", "bucket", t - CLIENT_HOURS, where=f"AND step={HOUR}"
    )
    removed += _prune(
        "client_traffic",
        "bucket",
        t - seconds("clients"),
        where=f"AND step={DAY}",
        batch=7 * DAY,
    )
    with db.engine.begin() as c:
        run(
            c,
            "DELETE FROM client_names WHERE last_seen<:cut",
            cut=t - seconds("clients") - DAY,
        )
        removed += backups.prune(c, t - seconds("configs"))
        removed += reports.prune(c, t - seconds("reports"))
        removed += vpn_clients.prune(c, t)
        removed += decoys.prune(c, t)
        removed += behavior.prune(c, t)
        removed += call_quality.prune(c, t)
        removed += timeline.prune(c, t - seconds("issues"))
        removed += incidents.prune(c, t - seconds("incidents"))
    removed += _prune("audit", "stamp", t - seconds("audit"), batch=30 * DAY)
    with db.engine.begin() as c:
        for table, column, _ in KINDS["internet"].tables:
            removed += run(
                c,
                f"DELETE FROM {table} WHERE {column}<:cut",
                cut=t - seconds("internet"),
            ).rowcount
    return removed


_rolled = 0.0


def work():
    """One turn of the history worker (poll.history_worker), every five minutes."""
    global _rolled
    import dbfailover
    import timeline

    if dbfailover.mode() != "primary":
        # The onboard fallback only collects. Its rows are added up after they
        # have been sent to the main database.
        return
    timeline.fill()
    fill()
    if time.monotonic() - _rolled >= 850 or not _rolled:
        roll()
        roll_clients()
        _rolled = time.monotonic()
    prune()


# ------------------------------------------------------------------ reading


def window(hours, end=0):
    """Start, end and row size for a period: the finest rows that still cover it."""
    t = now()
    end = min(t, int(end)) if end else t
    start = end - hours * HOUR
    for step, name, longest in ((FINE, "detail", 50), (HOUR, "hourly", 100 * 24)):
        if hours <= longest and start >= t - seconds(name) - DAY:
            break
    else:
        step = DAY
    return start - start % step, end, step


def _device(c, user, uid):
    row = (
        run(
            c,
            """SELECT id,name,site,platform,latest FROM devices WHERE id=:d AND tenant=:tenant
            AND (:scope='' OR site=:scope)""",
            d=uid,
            tenant=user["tenant"],
            scope=user["scope"] or "",
        )
        .mappings()
        .first()
    )
    if not row:
        raise HTTPException(404, "Device not found")
    return row


def _interval():
    return max(30, int(os.getenv("INTERVAL", "120")))


def _merged(rows, start, end, step, part):
    """Rows put together so that a chart gets at most POINTS steps."""
    wide = step * max(1, -(-(end - start) // step // POINTS))
    merge = MERGE[part]
    groups: dict = {}
    for r in rows:
        at = start + (r["bucket"] - start) // wide * wide
        counts, held = groups.setdefault(at, ([0, 0, 0], {}))
        for i, k in enumerate(STATUSES):
            counts[i] += r[k]
        merge(held, _load(r[part]))
    return wide, sorted(groups.items())


def _percentile(values, share=95):
    values = sorted(values)
    return values[min(len(values) - 1, len(values) * share // 100)] if values else None


def device(user, uid, hours, end=0):
    """Every figure of one device over the period, and which ports have history."""
    with db.engine.connect() as c:
        d = _device(c, user, uid)
        start, end, step = window(hours, end)
        rows = _rows(c, uid, step, start, end + 1)
    wide, groups = _merged(rows, start, end, step, "metrics")
    hidden = {"clients", "learned"} if user.get("monitor_only") else set()
    names = [
        n
        for n in (*FIGURES, "ports_up")
        if n not in hidden and any(n in held for _, (_, held) in groups)
    ]
    series: dict = {n: [] for n in names}
    for at, (_, held) in groups:
        for n in names:
            if n in held:
                count, total, high, low = held[n]
                series[n].append(
                    {"at": at, "avg": round(total / count, 1), "max": high, "min": low}
                )
    ports: dict = {}
    for r in rows:
        merge_ports(ports, _load(r["ports"]))
    counts = [sum(r[k] for r in rows) for k in STATUSES]
    return {
        "id": uid,
        "name": d["name"],
        "start": start,
        "end": end,
        "step": wide,
        "polls": [
            {"at": at, **dict(zip(STATUSES, n, strict=True))} for at, (n, _) in groups
        ],
        "availability": _share(counts),
        "series": series,
        "ports": _ranked(ports, rows, step, limit=600),
    }


def _share(counts):
    total = sum(counts)
    if not total:
        return None
    # Never round a failed poll away.
    share = 100 * (total - counts[2]) / total
    return 100.0 if not counts[2] else min(99.99, round(share, 2))


def _covered(readings, step):
    """Seconds a row's readings stand for. A 5-minute row has two or three of them."""
    return min(step + _interval(), readings * _interval())


def _ranked(ports, rows, step, limit):
    """Average, peak and volume of each port that reported a rate, busiest first."""
    volume: dict = {}
    for r in rows:
        for name, p in _load(r["ports"]).items():
            if p[0]:
                spent = _covered(p[0], step)
                held = volume.setdefault(name, [0, 0])
                held[0] += p[1] / p[0] * spent / 8
                held[1] += p[2] / p[0] * spent / 8
    out = []
    for name, (n, rx, tx, rx_max, tx_max, _, speed) in ports.items():
        if not n:
            continue
        into, sent = volume[name]
        out.append(
            {
                "port": name,
                "rx": round(rx / n),
                "tx": round(tx / n),
                "rx_max": rx_max,
                "tx_max": tx_max,
                "speed": speed or None,
                "rx_bytes": round(into),
                "tx_bytes": round(sent),
            }
        )
    out.sort(key=lambda p: -(p["rx_bytes"] + p["tx_bytes"]))
    return out[:limit]


def _lines(groups, name):
    points = []
    for at, (_, held) in groups:
        p = held.get(name)
        if p and p[0]:
            points.append(
                {
                    "at": at,
                    "rx": round(p[1] / p[0]),
                    "tx": round(p[2] / p[0]),
                    "rx_max": p[3],
                    "tx_max": p[4],
                }
            )
    return points


def port(user, uid, name, hours, end=0):
    """Traffic of one port over the period, with its average, peak and 95th percentile."""
    with db.engine.connect() as c:
        d = _device(c, user, uid)
        start, end, step = window(hours, end)
        rows = _rows(c, uid, step, start, end + 1)
    only = [
        {**r, "ports": _dump({k: v for k, v in _load(r["ports"]).items() if k == name})}
        for r in rows
    ]
    wide, groups = _merged(only, start, end, step, "ports")
    total: dict = {}
    fine: list = []
    polls = 0
    for r in only:
        polls += r["online"] + r["partial"]
        held = _load(r["ports"])
        merge_ports(total, held)
        if name in held and held[name][0]:
            fine.append([held[name][i] / held[name][0] for i in (1, 2)])
    figures_ = next(iter(_ranked(total, only, step, 1)), None)
    if figures_:
        figures_ |= {
            "rx_p95": round(_percentile([f[0] for f in fine])),
            "tx_p95": round(_percentile([f[1] for f in fine])),
            "up": round(100 * min(1, total[name][5] / polls), 2) if polls else None,
        }
    return {
        "id": uid,
        "name": d["name"],
        "port": name,
        "start": start,
        "end": end,
        "step": wide,
        "rows": step,
        "points": _lines(groups, name),
        "summary": figures_,
    }


def machine(c, uid, vm, hours):
    """The adapters of a virtual machine (or the host's own), as virtual.traffic has it."""
    start, end, step = window(hours)
    rows = _rows(c, uid, step, start, end + 1)
    wide, groups = _merged(rows, start, end, step, "adapters")
    prefix = vm + "/"
    names = sorted({n for _, (_, held) in groups for n in held if n.startswith(prefix)})
    return {
        "start": start,
        "end": end,
        "step": wide,
        "adapters": {n[len(prefix) :]: _lines(groups, n) for n in names},
    }


def _scoped(c, user, site, step, start, end, columns):
    """Rows of every device in view, one device after the other."""
    if user["scope"] and site and site != user["scope"]:
        raise HTTPException(403, "Site unavailable")
    return run(
        c.execution_options(stream_results=True),
        f"""SELECT h.device,h.bucket,{columns} FROM history h JOIN devices d ON d.id=h.device
        WHERE d.tenant=:tenant AND (:scope='' OR d.site=:scope) AND (:site='' OR d.site=:site)
        AND h.step=:step AND h.bucket>=:a AND h.bucket<=:b""",
        tenant=user["tenant"],
        scope=user["scope"] or "",
        site=site or "",
        step=step,
        a=start,
        b=end,
    )


def _ranking(hours, end):
    """Tables over many devices read daily rows from a week on, hourly ones before."""
    start, end, step = window(hours, end)
    if hours >= 7 * 24:
        step = DAY
    elif step == FINE:
        step = HOUR
    return start - start % step, end, step


def _inventory(c, user, site):
    return {
        r["id"]: r
        for r in run(
            c,
            """SELECT id,name,site,platform,latest FROM devices WHERE tenant=:tenant
            AND (:scope='' OR site=:scope) AND (:site='' OR site=:site)""",
            tenant=user["tenant"],
            scope=user["scope"] or "",
            site=site or "",
        ).mappings()
    }


SORTS = {
    "traffic": lambda p: p["rx_bytes"] + p["tx_bytes"],
    "average": lambda p: p["use"] or 0,
    "peak": lambda p: p["use_max"] or 0,
}


def interfaces(user, site="", hours=168, end=0, sort="traffic", limit=50):
    """The busiest ports over the period, with the change from the period before."""
    start, end, step = _ranking(hours, end)
    before = start - hours * HOUR
    compare = hours <= 92 * 24
    now_: dict = {}
    volume: dict = {}
    past: dict = {}
    with db.engine.connect() as c:
        known = _inventory(c, user, site)
        for r in _scoped(
            c, user, site, step, before if compare else start, end, "h.ports"
        ):
            for name, p in _load(r.ports).items():
                if not p[0]:
                    continue
                key = (r.device, name)
                spent = _covered(p[0], step) / 8 / p[0]
                if r.bucket < start:
                    held = past.setdefault(key, [0, 0])
                    held[0] += p[0]
                    held[1] += p[1] + p[2]
                    continue
                held = volume.setdefault(key, [0, 0])
                held[0] += p[1] * spent
                held[1] += p[2] * spent
                merge_ports(now_, {key: p})
    out = []
    for key, (n, rx, tx, rx_max, tx_max, _, speed) in now_.items():
        # Average rates are compared, not totals: the period that runs now is often
        # part of a day longer, and the one before may only be recorded in part.
        polls, carried = past.get(key) or (0, 0)
        old = carried / polls if polls else 0
        out.append(
            {
                "device": key[0],
                "port": key[1],
                "rx": round(rx / n),
                "tx": round(tx / n),
                "rx_max": rx_max,
                "tx_max": tx_max,
                "rx_bytes": round(volume[key][0]),
                "tx_bytes": round(volume[key][1]),
                "speed": speed or None,
                "use": round(100 * max(rx, tx) / n / speed, 1) if speed else None,
                "use_max": round(100 * max(rx_max, tx_max) / speed, 1)
                if speed
                else None,
                "change": round(100 * ((rx + tx) / n - old) / old) if old else None,
            }
        )
    count = len(out)
    out = sorted(out, key=SORTS[sort], reverse=True)[:limit]
    latest: dict = {}
    for p in out:
        d = known[p["device"]]
        if p["device"] not in latest:
            latest[p["device"]] = _load(d["latest"])
        info = latest[p["device"]]
        p["device_name"], p["site"] = d["name"], d["site"]
        p["description"] = next(
            (
                x.get("description")
                for x in info.get("ports") or []
                if x.get("port") == p["port"]
            ),
            None,
        )
        p["neighbor"] = next(
            (
                x.get("remote_name")
                for x in info.get("neighbors") or []
                if x.get("port") == p["port"]
            ),
            None,
        )
    return {
        "start": start,
        "end": end,
        "count": count,
        "devices": len({k[0] for k in now_}),
        "interfaces": out,
    }


def overview(user, site="", hours=168, end=0):
    """How every device did over the period: answered polls, and its own figures."""
    start, end, step = _ranking(hours, end)
    found: dict = {}
    with db.engine.connect() as c:
        known = _inventory(c, user, site)
        for r in _scoped(
            c,
            user,
            site,
            step,
            start,
            end,
            "h.online,h.partial,h.error,h.metrics",
        ):
            counts, held = found.setdefault(r.device, ([0, 0, 0], {}))
            for i, k in enumerate(STATUSES):
                counts[i] += getattr(r, k)
            merge_figures(held, _load(r.metrics))
    hidden = {"clients", "learned"} if user.get("monitor_only") else set()
    out = []
    for uid, (counts, held) in found.items():
        d = known[uid]
        out.append(
            {
                "id": uid,
                "name": d["name"],
                "site": d["site"],
                "platform": d["platform"],
                "polls": sum(counts),
                "failed": counts[2],
                "availability": _share(counts),
                "figures": {
                    k: {"avg": round(v[1] / v[0], 1), "max": v[2]}
                    for k, v in held.items()
                    if k not in hidden and not k.startswith("dhcp/")
                },
            }
        )
    out.sort(key=lambda d: 100 if d["availability"] is None else d["availability"])
    return {"start": start, "end": end, "devices": out}


def activity(c, user, site, hours):
    """Poll results in 24 equal steps, for periods longer than polls are kept."""
    step = HOUR if hours <= 31 * 24 and seconds("hourly") >= hours * HOUR else DAY
    end = now()
    width = -(-hours * HOUR // 24 // step) * step
    last = end - end % step + step
    start = last - 24 * width
    buckets = [
        {"start": start + i * width, "online": 0, "partial": 0, "error": 0}
        for i in range(24)
    ]
    for index, *counts in run(
        c,
        """SELECT (h.bucket-:a)/:width,SUM(h.online),SUM(h.partial),SUM(h.error)
        FROM history h JOIN devices d ON d.id=h.device
        WHERE d.tenant=:tenant AND (:scope='' OR d.site=:scope) AND (:site='' OR d.site=:site)
        AND h.step=:step AND h.bucket>=:a GROUP BY 1""",
        a=start,
        width=width,
        step=step,
        tenant=user["tenant"],
        scope=user["scope"] or "",
        site=site,
    ):
        if 0 <= index < 24:
            buckets[index].update(zip(STATUSES, map(int, counts), strict=True))
    return buckets


# ------------------------------------------------------------------ clients


def _client_window(hours, end=0):
    t = now()
    end = min(t, int(end)) if end else t
    start = end - hours * HOUR
    step = HOUR if hours <= 31 * 24 and start >= t - CLIENT_HOURS else DAY
    return start - start % step, end, step


CLIENT_ROWS = """FROM client_traffic u JOIN devices d ON d.id=u.device
    WHERE d.tenant=:tenant AND (:scope='' OR d.site=:scope) AND (:site='' OR d.site=:site)
    AND u.step=:step AND u.bucket>=:a AND u.bucket<=:b"""


def clients(user, site="", hours=168, end=0, limit=25):
    """The clients with the most traffic, in the shape of talkers.top, and a timeline."""
    import talkers

    if user["scope"] and site and site != user["scope"]:
        raise HTTPException(403, "Site unavailable")
    start, end, step = _client_window(hours, end)
    key = {
        "tenant": user["tenant"],
        "scope": user["scope"] or "",
        "site": site or "",
        "step": step,
        "a": start,
        "b": end,
    }
    wide = step * max(1, -(-(end - start) // step // 60))
    admin = user["role"] == "admin"
    cipher = db.vault()
    with db.engine.connect() as c:
        ranked = run(
            c,
            f"""SELECT u.client,SUM(u.rx) AS rx,SUM(u.tx) AS tx {CLIENT_ROWS}
            GROUP BY u.client ORDER BY SUM(u.rx)+SUM(u.tx) DESC LIMIT :limit""",
            limit=limit,
            **key,
        ).all()
        total = run(
            c,
            f"""SELECT COALESCE(SUM(u.rx),0),COALESCE(SUM(u.tx),0),COUNT(DISTINCT u.client),
            COUNT(DISTINCT u.device) {CLIENT_ROWS}""",
            **key,
        ).one()
        timeline = [
            {"at": int(at), "rx": int(rx), "tx": int(tx), "clients": n}
            for at, rx, tx, n in run(
                c,
                f"""SELECT :a+(u.bucket-:a)/:wide*:wide AS at,SUM(u.rx),SUM(u.tx),
                COUNT(DISTINCT u.client) {CLIENT_ROWS} GROUP BY 1 ORDER BY 1""",
                wide=wide,
                **key,
            )
        ]
        found = []
        for r in ranked:
            who = (
                run(
                    c,
                    """SELECT n.device,d.name,d.site,n.identity,n.last_seen FROM client_names n
                    JOIN devices d ON d.id=n.device WHERE n.client=:client AND d.tenant=:tenant
                    AND (:scope='' OR d.site=:scope) AND (:site='' OR d.site=:site)
                    ORDER BY n.last_seen DESC LIMIT 1""",
                    client=r.client,
                    tenant=key["tenant"],
                    scope=key["scope"],
                    site=key["site"],
                )
                .mappings()
                .first()
            )
            identity = (
                json.loads(cipher.decrypt(who["identity"].encode()))
                if who
                else {"kind": "wired", "mac": None, "ip": None, "name": None}
            )
            found.append(
                {
                    "id": r.client,
                    **talkers.mask(identity, admin),
                    "device": who and who["device"],
                    "device_name": who and who["name"],
                    "site": who and who["site"],
                    "rx": int(r.rx),
                    "tx": int(r.tx),
                    "last": who and who["last_seen"],
                    "rx_bps": None,
                    "tx_bps": None,
                }
            )
    return {
        "hours": hours,
        "start": start,
        "end": end,
        "step": wide,
        "clients": found,
        "total": {"rx": int(total[0]), "tx": int(total[1])},
        "client_count": total[2],
        "reporting_devices": total[3],
        "timeline": timeline,
    }


def client(user, uid, site="", hours=168, end=0):
    """What one client sent and received over the period."""
    start, end, step = _client_window(hours, end)
    wide = step * max(1, -(-(end - start) // step // 60))
    with db.engine.connect() as c:
        points = [
            {"at": int(at), "rx": int(rx), "tx": int(tx)}
            for at, rx, tx in run(
                c,
                f"""SELECT :a+(u.bucket-:a)/:wide*:wide AS at,SUM(u.rx),SUM(u.tx)
                {CLIENT_ROWS} AND u.client=:client GROUP BY 1 ORDER BY 1""",
                client=uid,
                wide=wide,
                tenant=user["tenant"],
                scope=user["scope"] or "",
                site=site or "",
                step=step,
                a=start,
                b=end,
            )
        ]
    return {"id": uid, "start": start, "end": end, "step": wide, "points": points}


# ------------------------------------------------------------------ settings


class Settings(BaseModel):
    # Days by name. None goes back to the default.
    days: dict[str, int | None] = Field(min_length=1, max_length=len(KINDS))


def _sizes(c):
    """Bytes on disk by table. SQLite only knows the size of the whole file."""
    if c.dialect.name != "postgresql":
        pages = run(c, "PRAGMA page_count").scalar() or 0
        return {}, pages * (run(c, "PRAGMA page_size").scalar() or 0)
    tables = sorted({t[0] for k in KINDS.values() for t in k.tables})
    found = dict(
        run(
            c,
            """SELECT relname,pg_total_relation_size(oid) FROM pg_class
            WHERE relnamespace=(SELECT oid FROM pg_namespace WHERE nspname=current_schema())
            AND relkind='r' AND relname=ANY(:names)""",
            names=tables,
        ).all()
    )
    return found, run(c, "SELECT pg_database_size(current_database())").scalar()


def public(user):
    from tenancy import require_admin

    require_admin(user, platform=True)
    forget()
    picked = chosen()
    t = now()
    with db.engine.connect() as c:
        sizes, whole = _sizes(c)
        saved = {
            r.name: r for r in run(c, "SELECT name,actor,updated FROM history_settings")
        }
        filled = progress(c, "filled")
        out = []
        for name, kind in KINDS.items():
            oldest = []
            for table, column, step in kind.tables:
                if not column:
                    continue  # Goes with the table before it.
                where = f" WHERE step={step}" if step else ""
                first = run(c, f"SELECT MIN({column}) FROM {table}{where}").scalar()
                if first:
                    oldest.append(int(first) // (1000 if table == "app_events" else 1))
            shared = kind.tables[0][0] == "history"
            size = sum(sizes.get(x[0], 0) for x in kind.tables) if sizes else None
            row = saved.get(name)
            out.append(
                {
                    "name": name,
                    "title": kind.title,
                    "text": kind.text,
                    "days": days(name),
                    "default": default(name),
                    "chosen": name in picked,
                    "low": kind.low,
                    "high": kind.high,
                    "oldest": min(oldest, default=None),
                    # The three sizes of row share one table: shown once, with the first.
                    "bytes": None if shared and name != "detail" else size,
                    "actor": row.actor if row else None,
                    "updated": row.updated if row else None,
                }
            )
    return {
        "kinds": out,
        "database_bytes": whole,
        "engine": db.engine.dialect.name,
        "external": external(),
        "filling": filled != "done",
        "stamp": t,
    }


def save(user, data):
    from tenancy import audit, require_admin

    require_admin(user, platform=True)
    for name, value in data.days.items():
        kind = KINDS.get(name)
        if kind is None:
            raise HTTPException(422, "Unknown kind of history")
        if value is not None and not kind.low <= value <= kind.high:
            raise HTTPException(
                422, f"{kind.title}: choose {kind.low} to {kind.high} days"
            )
    with db.engine.begin() as c:
        for name, value in data.days.items():
            if value is None:
                run(c, "DELETE FROM history_settings WHERE name=:n", n=name)
            else:
                run(
                    c,
                    """INSERT INTO history_settings(name,days,actor,updated)
                    VALUES(:n,:d,:a,:t) ON CONFLICT(name) DO UPDATE SET days=excluded.days,
                    actor=excluded.actor,updated=excluded.updated""",
                    n=name,
                    d=value,
                    a=user["name"],
                    t=now(),
                )
            words = "the default" if value is None else f"{value} days"
            audit(c, user, f"keep history for {words}", KINDS[name].title)
    forget()
    return public(user)
