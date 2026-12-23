"""Client VPN: who is connected to the firewalls' remote access VPN (Network › Client VPN).

One list for every vendor, from two places that complete each other:

- The poll. drivers.SnmpFirewall.remote_clients reads the firewall's own list of
  connected users: Palo Alto (XML API with a key), FortiGate (REST API with a token,
  else SNMP for SSL VPN), Cisco ASA and Threat Defense (SNMP), Check Point (SNMP,
  without user names).
- The log. A firewall that sends syslog reports each connect and disconnect
  (``from_log``, called by firewall_logs.parse). For WatchGuard this is the only
  source, and for Check Point it adds the names.

A session is one row from connect to disconnect. Nothing here contacts a firewall.
"""

from __future__ import annotations

import csv
import ipaddress
import json
import re
import secrets
from collections import defaultdict

from fastapi import HTTPException

import db
import history
from db import now, run
from radius_logs import who as fold

DAY = 86400
LOST = DAY  # a session with no news for this long is taken as over
FRESH = 900  # a list read this recently is current
GRACE = 180  # between what a poll saw and a log line about the same moment
LIMIT = 100
# Firewalls whose client VPN Stratum reads, by platform.
PLATFORMS = ("panos", "fortigate", "asa", "ftd", "checkpoint", "watchguard")
# The same by the syslog format of a firewall that only sends logs.
VENDORS = {
    "paloalto": "panos",
    "fortigate": "fortigate",
    "asa": "asa",
    "checkpoint": "checkpoint",
    "watchguard": "watchguard",
}
WORDS = ("computer", "os", "client", "group", "kind")
BIG = 2**63 - 1

# ------------------------------------------------------------------ reading a log line

_IP = r"[0-9A-Fa-f.:]{3,45}"
_WATCHGUARD = re.compile(
    rf"\b((?:[\w-]+ ){{0,3}}VPN(?: with \w+)?) user (\S.{{0,120}}?) from ({_IP}) "
    rf"logged (in|out)\b(?:.{{0,20}}?virtual IP(?: address)? is ({_IP}))?"
)
_ASA_ASSIGNED = re.compile(
    rf"Group <?([^<>]*?)>? User <?([^<>]*?)>? IP <?({_IP})>? (?:IPv4 )?Address <?({_IP})>?"
    r".*assigned to session"
)
_ASA_IKE = re.compile(
    rf"Group = ([^,]*), Username = ([^,]*), IP = ({_IP}), "
    rf"Assigned private IP address ({_IP}) to remote user"
)
_ASA_ENDED = re.compile(
    rf"Group = ([^,]*), Username = ([^,]*), IP = ({_IP}), Session disconnected\. "
    r"Session Type: ([^,]*), Duration: (?:(\d+)d )?(\d+)h:(\d+)m:(\d+)s, "
    r"Bytes xmt: (\d+), Bytes rcv: (\d+), Reason: (.*)"
)
_PANOS = re.compile(r"(?:^|\s)\d,\d{4}/\d\d/\d\d \d\d:\d\d:\d\d,\w*,GLOBALPROTECT,")
_PANOS_UP = {
    "gateway-connected",
    "gateway-setup-ipsec",
    "gateway-setup-ssl",
    "gateway-switch-to-ssl",
}
_EMPTY = {"", "n/a", "(null)", "null", "none", "unknown", "0.0.0.0", "::", "-"}


def _text(value, limit=80):
    value = "".join(ch for ch in str(value or "") if ch.isprintable()).strip()
    return None if value.lower() in _EMPTY else value[:limit]


def _address(value):
    try:
        found = ipaddress.ip_address(str(value or "").strip())
    except ValueError:
        return None
    return None if found.is_unspecified else str(found)


def _count(value, high=BIG):
    try:
        found = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return found if 0 <= found <= high else None


def _item(action, username, ip, public_ip, **more):
    return {
        "action": action,
        "username": _text(username, 200),
        "ip": _address(ip),
        "public_ip": _address(public_ip),
        **more,
    }


def from_log(body: str) -> dict | None:
    """What a firewall's log line says about one client VPN user, or None.

    Action is "up" (connected), "update" (still connected) or "down".
    """
    if "VPN" in body and " logged " in body:
        found = _watchguard(body[:2048])
        if found:
            return found
    if "%ASA-" in body or "%FTD-" in body:
        return _asa(body[:2048])
    if ",GLOBALPROTECT," in body:
        return _paloalto(body[:8192])
    if "tunnel-" in body and re.search(r'\bsubtype="?vpn"?', body):
        return _fortigate(body)
    if re.search(r'action:"Log (?:In|Out)"', body):
        return _checkpoint(body)
    return None


def _watchguard(body):
    m = _WATCHGUARD.search(body)
    if not m:
        return None
    kind = re.sub(r"^(?:Mobile )?(\S+) VPN$", r"Mobile VPN with \1", m[1].strip())
    return _item(
        "up" if m[4] == "in" else "down", m[2], m[5], m[3], kind=_text(kind, 40)
    )


def _asa(body):
    m = _ASA_ASSIGNED.search(body) or _ASA_IKE.search(body)
    if m:
        kind = "IPsec" if "Username = " in body else "Cisco Secure Client"
        return _item("up", m[2], m[4], m[3], group=_text(m[1]), kind=kind)
    m = _ASA_ENDED.search(body)
    if not m or _address(m[2]) or "lan-to-lan" in m[4].lower():
        return None  # LAN-to-LAN sessions are named by their peer's address.
    days, hours, minutes, seconds = (int(v or 0) for v in m.group(5, 6, 7, 8))
    return _item(
        "down",
        m[2],
        None,
        m[3],
        group=_text(m[1]),
        seconds=days * DAY + hours * 3600 + minutes * 60 + seconds,
        out_bytes=_count(m[9]),
        in_bytes=_count(m[10]),
        reason=_text(m[11], 120),
    )


def _paloalto(body):
    """PAN-OS GLOBALPROTECT CSV in the default field order (PAN-OS 9.1.3 and later)."""
    m = _PANOS.search(body)
    if not m:
        return None
    f = next(csv.reader([body[m.start() :].strip()]))
    if len(f) < 31:
        return None
    event = f[8].strip().lower()
    if event in _PANOS_UP and f[28].strip().lower() != "failure":
        action = "up"
    elif event == "gateway-logout":
        action = "down"
    else:
        return None
    tunnel = _text(f[11], 12)
    found = _item(
        action,
        f[12],
        _address(f[17]) or f[18],
        _address(f[15]) or f[16],
        computer=_text(f[14]),
        os=_text(f"{f[22]} {f[23]}" if _text(f[23]) else f[22]),
        client=_text(f[21]),
        group=_text(f[41]) if len(f) > 41 else None,
        kind="GlobalProtect" + (f" ({tunnel})" if tunnel else ""),
    )
    if action == "down":
        found.update(
            seconds=_count(f[30], 20 * 365 * DAY) or None, reason=_text(f[25], 120)
        )
    elif not found["ip"]:
        return None  # Connected without a tunnel: an internal gateway, not VPN.
    return found


def _fortigate(body):
    from firewall_logs import _kv

    kv = _kv(body)
    action = {"tunnel-up": "up", "tunnel-stats": "update", "tunnel-down": "down"}.get(
        kv.get("action", "")
    )
    if not action:
        return None
    kind = kv.get("tunneltype", "").lower()
    user = _text(kv.get("xauthuser"), 200) or _text(kv.get("user"), 200)
    ip = _address(kv.get("assignip")) or _address(kv.get("tunnelip"))
    if kind.startswith("ssl"):
        kind = "SSL VPN (web)" if kind == "ssl-web" else "SSL VPN"
    elif user or _address(kv.get("assignip")):
        kind = "IPsec"
    else:
        return None  # A site-to-site tunnel.
    return _item(
        action,
        user,
        ip,
        kv.get("remip"),
        group=_text(kv.get("xauthgroup")) or _text(kv.get("group")),
        kind=kind,
        seconds=None if action == "up" else _count(kv.get("duration"), 20 * 365 * DAY),
        in_bytes=_count(kv.get("rcvdbyte")),
        out_bytes=_count(kv.get("sentbyte")),
        reason=_text(kv.get("reason"), 120) if action == "down" else None,
    )


def _checkpoint(body):
    """Check Point Log Exporter, syslog format: Remote Access and Mobile Access."""
    kv = {k.lower(): v for k, v in re.findall(r'(\w+):"([^"]*)"', body)}
    product = kv.get("product", "").lower()
    office = _address(kv.get("office_mode_ip"))
    # Identity Awareness and SmartConsole write "Log In" too.
    if not office and not re.search(
        r"mobile access|vpn-1|remote access|endpoint security vpn", product
    ):
        return None
    if "identity awareness" in product or "smartconsole" in product:
        return None
    if re.search(
        r"fail", kv.get("status", "") + kv.get("auth_status", ""), re.IGNORECASE
    ):
        return None
    user = kv.get("user") or kv.get("src_user_name")
    client = " ".join(filter(None, map(_text, (kv.get("client_name"), kv.get("client_version")))))  # fmt: skip
    system = " ".join(filter(None, map(_text, (kv.get("os_name"), kv.get("os_version")))))  # fmt: skip
    down = kv.get("action") == "Log Out"
    if not _text(user) and not office:
        return None
    return _item(
        "down" if down else "up",
        user,
        office,
        kv.get("src"),
        computer=_text(kv.get("host_name") or kv.get("hostname")),
        os=_text(system),
        client=_text(client),
        kind="Mobile Access" if "mobile" in product else "Remote Access",
        reason=_text(kv.get("reason"), 120) if down else None,
    )


# ------------------------------------------------------------------ keeping sessions


def who(username) -> str:
    """A user name for comparing. Check Point writes "Dana Reyes (dana.reyes)"."""
    name = str(username or "")
    inner = re.search(r"\(([^()\s]+)\)\s*$", name)
    return fold(inner[1] if inner else name)


def _open(c, source):
    return [
        dict(r)
        for r in run(
            c,
            "SELECT * FROM vpn_sessions WHERE source=:s AND ended=0 ORDER BY started,id",
            s=source,
        ).mappings()
    ]


def _find(rows, item):
    """The open session an observation is about."""
    ip, name, public = item.get("ip"), who(item.get("username")), item.get("public_ip")
    if ip:
        for r in rows:
            if r["ip"] == ip:
                return r
    if not name:
        return None
    # Without the address on one side: the same user from the same place.
    mine = [r for r in rows if r["who"] == name and not (ip and r["ip"])]
    for r in mine:
        if not public or not r["public_ip"] or r["public_ip"] == public:
            return r
    return None


def _begin(c, source, item, t, *, polled=False, ended=0, seen=None):
    seconds = item.get("seconds")
    row = {
        "id": secrets.token_hex(12),
        "tenant": source["tenant"],
        "site": source["site"],
        "source": source["source"],
        "device": source["device"],
        "username": item.get("username") or "",
        "who": who(item.get("username")),
        "ip": item.get("ip") or "",
        "public_ip": item.get("public_ip") or "",
        "computer": item.get("computer"),
        "os": item.get("os"),
        "client": item.get("client"),
        "grp": item.get("group"),
        "kind": item.get("kind"),
        "polled": int(polled),
        "started": max(0, t - seconds) if seconds is not None else t,
        "exact": int(seconds is not None or item.get("action") == "up"),
        "seen": t if seen is None else seen,
        "ended": ended,
        "reason": item.get("reason"),
        "in_bytes": item.get("in_bytes"),
        "out_bytes": item.get("out_bytes"),
    }
    run(
        c,
        f"INSERT INTO vpn_sessions({','.join(row)}) VALUES({','.join(':' + k for k in row)})",
        **row,
    )
    return row


def _keep(c, row, item, t, *, polled=False):
    """Add what an observation says to an open session. Known values are not lost."""
    new = dict(row)
    if item.get("username"):
        new["username"], new["who"] = item["username"], who(item["username"])
    for key in ("ip", "public_ip", "computer", "os", "client", "kind"):
        new[key] = item.get(key) or row[key]
    new["grp"] = item.get("group") or row["grp"]
    for key in ("in_bytes", "out_bytes"):
        if item.get(key) is not None:
            new[key] = item[key]
    if not row["exact"] and item.get("seconds") is not None:
        new.update(started=max(0, t - item["seconds"]), exact=1)
    new["seen"] = max(row["seen"], t)
    new["polled"] = int(polled or row["polled"])
    changed = {k: v for k, v in new.items() if v != row[k]}
    if changed:
        run(
            c,
            f"UPDATE vpn_sessions SET {','.join(f'{k}=:{k}' for k in changed)} WHERE id=:id",
            **changed,
            id=row["id"],
        )
    row.update(new)


def _end(c, row, t, reason=None, item=None):
    item = item or {}
    run(
        c,
        """UPDATE vpn_sessions SET ended=:t,reason=:r,in_bytes=:i,out_bytes=:o
        WHERE id=:id""",
        t=max(t, row["started"], 1),
        r=reason,
        i=row["in_bytes"] if item.get("in_bytes") is None else item["in_bytes"],
        o=row["out_bytes"] if item.get("out_bytes") is None else item["out_bytes"],
        id=row["id"],
    )


def _different(row, item):
    name = who(item.get("username"))
    return bool(name and row["who"] and name != row["who"])


def sync(c, device: dict, report: dict, t: int):
    """Record the list of connected users one poll read from a firewall."""
    source = {k: device[k] for k in ("tenant", "site")}
    source.update(source=device["id"], device=device["id"])
    clients = report.get("sessions")
    fields = {"method": report["source"], "state": report["state"], "checked": t}
    if clients is not None:
        fields["stamp"] = t
    _read(c, source, **fields)
    if clients is None:
        return
    rows = _open(c, device["id"])
    recent = [
        dict(r)
        for r in run(
            c,
            "SELECT ip,who,ended FROM vpn_sessions WHERE source=:s AND ended>=:cut",
            s=device["id"],
            cut=t - GRACE,
        ).mappings()
    ]
    present = set()
    for item in clients:
        free = [r for r in rows if r["id"] not in present]
        row = _find(free, item)
        began = None if item.get("seconds") is None else t - item["seconds"]
        if row and (
            _different(row, item) or began is not None and began > row["seen"] + 60
        ):
            # Someone else has the address now, or the user connected again since.
            _end(c, row, min(t, max(row["seen"], began or t)), "Connected again")
            rows.remove(row)
            row = None
        if row:
            _keep(c, row, item, t, polled=True)
            present.add(row["id"])
            continue
        if any(
            r["ip"] == (item.get("ip") or "")
            and (not item.get("username") or r["who"] == who(item["username"]))
            and (began is None or began <= r["ended"])
            for r in recent
        ):
            continue  # The log already reported the end while the poll was running.
        present.add(_begin(c, source, item, t, polled=True)["id"])
    if not report.get("complete"):
        return
    # FortiOS lists only SSL VPN over SNMP, so a missing IPsec user says nothing.
    whole = report["source"] == "api" or device.get("platform") != "fortigate"
    for row in rows:
        if row["id"] in present or not whole and not row["polled"]:
            continue
        if not row["polled"] and row["seen"] > t - GRACE:
            continue  # Just connected, after the poll read the list.
        _end(c, row, t)


def _read(c, source, **fields):
    sets = ",".join(f"{k}=:{k}" for k in fields)
    if run(
        c,
        f"UPDATE vpn_reads SET {sets} WHERE source=:source",
        source=source["source"],
        **fields,
    ).rowcount:
        return
    row = {**source, **fields}
    run(
        c,
        f"INSERT INTO vpn_reads({','.join(row)}) VALUES({','.join(':' + k for k in row)})",
        **row,
    )


def log(c, tenant, site, firewall, items, t):
    """Record connects and disconnects one firewall logged, oldest first."""
    if not items:
        return
    known = (
        run(
            c,
            """SELECT f.id,d.id AS device FROM firewalls f LEFT JOIN devices d
            ON d.tenant=f.tenant AND d.site=f.site AND (d.address=f.address OR d.name=f.name)
            WHERE f.id=:i ORDER BY CASE WHEN d.address=f.address THEN 0 ELSE 1 END""",
            i=firewall,
        )
        .mappings()
        .first()
    )
    device = known["device"] if known else None
    source = {
        "tenant": tenant,
        "site": site,
        "source": device or firewall,
        "device": device,
    }
    _read(c, source, logged=t)
    rows = _open(c, source["source"])
    for item in items:
        at = min(item.get("stamp") or t, t)
        row = _find(rows, item)
        if item["action"] == "down":
            if row and not _different(row, item):
                _end(c, row, at, item.get("reason"), item)
                rows.remove(row)
            elif item.get("seconds") and not _ended_lately(c, source, item, at):
                # It began before Stratum listened. Its length is in the log line.
                _begin(c, source, item, at, ended=at)
            continue
        if row and _different(row, item):
            _end(c, row, at, "Address given to another user")
            rows.remove(row)
            row = None
        if row:
            _keep(c, row, item, at)
        else:
            rows.append(_begin(c, source, item, at))


def _ended_lately(c, source, item, at):
    return bool(
        run(
            c,
            """SELECT 1 FROM vpn_sessions WHERE source=:s AND who=:w
            AND ended>=:cut AND ended<=:end""",
            s=source["source"],
            w=who(item.get("username")),
            cut=at - GRACE,
            end=at + GRACE,
        ).first()
    )


def forget(c, source: str):
    """Drop everything about a firewall that left the site."""
    run(c, "DELETE FROM vpn_sessions WHERE source=:s", s=source)
    run(c, "DELETE FROM vpn_reads WHERE source=:s", s=source)


def prune(c, t=None):
    t = t or now()
    run(
        c,
        """UPDATE vpn_sessions SET ended=seen,reason='No more news of it'
        WHERE ended=0 AND seen<:lost""",
        lost=t - LOST,
    )
    return run(
        c,
        "DELETE FROM vpn_sessions WHERE ended>0 AND ended<:cut",
        cut=t - history.seconds("vpn"),
    ).rowcount


# ------------------------------------------------------------------ the page


def _where(user, site):
    if user["scope"] and site and site != user["scope"]:
        raise HTTPException(403, "Site unavailable")
    return (
        "x.tenant=:tenant AND (:scope='' OR x.site=:scope) AND (:site='' OR x.site=:site)",
        {"tenant": user["tenant"], "scope": user["scope"] or "", "site": site or ""},
    )


def _row(r, names, t):
    live = not r["ended"] and r["seen"] > t - LOST
    until = t if live else r["ended"] or r["seen"]
    return {
        "id": r["id"],
        "username": r["username"] or None,
        "who": r["who"],
        "ip": r["ip"] or None,
        "public_ip": r["public_ip"] or None,
        "computer": r["computer"],
        "os": r["os"],
        "client": r["client"],
        "group": r["grp"],
        "kind": r["kind"],
        "firewall": names.get(r["source"], ""),
        "source": r["source"],
        "device": r["device"],
        "site": r["site"],
        "started": r["started"],
        "started_exact": bool(r["exact"]),
        "last_seen": r["seen"],
        "ended": None if live else until,
        "reason": r["reason"],
        "seconds": max(0, until - r["started"]),
        "in_bytes": r["in_bytes"],
        "out_bytes": r["out_bytes"],
    }


def _firewalls(c, user, site, t):
    """Every firewall whose client VPN Stratum can read, and how reading it goes."""
    where, params = _where(user, site)
    reads = {
        r["source"]: r
        for r in run(
            c, f"SELECT x.* FROM vpn_reads x WHERE {where}", **params
        ).mappings()
    }
    marks = ",".join(f"'{p}'" for p in PLATFORMS)
    polled = run(
        c,
        f"""SELECT x.id,x.name,x.site,x.platform,x.address,x.latest FROM devices x
        WHERE {where} AND x.platform IN ({marks}) ORDER BY x.site,x.name""",
        **params,
    ).mappings()
    out, taken = [], set()
    for d in polled:
        try:
            latest = json.loads(d["latest"] or "{}")
        except ValueError:
            latest = {}
        read = reads.get(d["id"]) or {}
        taken |= {(d["site"], d["address"]), (d["site"], d["name"])}
        out.append(
            {
                "id": d["id"],
                "device": d["id"],
                "name": d["name"],
                "site": d["site"],
                "platform": d["platform"],
                "answering": latest.get("status") in ("online", "partial"),
                "counted": (latest.get("health") or {}).get("remote_users"),
                "method": read.get("method") or None,
                "state": read.get("state") or None,
                "read": read.get("stamp") or None,
                "fresh": bool(read.get("stamp", 0) > t - FRESH),
                "logged": read.get("logged") or None,
            }
        )
    for f in run(
        c,
        f"""SELECT x.id,x.name,x.site,x.address,x.vendor FROM firewalls x
        WHERE {where} ORDER BY x.site,x.name""",
        **params,
    ).mappings():
        known = {(f["site"], f["address"]), (f["site"], f["name"])} & taken
        read = reads.get(f["id"]) or {}
        platform = VENDORS.get(f["vendor"])
        if known or not platform and not read:
            continue
        out.append(
            {
                "id": f["id"],
                "device": None,
                "name": f["name"],
                "site": f["site"],
                "platform": platform or "firewall",
                "answering": None,
                "counted": None,
                "method": None,
                "state": None,
                "read": None,
                "fresh": False,
                "logged": read.get("logged") or None,
            }
        )
    return out


def _names(c, tenant):
    return {
        r.id: r.name
        for table in ("firewalls", "devices")
        for r in run(c, f"SELECT id,name FROM {table} WHERE tenant=:t", t=tenant)
    }


def _timeline(rows, since, until, step):
    """How many were connected at the end of each step, and the most at any moment."""
    points, changes = [], defaultdict(int)
    spans = [(max(r.started, since), r.ended or until + 1) for r in rows]
    for began, ended in spans:
        changes[began] += 1
        changes[ended] -= 1
    most = peak_at = level = 0
    moments = sorted(changes)
    i = 0
    at = since - since % step + step
    while at <= until + step:
        while i < len(moments) and moments[i] < min(at, until + 1):
            level += changes[moments[i]]
            if level > most:
                most, peak_at = level, moments[i]
            i += 1
        points.append({"at": at - step, "connected": level})
        if at > until:
            break
        at += step
    return points, most, peak_at


def overview(user, site="", hours=24):
    """Who is connected in numbers, the firewalls read, and the course of the period."""
    hours = max(1, min(int(hours), 24 * 90))
    t = now()
    since = t - hours * 3600
    step = 300 if hours <= 24 else 3600 if hours <= 24 * 7 else 6 * 3600
    where, params = _where(user, site)
    with db.engine.connect() as c:
        spans = run(
            c,
            f"""SELECT x.started,CASE WHEN x.ended=0 AND x.seen<=:lost THEN x.seen
            ELSE x.ended END AS ended FROM vpn_sessions x WHERE {where} AND x.started<=:t
            AND ((x.ended=0 AND x.seen>:since) OR x.ended>:since)""",
            lost=t - LOST,
            t=t,
            since=since,
            **params,
        ).all()
        live = {
            r.source: r
            for r in run(
                c,
                f"""SELECT x.source,COUNT(*) AS n FROM vpn_sessions x
                WHERE {where} AND x.ended=0 AND x.seen>:lost GROUP BY x.source""",
                lost=t - LOST,
                **params,
            )
        }
        users = run(
            c,
            f"""SELECT COUNT(DISTINCT x.tenant||'/'||CASE WHEN x.who='' THEN x.ip ELSE x.who END)
            FROM vpn_sessions x WHERE {where} AND x.ended=0 AND x.seen>:lost""",
            lost=t - LOST,
            **params,
        ).scalar()
        firewalls = _firewalls(c, user, site, t)
    for f in firewalls:
        f["connected"] = live[f["id"]].n if f["id"] in live else 0
    points, most, peak_at = _timeline(spans, since, t, step)
    return {
        "connected": sum(r.n for r in live.values()),
        "users": users or 0,
        "peak": most,
        "peak_at": peak_at or None,
        "timeline": points,
        "since": since,
        "until": t,
        "step": step,
        "hours": hours,
        "days": int(history.days("vpn")),
        "firewalls": firewalls,
        "clients_hidden": bool(user.get("monitor_only")),
        "generated": t,
    }


def _like(q):
    q = q.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{q}%"


def listing(user, site="", state="active", q="", firewall="", limit=LIMIT):
    """Sessions: who is or was connected, newest first."""
    from tenancy import require_clients

    require_clients(user)
    if state not in ("active", "ended", "all"):
        raise HTTPException(422, "Unknown state")
    where, params = _where(user, site)
    t = now()
    lost = {"lost": t - LOST}
    live = "x.ended=0 AND x.seen>:lost"
    everyone = f"SELECT x.who,x.public_ip FROM vpn_sessions x WHERE {where} AND {live} AND x.who<>'' AND x.public_ip<>''"
    chosen = where
    asked = dict(params)
    if state != "all":
        chosen += f" AND {'' if state == 'active' else 'NOT '}({live})"
        asked.update(lost)
    if firewall:
        chosen += " AND x.source=:firewall"
        asked["firewall"] = firewall[:64]
    q = (q or "").strip()[:128]
    if q:
        columns = (
            "username",
            "who",
            "ip",
            "public_ip",
            "computer",
            "os",
            "grp",
            "kind",
        )
        chosen += (
            " AND ("
            + " OR ".join(
                f"LOWER(COALESCE(x.{k},'')) LIKE :find ESCAPE '\\'" for k in columns
            )
            + ")"
        )
        asked["find"] = _like(q)
    order = "x.started DESC,x.id" if state == "active" else "x.seen DESC,x.id"
    limit = max(1, min(int(limit), 1000))
    with db.engine.connect() as c:
        total = run(
            c, f"SELECT COUNT(*) FROM vpn_sessions x WHERE {chosen}", **asked
        ).scalar()
        rows = (
            run(
                c,
                f"SELECT x.* FROM vpn_sessions x WHERE {chosen} ORDER BY {order} LIMIT :n",
                n=limit,
                **asked,
            )
            .mappings()
            .all()
        )
        places = defaultdict(set)
        for r in run(c, everyone, **params, **lost):
            places[r.who].add(r.public_ip)
        names = _names(c, user["tenant"])
    found = [_row(r, names, t) for r in rows]
    for r in found:
        # Connected from more than one public address at once: a second device, or
        # someone else with the password.
        others = places[r["who"]] - {r["public_ip"]} if not r["ended"] else set()
        r["elsewhere"] = sorted(others)[:5]
    return {
        "sessions": found,
        "total": total,
        "state": state,
        "generated": t,
    }


def lookup(c, tenant, site="", ips=(), who="", computer="", limit=50):
    """Sessions of an assigned address, a user or a computer name, newest first.

    For other pages, such as a client's profile. VPN clients have no MAC address. The
    caller checks that the user may see client details."""
    tests, params = [], {}
    for i, ip in enumerate(list(ips)[:50]):
        tests.append(f"x.ip=:ip{i}")
        params[f"ip{i}"] = ip
    if who:
        tests.append("x.who=:who")
        params["who"] = fold(who)
    if computer:
        tests.append("LOWER(COALESCE(x.computer,''))=:computer")
        params["computer"] = computer.strip().lower()
    if not tests:
        return []
    t = now()
    rows = (
        run(
            c,
            f"""SELECT x.* FROM vpn_sessions x WHERE x.tenant=:tenant
            AND (:site='' OR x.site=:site) AND ({" OR ".join(tests)})
            ORDER BY x.seen DESC,x.id LIMIT :n""",
            tenant=tenant,
            site=site or "",
            n=limit,
            **params,
        )
        .mappings()
        .all()
    )
    names = _names(c, tenant) if rows else {}
    return [_row(r, names, t) for r in rows]
