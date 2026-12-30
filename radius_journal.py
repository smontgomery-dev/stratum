"""The RADIUS log: everything Authentication knows, as one list a person can read.

Each line is one sentence ("dana.reyes could not sign in at sw-floor2, port Gi1/0/5:
wrong user name or password, 3 times") with the user, the device, its IP address, the
place and the server beside it. The lines come from what radius_auth.py stores:

- ``failed`` and ``passed``: sign-ins, from the RADIUS server's log or a switch,
- ``started`` and ``ended``: sessions, from RADIUS accounting,
- ``server``: a switch or the connector's health check lost or regained a server.

Nothing is stored here, so the log goes back as far as those records are kept
(history.py, "Network sign-ins"). Like every page with user names it needs more than
monitor-only access. A download is recorded in the audit log.
"""

from __future__ import annotations

import csv
import hashlib
import io
import re
from datetime import UTC, datetime

from fastapi import HTTPException

import db
import radius_auth as auth
from db import now, run
from radius_logs import REASONS

HOUR = 3600
KINDS = ("", "failed", "passed", "session", "server")
LIMIT = 200
MOST = 1000  # lines in one answer
EXPORT = 20_000  # lines in one download
METHODS = {"dot1x": "802.1X", "mab": "its MAC address", "web": "a web page"}
ORIGINS = {
    "ise": "Cisco ISE log",
    "clearpass": "Aruba ClearPass log",
    "nps": "Microsoft NPS log",
    "freeradius": "FreeRADIUS log",
    "packetfence": "PacketFence log",
    "switch": "switch log",
}
# As shortPort in diagram.js writes them, so a port reads the same everywhere.
_PORTS = (
    ("ethernet", "Eth"),
    ("gigabitethernet", "Gi"),
    ("tengigabitethernet", "Te"),
    ("twentyfivegige", "Twe"),
    ("twogigabitethernet", "Tw"),
    ("fivegigabitethernet", "Fi"),
    ("fortygigabitethernet", "Fo"),
    ("hundredgige", "Hu"),
    ("port-channel", "Po"),
)


# ------------------------------------------------------------------ words


def short_port(name: str) -> str:
    for long, short in _PORTS:
        if name.lower().startswith(long):
            return short + name[len(long) :]
    return name


def lasted(seconds) -> str:
    """As the console says it: 45 s, 12 min, 3 h 5 min, 2 days 4 h."""
    s = max(0, round(seconds or 0))
    if s < 90:
        return f"{s} s"
    if s < 5400:
        return f"{round(s / 60)} min"
    if s < 172_800:
        hours, minutes = divmod(round(s / 60), 60)
        return f"{hours} h {minutes} min"
    days, hours = divmod(round(s / HOUR), 24)
    return f"{days} days {hours} h"


def _lower(text: str) -> str:
    """For the middle of a sentence. RADIUS and MAC stay as they are."""
    return text[:1].lower() + text[1:] if text[1:2].islower() else text


def subject(row) -> str:
    """Who or what a line is about, by the name people know."""
    if row["account"] == "computer":
        return f"Computer {row['name']}"
    if row["name"]:
        return row["name"]
    if row["client"]:
        return f"Device {row['client']}"
    if not row["mac"]:
        return "An unnamed device"
    made = f"{row['vendor']} device" if row["vendor"] else "Device"
    return f"{made} {row['mac']}"


def where(row) -> str:
    """ ", at sw-floor2, port Gi1/0/5" without the leading comma, or empty."""
    if row.get("ssid"):
        return f"on Wi-Fi {row['ssid']}" + (f", {row['ap']}" if row.get("ap") else "")
    if not row["nas_name"]:
        return ""
    port = f", port {short_port(row['port'])}" if row["port"] else ""
    return f"at {row['nas_name']}{port}"


def _join(*parts) -> str:
    return " ".join(p for p in parts if p)


def _times(hits) -> str:
    return f", {hits} times" if hits > 1 else ""


def _id(*parts) -> str:
    return hashlib.sha256("\0".join(map(str, parts)).encode()).hexdigest()[:16]


# ------------------------------------------------------------------ lines


def _signin(r, row) -> dict:
    failed = row["outcome"] == "failed"
    title, text, fix = REASONS.get(r["reason"], REASONS["other"])
    if failed:
        words = f"could not sign in {where(row)}".rstrip()
        sentence = f"{subject(row)} {words}: {_lower(title)}{_times(row['hits'])}."
    else:
        how = METHODS.get(row["method"], "")
        sentence = (
            _join(subject(row), "signed in", where(row), how and f"with {how}")
            + _times(row["hits"])
            + "."
        )
    return row | {
        "id": _id(*(r[k] for k in _EVENT_KEY)),
        "kind": row["outcome"],
        "text": sentence,
        "about": text if failed else "",
        "fix": fix if failed else "",
        "source": ORIGINS.get(row["origin"], "RADIUS server log"),
    }


_EVENT_KEY = ("site", "bucket", "outcome", "who", "mac", "nas", "port", "reason", "server")  # fmt: skip


def _session(row, kind) -> dict:
    if kind == "started":
        sentence = _join(subject(row), "connected", where(row)) + "."
    else:
        after = f"after {lasted(row['seconds'])}"
        cause = f": {_lower(row['cause'])}" if row["cause"] else ""
        sentence = _join(subject(row), "disconnected", where(row), after) + f"{cause}."
    return row | {
        "id": f"{row['id']}-{kind}",
        "kind": kind,
        "at": row[kind],
        "first": row[kind],
        "hits": 1,
        "text": sentence,
        "about": "",
        "fix": "",
        "source": "RADIUS accounting",
    }


def _server_line(key, at, site, text, *, bad, about="", fix="", **more) -> dict:
    return {
        "id": _id(*key), "kind": "server", "bad": bad, "at": at, "first": at, "hits": 1,
        "site": site, "text": text, "about": about, "fix": fix,
        "name": "", "realm": "", "account": "none", "user": "", "who": "", "mac": "",
        "client": "", "vendor": "", "ip": "", "ip_from": "", "nas": "", "nas_name": "", "device": None,
        "port": "", "server": "", "source": "", **more,
    }  # fmt: skip


def _outages(c, user, site, since) -> list[dict]:
    """What switches logged about RADIUS servers that stopped answering them."""
    condition, params = auth._where(user, site, "x")
    names = auth._server_names(c, user["tenant"])
    lines = []
    for r in run(
        c,
        f"""SELECT x.* FROM radius_outages x WHERE {condition}
        AND (x.started>=:since OR x.ended>=:since) ORDER BY x.started DESC,x.id
        LIMIT {MOST}""",
        since=since,
        **params,
    ).mappings():
        name = names.get((r["site"], r["server"]), r["server"])
        server = f"RADIUS server {name}" if name else "any RADIUS server"
        switch = r["device_name"] or "A switch"
        more = {
            "nas_name": r["device_name"],
            "device": r["device"],
            "server": name,
            "source": "switch log",
        }
        if r["started"] >= since:
            lines.append(
                _server_line(
                    (r["id"], "started"),
                    r["started"],
                    r["site"],
                    f"{switch} got no answer from {server}.",
                    bad=True,
                    about="The switch moved on to its next RADIUS server, if it has one. "
                    "Without another server nobody new can sign in there.",
                    fix="Check that the server runs, and the way between the two.",
                    **more,
                )
            )
        if r["ended"] >= since and r["ended"]:
            again = f"RADIUS server {name}" if name else "a RADIUS server"
            lines.append(
                _server_line(
                    (r["id"], "ended"),
                    r["ended"],
                    r["site"],
                    f"{switch} gets answers from {again} again after "
                    f"{lasted(r['ended'] - r['started'])}.",
                    bad=False,
                    **more,
                )
            )
    return lines


def _health(c, user, site, since) -> list[dict]:
    """When the connector's own checks of a server began to fail and passed again. The
    checks are kept per five minutes, so the times are that exact."""
    condition, params = auth._where(user, site, "x")
    held: dict = {}
    for r in run(
        c,
        f"""SELECT x.id,x.site,x.name,k.bucket,k.sent,k.answered FROM radius_servers x
        JOIN radius_checks k ON k.server=x.id WHERE {condition} AND k.bucket>=:from
        ORDER BY x.id,k.bucket""",
        **{"from": since - HOUR},
        **params,
    ):
        held.setdefault((r.id, r.site, r.name), []).append(r)
    lines = []
    for (uid, place, name), buckets in held.items():
        began, silent, told = 0, 0, False
        for b in buckets:
            if not b.answered:
                began, silent = began or b.bucket, silent + b.sent
            # One or two checks without an answer are not worth a line, as on the
            # servers page.
            if began and not told and silent >= auth.FAILS:
                told = True
                if began >= since:
                    lines.append(
                        _server_line(
                            (uid, began, "down"),
                            began,
                            place,
                            f"RADIUS server {name} stopped passing the health check.",
                            bad=True,
                            about="The Stratum Relay's own checks got no answer, or an "
                            "answer with another shared secret.",
                            fix="Authentication, RADIUS servers and certificates says "
                            "what the last check found.",
                            server=name,
                            source="health check",
                        )
                    )
            if b.answered:
                if told and b.bucket >= since:
                    lines.append(
                        _server_line(
                            (uid, b.bucket, "up"),
                            b.bucket,
                            place,
                            f"RADIUS server {name} passes the health check again after "
                            f"about {lasted(b.bucket - began)}.",
                            bad=False,
                            server=name,
                            source="health check",
                        )
                    )
                began, silent, told = 0, 0, False
    return lines


# ------------------------------------------------------------------ reading


def _search(c, user, q) -> tuple[str, str, dict]:
    """Conditions on radius_events and radius_sessions for a search text. A MAC
    address, an IP address and a device's name find the same device's lines."""
    text, mac = auth._query(q)
    if mac:
        return " AND x.mac=:mac", " AND x.mac=:mac", {"mac": mac}
    if not text:
        return "", "", {}
    params: dict = {
        "find": auth._like(text),
        "t": user["tenant"],
        "scope": user["scope"] or "",
    }
    address = auth._address(text)
    if address:
        # The device that had the address at the time of the line, or a switch or
        # server with that address.
        params["v"] = address
        held = auth.HELD.format(then="")
        signin = f"""x.nas=:v OR x.server=:v OR EXISTS(SELECT 1 FROM radius_sessions s
            WHERE s.tenant=x.tenant AND s.site=x.site AND s.mac=x.mac AND x.mac<>''
            AND (s.ip=:v OR s.ip6=:v) AND s.started<=x.seen_last+{auth.SETTLE}
            AND (s.ended=0 OR s.ended>=x.seen_first))
            OR EXISTS(SELECT 1 FROM client_places p WHERE p.tenant=x.tenant
            AND p.site=x.site AND p.mac=x.mac AND p.ip=:v
            AND p.since<=x.seen_last+{auth.SETTLE} AND p.last_seen>=x.seen_first)"""
        return f" AND ({signin})", f" AND (x.nas=:v OR {held})", params
    columns = ("who", "user_name", "mac", "port", "nas_name", "nas")
    known = """ OR x.mac IN (SELECT mac FROM client_aliases WHERE tenant=:t
        AND (:scope='' OR site=:scope) AND LOWER(name) LIKE :find ESCAPE '\\') OR x.mac IN (SELECT mac
        FROM client_identities WHERE tenant=:t AND (:scope='' OR site=:scope)
        AND LOWER(hostname) LIKE :find ESCAPE '\\')
        OR x.nas IN (SELECT address FROM devices WHERE tenant=:t AND site=x.site
        AND LOWER(name) LIKE :find ESCAPE '\\')"""
    # "wrong password" is Stratum's own wording, not something that is stored.
    said = [k for k, words in REASONS.items() if text.lower() in words[0].lower()]
    for i, k in enumerate(said):
        params[f"r{i}"] = k
    reasons = (
        f" OR (x.outcome='failed' AND x.reason IN ({','.join(f':r{i}' for i in range(len(said)))}))"
        if said
        else ""
    )
    signin = auth._where_text("x", (*columns, "detail", "policy")) + known + reasons
    session = (
        auth._where_text("x", (*columns, "ip", "ip6", "ssid", "ap", "vlan", "cause"))
        + known
    )
    return f" AND ({signin})", f" AND ({session})", params


def _known(condition, params) -> dict:
    """Only the parameters a statement names; a database refuses the others."""
    names = set(re.findall(r":([a-z_0-9]+)", condition))
    return {k: v for k, v in params.items() if k in names}


def _read(c, user, site, hours, kind, q, limit, t) -> dict:
    """The newest lines, and how many there are of each kind."""
    condition, scope = auth._where(user, site, "x")
    since = t - hours * HOUR
    signin, session, params = _search(c, user, q)
    count = {"failed": 0, "passed": 0, "session": 0, "server": 0}
    # What accounting alone counts as a sign-in is a session's start already.
    events_where = f"""{condition} AND x.bucket>=:since-{auth.BUCKET}
        AND x.seen_last>=:since AND x.origin<>'accounting'{signin}"""
    known = _known(events_where, {**scope, **params, "since": since})
    for r in run(
        c,
        f"""SELECT x.outcome,COUNT(*) AS n FROM radius_events x WHERE {events_where}
        GROUP BY x.outcome""",
        **known,
    ):
        count[r.outcome] = r.n
    events: list = []
    if kind in ("", "failed", "passed"):
        only = " AND x.outcome=:outcome" if kind else ""
        events = (
            run(
                c,
                f"""SELECT x.* FROM radius_events x WHERE {events_where}{only}
                ORDER BY x.seen_last DESC,x.bucket DESC,x.who,x.mac,x.outcome,x.nas,x.port,
                x.reason,x.server LIMIT :n""",
                n=limit,
                **known,
                **({"outcome": kind} if kind else {}),
            )
            .mappings()
            .all()
        )
    sessions = []
    for column in ("started", "ended"):
        session_where = f"{condition} AND x.{column}>=:since{session}"
        known = _known(session_where, {**scope, **params, "since": since})
        count["session"] += run(
            c, f"SELECT COUNT(*) FROM radius_sessions x WHERE {session_where}", **known
        ).scalar()
        if kind in ("", "session"):
            sessions += [
                (r, column)
                for r in run(
                    c,
                    f"""SELECT x.* FROM radius_sessions x WHERE {session_where}
                    ORDER BY x.{column} DESC,x.id LIMIT :n""",
                    n=limit,
                    **known,
                ).mappings()
            ]
    trouble = _outages(c, user, site, since) + _health(c, user, site, since)
    text, mac = auth._query(q)
    if mac:
        trouble = []  # a server is never a client's line
    elif text:
        low = text.lower()
        trouble = [
            line
            for line in trouble
            if any(low in line[k].lower() for k in ("text", "nas_name", "server"))
        ]
    count["server"] = len(trouble)
    tenant = user["tenant"]
    devices = auth._devices(c, tenant)
    names = auth._client_names(
        c, user, [r["mac"] for r in events] + [r["mac"] for r, _ in sessions]
    )
    servers = auth._server_names(c, tenant)
    addresses = auth.Addresses(
        c,
        tenant,
        [auth._event_span(r) for r in events]
        + [auth._session_span(r) for r, _ in sessions if not r["ip"]],
    )
    lines = [
        _signin(r, auth._event_row(r, devices, names, servers, addresses))
        for r in events
    ]
    lines += [
        _session(auth._session_row(r, devices, names, t, addresses), column)
        for r, column in sessions
    ]
    if kind in ("", "server"):
        lines += trouble
    lines.sort(key=lambda line: (-line["at"], line["id"]))
    return {"lines": lines[:limit], "counts": count}


def _checked(user, hours, kind):
    from tenancy import require_clients

    require_clients(user)
    if hours not in auth.WINDOWS or kind not in KINDS:
        raise HTTPException(422, "Unknown filter")


def log(user, site="", hours=24, kind="", q="", limit=LIMIT) -> dict:
    """The page: newest first."""
    _checked(user, hours, kind)
    t = now()
    with db.engine.connect() as c:
        found = _read(c, user, site, hours, kind, q, max(1, min(int(limit), MOST)), t)
        on = any(s.enabled for s in auth._site_rows(c, user, site))
    counts = found["counts"]
    return found | {
        "total": counts[kind] if kind else sum(counts.values()),
        "hours": hours,
        "enabled": on,
        "generated": t,
    }


_COLUMNS = (
    ("Site", "site"), ("Kind", "kind"), ("What happened", "text"), ("User", "name"),
    ("Domain", "realm"), ("Device name", "client"), ("Made by", "vendor"), ("MAC address", "mac"),
    ("IP address", "ip"), ("Switch or controller", "nas_name"), ("Port", "port"),
    ("Wireless network", "ssid"), ("Access point", "ap"), ("VLAN", "vlan"),
    ("Times", "hits"), ("Server's own words", "detail"), ("Policy", "policy"),
    ("RADIUS server", "server"), ("Source", "source"),
)  # fmt: skip


def export(user, site="", hours=24, kind="", q="") -> str:
    """The same lines as CSV. The download is recorded, as it hands out names."""
    from audit_log import _cell
    from tenancy import audit

    _checked(user, hours, kind)
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\r\n")
    writer.writerow(["Time (UTC)", *(title for title, _ in _COLUMNS)])
    with db.engine.begin() as c:
        lines = _read(c, user, site, hours, kind, q, EXPORT, now())["lines"]
        for line in lines:
            at = datetime.fromtimestamp(line["at"], UTC)
            writer.writerow(
                [at.strftime("%Y-%m-%d %H:%M:%S")]
                + [_cell(line.get(key, "")) for _, key in _COLUMNS]
            )
        audit(c, user, "download RADIUS log", f"{len(lines)} lines", site or None)
    return "\ufeff" + out.getvalue()
