"""What happened to each site connector, and what it is hearing from whom.

The page of a Stratum Relay (connector_health.view) and the list of all of them show
this. A few lines are written here as things happen: a time it was away, a restart of its
computer, an update, a new address, a problem that began or ended. The rest is read from
where it is kept already: tamper alerts of a box, logs delivered after an outage, and what
an administrator did. Kept for 90 days. No line holds anything a device sent.

Writing never costs a connector its link: a line that cannot be stored is left out.
"""

from contextlib import suppress

from sqlalchemy.exc import SQLAlchemyError

from db import now, run

DAYS = 90
AWAY = 60  # a shorter gap is a reconnect, not an outage
SETTLE = 300  # connectors are back this soon after the server itself restarted
FLAPS = 3  # reconnects within an hour that are worth a line
PER_DAY = 300  # lines one connector can cause in a day, whatever it reports
STARTED = now()
# What an administrator did to one connector, from the audit log.
DONE = {
    "pair connector": "Paired with this site",
    "prefer connector": "Made the preferred one",
    "rotate connector certificate": "New certificate asked for",
    "request connector update": "Update asked for",
    "restart connector": "Restart of the relay software asked for",
    "restart connector computer": "Restart of its computer asked for",
    "refuse retired connector certificate": "An old certificate of it was used and refused",
    "show disk recovery key": "Disk recovery key shown",
}


def note(c, uid, kind, text, *, tone="", stamp=None, until=None):
    """Keep one line. tone: bad, good or nothing."""
    with suppress(SQLAlchemyError), c.begin_nested():
        today = run(
            c,
            "SELECT COUNT(*) FROM connector_log WHERE connector=:i AND stamp>:cut",
            i=uid,
            cut=now() - 86400,
        ).scalar()
        if today >= PER_DAY:
            return
        run(
            c,
            """INSERT INTO connector_log(connector,stamp,until,kind,tone,text)
            VALUES(:i,:s,:u,:k,:o,:t)""",
            i=uid,
            s=now() if stamp is None else stamp,
            u=until,
            k=kind,
            o=tone,
            t=text[:300],
        )


def connected(c, uid, before):
    """A connector opened its link. before: when it was last heard, or None."""
    t = now()
    if not before:
        return note(c, uid, "first", "Connected for the first time", tone="good")
    if t - before > AWAY:
        if before <= STARTED and t - STARTED < SETTLE:
            return note(c, uid, "server", "Stratum itself was restarted", stamp=before, until=t)  # fmt: skip
        return note(c, uid, "away", "Not connected", tone="bad", stamp=before, until=t)
    with suppress(SQLAlchemyError), c.begin_nested():
        if run(
            c,
            """UPDATE connector_log SET count=count+1,until=:t
            WHERE connector=:i AND kind='brief' AND stamp>:cut""",
            i=uid,
            t=t,
            cut=t - 3600,
        ).rowcount:
            return None
    return note(c, uid, "brief", "Lost its connection for a moment")


def health(c, uid, was, seen, report, before, problems):
    """Compare a report about the computer with the one before it (stored at seen)."""
    from connector_health import LABELS

    t = now()
    if was and was.get("uptime") is not None and report["uptime"] is not None:
        booted = t - report["uptime"]
        if booted > seen - was["uptime"] + 120:
            note(c, uid, "restart", "Its computer restarted", stamp=booted)
    old, new = {p[0] for p in before}, {p[0] for p in problems}
    for code, severity, words in problems:
        if code not in old:
            note(c, uid, "problem", words, tone="bad" if severity == "high" else "warn")
    still = {LABELS.get(code) for code in new}
    for label in sorted({LABELS.get(code, code) for code in old - new} - still):
        note(c, uid, "solved", f"Back to normal: {label}", tone="good")


def prune(c):
    run(c, "DELETE FROM connector_log WHERE stamp<:cut", cut=now() - DAYS * 86400)


# ------------------------------------------------------------------ for the console


def entries(c, rows, since, limit=100):
    """The newest lines of these connectors (id, tenant, site, name) since a time."""
    import box_security

    out = []

    def add(row, at, text, *, kind, tone="", until=None, detail="", actor=""):
        out.append(
            {"connector": row.id, "name": row.name, "site": row.site, "at": at, "until": until,
             "kind": kind, "tone": tone, "text": text, "detail": detail, "actor": actor}
        )  # fmt: skip

    for row in rows:
        at = {"i": row.id, "cut": since, "n": limit}
        for r in run(
            c,
            """SELECT * FROM connector_log WHERE connector=:i
            AND COALESCE(until,stamp)>=:cut AND (kind<>'brief' OR count>=:flaps)
            ORDER BY stamp DESC LIMIT :n""",
            flaps=FLAPS,
            **at,
        ):
            text, tone = r.text, r.tone
            if r.kind == "brief":
                text = f"Lost its connection {r.count} times within an hour"
                tone = "warn"
            add(row, r.stamp, text, kind=r.kind, tone=tone, until=r.until)
        for r in run(
            c,
            """SELECT stamp,kind,detail,acknowledged FROM box_events WHERE connector=:i
            AND stamp>=:cut ORDER BY stamp DESC LIMIT :n""",
            **at,
        ):
            title = box_security.KINDS.get(r.kind, (r.kind,))[0]
            tone = "" if r.acknowledged else "bad"
            add(row, r.stamp, title, kind="box", tone=tone, detail=r.detail)
        kept = run(
            c,
            """SELECT stored-stored%3600 AS hour,MAX(stored) AS stored,
            SUM(messages) AS messages FROM connector_spooled
            WHERE connector=:i AND stored>=:cut GROUP BY stored-stored%3600
            ORDER BY 1 DESC LIMIT :n""",
            **at,
        )
        for r in kept:
            text = (
                f"Delivered {int(r.messages):,} log messages it kept during an outage"
            )
            add(row, r.stored, text, kind="kept", tone="good")
        for r in run(
            c,
            """SELECT stamp,actor,action FROM audit WHERE tenant=:t AND site=:s
            AND subject=:name AND stamp>=:cut AND action LIKE '%connector%'
            ORDER BY stamp DESC LIMIT :n""",
            t=row.tenant,
            s=row.site,
            name=row.name,
            cut=since,
            n=limit,
        ):
            if text := DONE.get(r.action):
                bad = "bad" if r.action.startswith("refuse") else ""
                actor = "" if r.actor == "connector" else r.actor
                add(row, r.stamp, text, kind="admin", tone=bad, actor=actor)
    return sorted(out, key=lambda e: -e["at"])[:limit]


def reachable(c, uid, online, last_seen, days=7):
    """How much of the last days it was connected, and when not. None before the first
    line: nothing is known about the time before."""
    t = now()
    first = run(
        c, "SELECT MIN(stamp) FROM connector_log WHERE connector=:i", i=uid
    ).scalar()
    if first is None:
        return None
    start = max(t - days * 86400, first)
    gaps = [
        [max(start, r.stamp), r.until]
        for r in run(
            c,
            """SELECT stamp,until FROM connector_log WHERE connector=:i AND kind='away'
            AND until>:s ORDER BY stamp""",
            i=uid,
            s=start,
        )
    ]
    if not online and last_seen:
        gaps.append([max(start, last_seen), t])
    span = max(1, t - start)
    lost = min(span, sum(b - a for a, b in gaps))
    return {"start": start, "end": t, "gaps": gaps, "share": 1 - lost / span}


def heard(listed):
    """Every device a connector hears, from the answer of listeners.view: what it sends,
    when it was last heard, and why something of it was refused."""
    found: dict[str, dict] = {}
    more = 0
    for item in listed:
        more += max(0, item["sender_count"] - len(item["senders"]))
        for s in item["senders"]:
            one = found.setdefault(
                s["address"],
                {"address": s["address"], "name": s["name"], "device": s["device"],
                 "last": None, "unknown": False, "sends": []},
            )  # fmt: skip
            one["last"] = max(one["last"] or 0, s["last"] or 0) or None
            one["unknown"] = one["unknown"] or s["unknown"]
            refused = (s["last_refused"] or 0) > (s["last"] or 0)
            helps = {r["reason"]: r["help"] for r in item["reasons"]}
            one["sends"].append(
                {
                    "label": item["label"],
                    "received": s["received"],
                    "refused": s["refused"],
                    "problem": s["reason"] if refused else None,
                    "help": helps.get(s["reason"], "") if refused else "",
                }
            )
    rows = sorted(
        found.values(),
        key=lambda d: (not any(s["problem"] for s in d["sends"]), -(d["last"] or 0)),
    )
    return {"devices": rows, "more": more}


def traffic(c, uid, start):
    """Messages and polls it delivered, per ten minutes."""
    return [
        {"at": r.bucket, "lines": int(r.lines), "polls": int(r.results)}
        for r in run(
            c,
            """SELECT bucket,syslog+traps+firewall AS lines,results
            FROM connector_traffic WHERE connector=:i AND bucket>=:s ORDER BY bucket""",
            i=uid,
            s=start - start % 600,
        )
    ]


def busy(c, tenant):
    """{connector: messages and polls of about the last hour} for the list."""
    return {
        r.connector: {"lines": int(r.lines), "polls": int(r.polls)}
        for r in run(
            c,
            """SELECT connector,SUM(syslog+traps+firewall) AS lines,SUM(results) AS polls
            FROM connector_traffic WHERE tenant=:t AND bucket>=:s GROUP BY connector""",
            t=tenant,
            s=now() - 3600,
        )
    }


def lately(c, user, days=7, limit=12):
    """What went wrong, changed or came back at any site, newest first."""
    rows = run(
        c,
        """SELECT id,tenant,site,name FROM site_connectors WHERE tenant=:t
        AND revoked IS NULL AND uninstalled IS NULL AND certificate IS NOT NULL""",
        t=user["tenant"],
    ).all()
    return entries(c, rows, now() - days * 86400, limit)
