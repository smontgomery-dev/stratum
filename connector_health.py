"""How each site connector's computer is doing, and the logs it kept during an outage.

The connector reports disk, processor and memory every few seconds (box_health.py) and
what log_spool.py keeps on its disk. Here the latest report is stored with what is wrong
with it, the highest figures go into a history of a week, and alerts.py tells about
problems with the site's "connector" rule.

view() is the page of one connector: its computer, the link, its version, and for each
of its jobs whether it runs and whether anything arrives.

The connector's figures are its own word. They are checked for shape and never trusted
for more than being shown.
"""

import base64
import json
import re
import secrets
import zlib
from types import SimpleNamespace

from fastapi import HTTPException

import connector_log
import connector_self
import connector_web
import db
import intake
import listeners
import log_spool
import sealed
import syslog_intake
from db import now, run

FRESH = 180  # a report older than this says nothing about now
STEP = 300
DAYS = 7
SPOOLED_DAYS = 30
LOG_DAYS = 30  # shown on the page of one connector
MAX_CHUNK = 32 * 1024 * 1024  # unpacked; log_spool.py writes about 1 MB
CLOCK = 120  # seconds a connector's clock may be off
LOSS = 1  # percent of the copied traffic that detection may miss
# Percent of the disk or processor in use, and of the memory still free.
FULL, NEARLY, BUSY, SHORT = 95, 85, 90, 8
# A problem ends only this far below its limit, so that a figure at the limit does not
# alert again and again.
MARGIN = 3


# ------------------------------------------------------------------ from the connector


def _count(value):
    return value if type(value) is int and 0 <= value < 1 << 53 else None


def _percent(value):
    ok = type(value) in (int, float) and 0 <= value <= 100
    return round(float(value), 1) if ok else None


def _space(value):
    value = value if isinstance(value, dict) else {}
    total, free = _count(value.get("total")), _count(value.get("free"))
    if not total or free is None or free > total:
        return None
    return {"total": total, "free": free, "used": round(100 * (1 - free / total), 1)}


def clean(raw, moment):
    """The report as it is stored: known fields only."""
    processor = raw.get("cpu") if isinstance(raw.get("cpu"), dict) else {}
    kept = raw.get("spool") if isinstance(raw.get("spool"), dict) else None
    clock = _count(raw.get("clock"))
    out = {
        "disk": _space(raw.get("disk")),
        "memory": _space(raw.get("memory")),
        "cpu": {
            "busy": _percent(processor.get("busy")),
            "now": _percent(processor.get("now")),
            "over": _count(processor.get("over")) or 0,
            "cores": _count(processor.get("cores")),
        },
        "uptime": _count(raw.get("uptime")),
        "clock_off": clock - moment if clock else None,
        "spool": None,
    }
    if kept is not None:
        problem = kept.get("problem")
        out["spool"] = {
            k: _count(kept.get(k))
            for k in ("messages", "bytes", "limit", "oldest", "newest", "dropped", "dropped_at")
        } | {
            "problem": re.sub(r"[^\w ./:,()'-]", "", problem)[:160]
            if isinstance(problem, str)
            else None
        }  # fmt: skip
    return out


def judge(report, before=()):
    """[code, severity, words] of everything wrong with a report. before: the codes of
    the report before it, which stay until the figure is clearly better."""
    found = []

    def over(code, value, limit, severity, words):
        if value is not None and value >= limit - (MARGIN if code in before else 0):
            found.append([code, severity, words])
            return True
        return False

    disk, memory, cpu = report["disk"], report["memory"], report["cpu"]
    if disk:
        words = f"The disk is {disk['used']:.0f}% full"
        if not over("disk-full", disk["used"], FULL, "high", words):
            over("disk", disk["used"], NEARLY, "medium", words)
    if memory:
        over(
            "memory",
            memory["used"],
            100 - SHORT,
            "medium",
            f"Only {100 - memory['used']:.0f}% of the memory is free",
        )
    if cpu["over"] >= 600:
        over(
            "cpu",
            cpu["busy"],
            BUSY,
            "medium",
            f"The processor was {cpu['busy'] or 0:.0f}% busy over the last {cpu['over'] // 60} minutes",
        )
    if abs(report["clock_off"] or 0) > CLOCK:
        minutes = max(1, round(abs(report["clock_off"]) / 60))
        way = "ahead" if report["clock_off"] > 0 else "behind"
        found.append(["clock", "medium", f"Its clock is {minutes} min {way}"])
    kept = report["spool"]
    if kept:
        if kept["problem"]:
            found.append(["spool", "high", kept["problem"].rstrip(".")])
        if (kept["dropped_at"] or 0) > now() - 86400:
            words = f"{kept['dropped']:,} log messages kept during an outage had to be deleted, the oldest first, because their space ran out"
            found.append(["spool-lost", "high", words])
    return found


def accept(c, remote, raw):
    """A connector's report about its computer, with its exchange."""
    if not isinstance(raw, dict):
        return
    t = now()
    report = clean(raw, t)
    held = run(
        c,
        "SELECT report,problems,updated FROM connector_health WHERE connector=:i",
        i=remote["id"],
    ).first()
    before = json.loads(held.problems) if held else []
    problems = judge(report, {p[0] for p in before})
    connector_log.health(
        c,
        remote["id"],
        json.loads(held.report) if held else None,
        held.updated if held else 0,
        report,
        before,
        problems,
    )
    run(
        c,
        """INSERT INTO connector_health(connector,report,problems,updated)
        VALUES(:i,:r,:p,:t) ON CONFLICT(connector) DO UPDATE SET
        report=excluded.report,problems=excluded.problems,updated=excluded.updated""",
        i=remote["id"],
        r=json.dumps(report, separators=(",", ":")),
        p=json.dumps(problems),
        t=t,
    )
    figures = {
        "cpu": report["cpu"]["now"],
        "memory": (report["memory"] or {}).get("used"),
        "disk": (report["disk"] or {}).get("used"),
    }
    # The highest of each: COALESCE because a figure may be missing.
    highest = ",".join(
        f"{k}=CASE WHEN COALESCE(excluded.{k},-1)>COALESCE(connector_health_history.{k},-1)"
        f" THEN excluded.{k} ELSE connector_health_history.{k} END"
        for k in figures
    )
    run(
        c,
        f"""INSERT INTO connector_health_history(connector,bucket,cpu,memory,disk)
        VALUES(:i,:b,:cpu,:memory,:disk) ON CONFLICT(connector,bucket) DO UPDATE SET {highest}""",
        i=remote["id"],
        b=t - t % STEP,
        **figures,
    )
    if secrets.randbelow(500) == 0:
        prune(c)


def prune(c):
    t = now()
    run(
        c,
        "DELETE FROM connector_health_history WHERE bucket<:cut",
        cut=t - DAYS * 86400,
    )
    run(
        c,
        "DELETE FROM connector_spooled WHERE stored<:cut",
        cut=t - SPOOLED_DAYS * 86400,
    )
    connector_log.prune(c)
    connector_self.prune(c)


def _unpack(remote, ident, data):
    blob = base64.b64decode(data, validate=True)
    text = zlib.decompressobj().decompress(
        sealed.open_sealed(blob, remote["id"]), MAX_CHUNK
    )
    held = json.loads(text)
    if held["id"] != ident or not isinstance(held["records"], list):
        raise ValueError()
    if len(held["records"]) > log_spool.RECORDS:
        raise ValueError()
    return held["records"]


def accept_spooled(c, remote, raw, allowed):
    """One chunk of logs a connector kept on disk. The answer: whether it may go there."""
    if not isinstance(raw, dict) or not re.fullmatch(
        r"[0-9a-f]{16}", str(raw.get("id"))
    ):
        return None
    ident = raw["id"]
    if run(
        c,
        "SELECT 1 FROM connector_spooled WHERE connector=:i AND chunk=:k",
        i=remote["id"],
        k=ident,
    ).first():
        return {"id": ident, "ok": True}  # the answer to it was lost
    try:
        with c.begin_nested():
            t = now()
            clock = _count(raw.get("clock")) or t
            skew = t - clock if abs(t - clock) >= 30 else 0
            records = []
            for record in _unpack(remote, ident, raw.get("data")):
                if not isinstance(record, dict):
                    continue
                at = _count(record.get("received"))
                at = min(t, at + skew) if at else t
                records.append({**record, "received": at, "late": True})
            times = [r["received"] for r in records] or [t]
            syslog_intake.accept_late(c, remote, records, allowed)
            run(
                c,
                """INSERT INTO connector_spooled(connector,chunk,stored,messages,first_at,last_at)
                VALUES(:i,:k,:t,:n,:a,:z)""",
                i=remote["id"],
                k=ident,
                t=t,
                n=len(records),
                a=min(times),
                z=max(times),
            )
    except Exception as exc:  # noqa: BLE001 - it stays at the site, and the link stays up
        import events

        events.emit(
            "system.task.failed",
            "Logs a Stratum Relay kept during an outage could not be stored. It keeps them and tries again.",
            task="connector_health.spooled",
            error=type(exc).__name__,
        )
        return {"id": ident, "ok": False}
    return {"id": ident, "ok": True}


# ------------------------------------------------------------------ alerts


def rolled_back(row):
    """What went back by itself after a failed update, or None."""
    for text in (row["update_problem"], row["outer_problem"]):
        if text and ("rolled back" in text or "did not reach Stratum" in text):
            return text
    return None


def _detection(c, tenant, site, connector):
    """What intrusion detection missed of the copy of the traffic, in percent."""
    row = run(
        c,
        """SELECT status,updated FROM decrypted_sites WHERE tenant=:t AND site=:s
        AND enabled=1 AND connector=:i""",
        t=tenant,
        s=site,
        i=connector,
    ).first()
    if not intake.on(c, tenant, site):
        return None
    if row is None or not row.status or (row.updated or 0) < now() - FRESH:
        return None
    engine = json.loads(row.status).get("engine") or {}
    seen, lost = engine.get("seen") or 0, engine.get("lost") or 0
    return 100 * lost / seen if seen >= 1000 else 0.0


def problems(c, row, online):
    """Everything wrong with one connector now: [code, severity, words]."""
    found = []
    if online and row["problems"] and (row["reported"] or 0) > now() - FRESH:
        found += json.loads(row["problems"])
    loss = _detection(c, row["tenant"], row["site"], row["id"]) if online else None
    if loss is not None and loss >= LOSS:
        words = f"Intrusion detection missed {loss:.0f}% of the copied traffic in the last 10 minutes"
        found.append(["capture", "medium", words])
    if back := rolled_back(row):
        found.append(["update", "medium", back.rstrip(".")])
    return found


ROWS = """SELECT k.*,h.report,h.problems,h.updated AS reported FROM site_connectors k
    LEFT JOIN connector_health h ON h.connector=k.id"""
LABELS = {
    "disk-full": "disk",
    "disk": "disk",
    "memory": "memory",
    "cpu": "processor",
    "clock": "clock",
    "spool": "kept logs",
    "spool-lost": "kept logs",
    "capture": "intrusion detection",
    "update": "update",
}


def alerts(c, tenant, site, old):
    """key, label, down, words for alerts.py, under the site's connector rule."""
    from connectors import OFFLINE_SECONDS

    for row in run(
        c,
        f"""{ROWS} WHERE k.tenant=:t AND k.site=:s AND k.revoked IS NULL
        AND k.last_seen IS NOT NULL""",
        t=tenant,
        s=site,
    ).mappings():
        online = bool(row["session_id"]) and row["last_seen"] > now() - OFFLINE_SECONDS
        now_wrong = {p[0]: p[2] for p in problems(c, row, online)}
        for code, label in LABELS.items():
            key = f"{row['id']}/health/{code}"
            down = code in now_wrong
            if not down and not old.get(key):
                continue
            if not online and code != "update":
                down = bool(
                    old.get(key)
                )  # unknown while it is away: nothing new to say
            words = " · " + now_wrong.get(code, "")
            yield key, f"{row['name']} · {label}", down, (words, " · back to normal")


# ------------------------------------------------------------------ for the console


def brief(c, user):
    """{connector: figures and problems} for the list of connectors."""
    from connectors import OFFLINE_SECONDS

    out = {}
    for row in run(
        c,
        f"{ROWS} WHERE k.tenant=:t AND k.revoked IS NULL AND k.certificate IS NOT NULL",
        t=user["tenant"],
    ).mappings():
        online = (
            bool(row["session_id"])
            and (row["last_seen"] or 0) > now() - OFFLINE_SECONDS
        )
        report = json.loads(row["report"] or "null")
        fresh = online and report and (row["reported"] or 0) > now() - FRESH
        out[row["id"]] = {
            "cpu": report["cpu"]["now"] if fresh else None,
            "memory": (report["memory"] or {}).get("used") if fresh else None,
            "disk": (report["disk"] or {}).get("used") if fresh else None,
            "problems": [
                {"severity": s, "text": w} for _, s, w in problems(c, row, online)
            ],
        }
    return out


JOB = {
    "receiving": "running",
    "quiet": "quiet",
    "silent": "waiting",
    "refused": "problem",
    "failed": "problem",
    "pending": "waiting",
    "offline": "offline",
}


def _jobs(c, row, online, connection, heard):
    """[{name, state, text, at, page}]. States: running, quiet (nothing lately), waiting
    (nothing yet), problem, offline, standby."""
    t, where = now(), {"t": row["tenant"], "s": row["site"]}
    out = []

    def job(name, state, text, at=None, page=None):
        state = state if online or state == "off" else "offline"
        out.append({"name": name, "state": state, "text": text, "at": at, "page": page})

    if connection["role"] == "standby":
        job("Device monitoring", "standby", "Another one at this site does it. This one takes over when that one goes away.", row["last_result"], "devices")  # fmt: skip
    elif not run(
        c,
        "SELECT 1 FROM devices WHERE tenant=:t AND site=:s AND parent IS NULL",
        **where,
    ).first():
        job("Device monitoring", "waiting", "No devices are added at this site yet.", None, "devices")  # fmt: skip
    elif not connection["relay"]:
        job("Device monitoring", "problem", "The second connection, which carries device traffic, is not up. It keeps trying.", row["last_result"], "devices")  # fmt: skip
    else:
        recent = (row["last_result"] or 0) > t - 900
        text = (
            f"{row['results'] or 0:,} polls delivered."
            if row["last_result"]
            else "No poll has finished yet."
        )
        job("Device monitoring", "running" if recent else "waiting", text, row["last_result"], "devices")  # fmt: skip
    pages = {"radius-acct": "auth-log", "netflow": "flows", "sflow": "flows"}
    for item in heard:
        state = JOB[item["verdict"]]
        if state == "problem" and item["verdict"] == "refused":
            why = item["reasons"][0]["reason"] if item["reasons"] else "not accepted"
            text = f"Refused in the last hour: {why}."
        elif state == "problem":
            text = item["text"]
        elif item["last"]:
            text = f"{item['hour']:,} in the last hour."
        else:
            text = f"{item['text']} Nothing has arrived yet."
        job(item["label"], state, text, item["last"], pages.get(item["kind"], "syslog"))
    reader = (
        run(
            c,
            """SELECT * FROM decrypted_sites WHERE tenant=:t AND site=:s AND enabled=1
            AND connector=:i""",
            i=row["id"],
            **where,
        )
        .mappings()
        .first()
    )
    if reader and intake.on(c, where["t"], where["s"]):
        import decrypted

        state, text = decrypted._reader(reader, row)
        shown = {
            "reading": "running",
            "silent": "quiet",
            "waiting": "waiting",
            "starting": "waiting",
            "offline": "offline",
        }.get(state, "problem")
        name = "Decrypted traffic" if reader["sites_too"] else "Copy of the traffic"
        import call_quality
        import intrusion

        page = "decrypted" if reader["sites_too"] else "intrusion"
        if page == "intrusion" and call_quality.wanted(c, where["t"], where["s"]):
            page = page if intrusion.config(c, where["t"], where["s"]) else "calls"
        job(name, shown, text, reader["heard"], page)
        if engine := json.loads(reader["status"] or "{}").get("engine"):
            running = engine["code"] == "running"
            text = (
                f"The engine runs with {engine.get('loaded', 0):,} rules."
                if running
                else "The detection engine is not running."
            )
            job("Intrusion detection", "running" if running else "problem", text, None, "intrusion")  # fmt: skip
    return out


def view(user, uid):
    """The page of one connector."""
    import connectors
    from tenancy import require_admin

    require_admin(user, organization=True)
    with db.engine.connect() as c:
        row = (
            run(
                c,
                f"""{ROWS} WHERE k.id=:i AND k.tenant=:t AND k.revoked IS NULL
                AND k.uninstalled IS NULL AND k.certificate IS NOT NULL""",
                i=uid,
                t=user["tenant"],
            )
            .mappings()
            .first()
        )
        if row is None:
            raise HTTPException(404, "Stratum Relay unavailable.")
        listed = connectors.status(user, row["site"])["connectors"]
        connection = next(k for k in listed if k["id"] == uid)
        online, t = connection["state"] == "connected", now()
        listened = listeners.view(user, row["site"], uid)["connectors"]
        heard = listened[0]["listeners"] if listened else []
        report = json.loads(row["report"] or "null")
        fresh = online and bool(report) and row["reported"] > t - FRESH
        start = t - 86400
        history = [
            {"at": r.bucket, "cpu": r.cpu, "memory": r.memory, "disk": r.disk}
            for r in run(
                c,
                """SELECT bucket,cpu,memory,disk FROM connector_health_history
                WHERE connector=:i AND bucket>=:cut ORDER BY bucket""",
                i=uid,
                cut=start - start % STEP,
            )
        ]
        stored = run(
            c,
            """SELECT SUM(messages) AS messages,MIN(first_at) AS began,MAX(last_at) AS ended,
            MAX(stored) AS at FROM connector_spooled WHERE connector=:i AND stored>=:cut""",
            i=uid,
            cut=t - 7 * 86400,
        ).first()
        keep = ("id", "name", "state", "role", "last_seen", "connected_since", "address",
                "version", "update", "update_note", "runtime", "certificate_expires", "relay")  # fmt: skip
        return {
            **{k: connection[k] for k in keep},
            "site": row["site"],
            "now": t,
            "reported": row["reported"],
            "fresh": fresh,
            "system": report,
            "problems": [
                {"code": k, "severity": s, "text": w}
                for k, s, w in problems(c, row, online)
            ],
            "history": {"start": start, "end": t, "step": STEP, "points": history},
            "delivered": {
                "messages": int(stored.messages),
                "began": stored.began,
                "ended": stored.ended,
                "at": stored.at,
            }
            if stored.messages
            else None,
            "jobs": _jobs(c, row, online, connection, heard),
            "heard": connector_log.heard(heard),
            "traffic": {
                "start": start,
                "end": t,
                "step": 600,
                "points": connector_log.traffic(c, uid, start),
            },
            "reachable": connector_log.reachable(c, uid, online, row["last_seen"]),
            "alone": not any(
                k["id"] != uid and k["state"] == "connected" for k in listed
            ),
            "leaving": connection["uninstall"] is not None,
            "restart": connector_self.restarts(c, uid, online),
            "web": connector_web.summary(c, row, online),
            "log": connector_log.entries(
                c, [SimpleNamespace(**row)], t - LOG_DAYS * 86400
            ),
        }
