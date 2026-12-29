"""Weekly PDF reports per organization: uptime, capacity and risks.

An organization's administrators choose a day, an hour, a time zone and who gets it. The
worker (poll.main) then makes a PDF of the seven full days before that day and emails it
through the organization's mailbox (mail.py). A report can also be made by hand.

* due() turns a schedule whose time has come into a row in reports. The row is written
  with the next time in one transaction, and a period is unique per organization, so a
  second worker or a restart never makes a second one.
* work() claims a waiting row for LEASE seconds, builds the PDF, stores it encrypted, and
  then sends it. A failed email is tried again without building the PDF again.
* gather() reads what Stratum already keeps: hourly history, internet pings, issues, the
  recommendation rules and CVE matches. No device is contacted.

report_layout.py draws the pages. The monthly report about Stratum Flare (kind ``flare``)
has its own contents in flare_report.py and shares everything else.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import time
import traceback
import uuid
from bisect import bisect_right
from datetime import datetime, timedelta
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

import db
import events
import flare_report
import history
import mail
import reboots
from db import now, run
from tenancy import audit, require_admin

LEASE = 1800
ATTEMPTS = 5
DAYS = 7
HOT = 70  # percent of a port's speed that counts as busy
TIGHT = 85  # percent of processor, memory or disk that counts as high
WEEKDAYS = (
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
    "Sunday",
)


class Schedule(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    enabled: bool = True
    weekday: int = Field(ge=0, le=6)
    # From 1: the last hour of the week before is added up shortly after midnight.
    hour: int = Field(ge=1, le=23)
    timezone: str = Field(min_length=1, max_length=64)
    recipients: list[str] = Field(default=[], max_length=100)
    # A report about Stratum Flare on the first of each month (flare_report.py).
    flare: bool = False


class Create(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    timezone: str = Field(min_length=1, max_length=64)
    kind: Literal["weekly", "flare"] = "weekly"


# ================================================================ time


def zone(name):
    found = reboots.zone(name)
    if found is None:
        raise HTTPException(422, "Choose a time zone from the list")
    return found


def midnight(day, tz):
    return int(datetime(day.year, day.month, day.day, tzinfo=tz).timestamp())


def next_due(weekday, hour, tz, after):
    """The first time after `after` that it is this hour on this weekday."""
    today = datetime.fromtimestamp(after, tz).date()
    for ahead in range(DAYS + 1):
        day = today + timedelta(days=ahead)
        if day.weekday() != weekday:
            continue
        at = int(datetime(day.year, day.month, day.day, hour, tzinfo=tz).timestamp())
        if at > after:
            return at
    raise AssertionError("a week has every weekday")


def period(at, tz):
    """The local midnights of the seven full days before `at`, and the last one's end."""
    today = datetime.fromtimestamp(at, tz).date()
    return [midnight(today - timedelta(days=n), tz) for n in range(DAYS, -1, -1)]


# ================================================================ console


def _schedule(c, tenant):
    return (
        run(c, "SELECT * FROM report_schedules WHERE tenant=:t", t=tenant)
        .mappings()
        .first()
    )


def view(user):
    require_admin(user, organization=True)
    tenant = user["tenant"]
    with db.engine.connect() as c:
        saved = _schedule(c, tenant)
        sender, people = mail.effective(c, tenant)
        shines = flare_report.available(c, tenant)
        rows = [
            dict(r)
            for r in run(
                c,
                """SELECT id,kind,started,ended,timezone,created,actor,scheduled,state,recipients,
                emailed,problem,summary,bytes FROM reports WHERE tenant=:t
                ORDER BY created DESC,id LIMIT 60""",
                t=tenant,
            ).mappings()
        ]
    for r in rows:
        r["recipients"] = json.loads(r["recipients"])
        r["summary"] = json.loads(r["summary"] or "null")
        r["scheduled"] = bool(r["scheduled"])
    return {
        "schedule": saved
        and {
            "enabled": bool(saved["enabled"]),
            "weekday": saved["weekday"],
            "hour": saved["hour"],
            "timezone": saved["timezone"],
            "recipients": json.loads(saved["recipients"]),
            "due": saved["due"] if saved["enabled"] else None,
            "flare": bool(saved["flare"]),
            "flare_due": saved["flare_due"] if saved["flare"] else None,
            "actor": saved["actor"],
            "updated": saved["updated"],
        },
        # Whether there is anything to report about Stratum Flare.
        "flare": shines,
        "mailbox": bool(sender),
        "sender": sender["sender"] if sender else "",
        "suggested": people,
        "reports": rows,
    }


def save(user, data: Schedule):
    require_admin(user, organization=True)
    tz = zone(data.timezone)
    people = mail.clean_recipients(data.recipients)
    t = now()
    with db.engine.begin() as c:
        run(
            c,
            """INSERT INTO report_schedules(tenant,enabled,weekday,hour,timezone,recipients,
            due,updated,actor,flare,flare_due) VALUES(:t,:e,:w,:h,:z,:r,:due,:n,:a,:f,:fd)
            ON CONFLICT(tenant) DO UPDATE SET enabled=excluded.enabled,
            weekday=excluded.weekday,hour=excluded.hour,timezone=excluded.timezone,
            recipients=excluded.recipients,due=excluded.due,updated=excluded.updated,
            actor=excluded.actor,flare=excluded.flare,flare_due=excluded.flare_due""",
            t=user["tenant"],
            e=int(data.enabled),
            w=data.weekday,
            h=data.hour,
            z=data.timezone,
            r=json.dumps(people),
            due=next_due(data.weekday, data.hour, tz, t),
            f=int(data.flare),
            fd=flare_report.next_due(data.hour, tz, t),
            n=t,
            a=user["name"],
        )
        audit(
            c,
            user,
            "Weekly report schedule",
            f"{WEEKDAYS[data.weekday]} {data.hour:02d}:00 {data.timezone}, "
            f"{len(people)} recipients"
            + (", and about Stratum Flare each month" if data.flare else "")
            if data.enabled
            else "off" + (", but about Stratum Flare each month" if data.flare else ""),
        )
    return view(user)


def _queue(c, tenant, at, tz, actor, recipients=(), scheduled=False, kind="weekly"):
    if kind == "flare":
        marks = (flare_report.month if scheduled else flare_report.last_days)(at, zone(tz))  # fmt: skip
    else:
        marks = period(at, zone(tz))
    uid = uuid.uuid4().hex
    added = run(
        c,
        """INSERT INTO reports(id,tenant,kind,started,ended,timezone,created,actor,scheduled,
        state,recipients) VALUES(:i,:t,:k,:s,:e,:z,:n,:a,:auto,'queued',:r)
        ON CONFLICT DO NOTHING""",
        i=uid,
        t=tenant,
        k=kind,
        s=marks[0],
        e=marks[-1],
        z=tz,
        n=now(),
        a=actor,
        auto=int(scheduled),
        r=json.dumps(list(recipients)),
    ).rowcount
    return uid if added else None


def create(user, data: Create):
    """Make a report of the last seven full days now. It is not emailed."""
    require_admin(user, organization=True)
    zone(data.timezone)
    with db.engine.begin() as c:
        if data.kind == "flare" and not flare_report.available(c, user["tenant"]):
            raise HTTPException(409, "Stratum Flare is not on at any site")
        # One at a time, also when two people click at the same moment.
        run(c, "UPDATE organizations SET name=name WHERE id=:t", t=user["tenant"])
        if run(
            c,
            "SELECT 1 FROM reports WHERE tenant=:t AND state='queued' LIMIT 1",
            t=user["tenant"],
        ).first():
            raise HTTPException(409, "A report is already being made")
        uid = _queue(
            c, user["tenant"], now(), data.timezone, user["name"], kind=data.kind
        )
        audit(c, user, f"{WORDS[data.kind]} report created", "by hand")
    return {"id": uid}


def _owned(c, user, uid):
    require_admin(user, organization=True)
    row = (
        run(
            c,
            "SELECT * FROM reports WHERE id=:i AND tenant=:t",
            i=uid,
            t=user["tenant"],
        )
        .mappings()
        .first()
    )
    if not row:
        raise HTTPException(404, "Report not found")
    return row


def _content(c, uid):
    stored = run(c, "SELECT content FROM report_files WHERE report=:i", i=uid).scalar()
    return db.vault().decrypt(stored.encode()) if stored else None


def download(user, uid):
    """(file name, PDF)."""
    with db.engine.connect() as c:
        row = _owned(c, user, uid)
        content = _content(c, uid)
        name = _organization(c, row["tenant"])
    if content is None:
        raise HTTPException(409, "This report has no file yet")
    return filename(name, row), content


def email(user, uid):
    """Send a finished report to the people on the schedule."""
    with db.engine.begin() as c:
        row = _owned(c, user, uid)
        saved = _schedule(c, user["tenant"])
        people = json.loads(saved["recipients"]) if saved else []
        if not people:
            raise HTTPException(409, "Add recipients to the schedule first")
        if not mail.effective(c, user["tenant"])[0]:
            raise HTTPException(409, NO_MAILBOX)
        if not run(
            c,
            """UPDATE reports SET state='sending',attempts=0,due=0,problem=NULL,recipients=:r
            WHERE id=:i AND bytes IS NOT NULL AND state IN ('done','failed')""",
            i=uid,
            r=json.dumps(people),
        ).rowcount:
            raise HTTPException(409, "This report is still being made or sent")
        audit(
            c, user, f"{WORDS[row['kind']]} report emailed", f"{len(people)} recipients"
        )
    return {"sending": len(people), "ended": row["ended"]}


WORDS = {"weekly": "Weekly", "flare": "Stratum Flare"}
NO_MAILBOX = "No mailbox is set up. Connect one under Alerts › Email delivery."


# ================================================================ what is in it


def _organization(c, tenant):
    row = run(
        c, "SELECT name,display_name FROM organizations WHERE id=:t", t=tenant
    ).first()
    return (row.display_name or row.name) if row else "Organization"


def filename(name, row):
    day = datetime.fromtimestamp(row["ended"] - 1, zone(row["timezone"])).date()
    plain = re.sub(r"[^A-Za-z0-9]+", "-", name).strip("-")[:60] or "organization"
    kind = "stratum-flare" if row["kind"] == "flare" else "weekly"
    return f"{plain}-{kind}-report-{day.isoformat()}.pdf"


def reader(tenant):
    """The report reads as an administrator of this organization and nothing else."""
    return {
        "name": "Weekly report",
        "role": "admin",
        "platform_admin": False,
        "level": "organization",
        "tenant": tenant,
        "scope": "",
        "access": "full",
        "privilege": "full",
        "monitor_only": False,
        "sites": None,
    }


def _add(counts, row):
    for i, k in enumerate(history.STATUSES):
        counts[i] += row[k]


def _devices(tenant, marks, before, pause):
    """Answered polls of every device per day, and what its ports and itself carried.

    One device at a time with its own short read, so that polling is not held up."""
    start, end = marks[0], marks[-1]
    with db.engine.connect() as c:
        known = (
            run(
                c,
                """SELECT id,name,site,platform FROM devices WHERE tenant=:t
                ORDER BY site,name""",
                t=tenant,
            )
            .mappings()
            .all()
        )
    days = [[0, 0, 0] for _ in range(DAYS)]
    devices, ports = [], []
    for d in known:
        with db.engine.connect() as c:
            # Hours are UTC. In a time zone off by half an hour the edges move by that.
            rows = history._rows(
                c, d["id"], history.HOUR, before - before % history.HOUR, end
            )
            latest = run(
                c, "SELECT latest FROM devices WHERE id=:i", i=d["id"]
            ).scalar()
        counts, past = [0, 0, 0], [0, 0, 0]
        held: dict = {}
        carried: dict = {}
        for r in rows:
            if r["bucket"] < start - start % history.HOUR:
                _add(past, r)
                continue
            _add(counts, r)
            _add(days[max(0, min(DAYS, bisect_right(marks, r["bucket"])) - 1)], r)
            history.merge_figures(held, history._load(r["metrics"]))
            for name, p in history._load(r["ports"]).items():
                if p[0]:
                    carried.setdefault(name, []).append(p)
        devices.append(
            {
                "name": d["name"],
                "site": d["site"],
                "counts": counts,
                "past": past,
                "figures": {
                    k: {"avg": round(held[k][1] / held[k][0], 1), "max": held[k][2]}
                    for k in ("cpu", "memory", "disk")
                    if k in held
                },
            }
        )
        found = [
            x
            for name, hours in carried.items()
            if (x := _port(name, hours)) is not None
        ]
        if found:
            info = history._load(latest)
            words = {
                p.get("port"): p.get("description")
                for p in info.get("ports") or []
                if isinstance(p, dict)
            }
            ends = {
                n.get("port"): n.get("remote_name")
                for n in info.get("neighbors") or []
                if isinstance(n, dict)
            }
            for x in found:
                x |= {
                    "device": d["name"],
                    "site": d["site"],
                    "to": ends.get(x["port"]) or words.get(x["port"]) or "",
                }
            ports.extend(found)
        time.sleep(pause)
    return devices, days, ports


def _port(name, hours):
    """How full a port was, from its hourly averages, or None without a known speed."""
    speed = next((p[6] for p in reversed(hours) if p[6]), 0)
    if not speed:
        return None
    use = [100 * max(p[1], p[2]) / p[0] / speed for p in hours]
    n = sum(p[0] for p in hours)
    return {
        "port": name,
        "speed": speed,
        "average": 100
        * max(sum(p[1] for p in hours), sum(p[2] for p in hours))
        / n
        / speed,
        "p95": history._percentile(use),
        "peak": 100 * max(max(p[3], p[4]) for p in hours) / speed,
        "busy": sum(u >= HOT for u in use),
    }


def _internet(c, tenant, start, end):
    """{site: [seconds measured, seconds down]} from the pings of each site."""
    return {
        r.site: [int(r.seconds), int(r.down)]
        for r in run(
            c,
            """SELECT site,SUM(seconds) AS seconds,SUM(down) AS down FROM site_ping_history
            WHERE tenant=:t AND bucket>=:a AND bucket<:b GROUP BY site""",
            t=tenant,
            a=start,
            b=end,
        )
        if r.seconds
    }


def _issues(c, tenant, start, end):
    import issues

    count = run(
        c,
        """SELECT COALESCE(SUM(CASE WHEN i.opened>=:a AND i.opened<:b THEN 1 ELSE 0 END),0) AS opened,
        COALESCE(SUM(CASE WHEN i.closed>=:a AND i.closed<:b THEN 1 ELSE 0 END),0) AS closed,
        COALESCE(SUM(CASE WHEN i.closed IS NULL THEN 1 ELSE 0 END),0) AS still,
        COALESCE(SUM(CASE WHEN i.closed IS NULL AND i.severity='critical' THEN 1 ELSE 0 END),0) AS critical
        FROM issues i JOIN devices d ON d.id=i.device WHERE d.tenant=:t""",
        t=tenant,
        a=start,
        b=end,
    ).one()
    rows = run(
        c,
        """SELECT i.kind,i.subject,i.severity,i.opened,d.name,d.site FROM issues i
        JOIN devices d ON d.id=i.device WHERE d.tenant=:t AND i.closed IS NULL
        ORDER BY CASE i.severity WHEN 'critical' THEN 0 ELSE 1 END,i.opened LIMIT 10""",
        t=tenant,
    ).all()
    return {
        "opened": int(count.opened),
        "closed": int(count.closed),
        "open": int(count.still),
        "critical": int(count.critical),
        "list": [
            {
                "title": issues.KINDS.get(r.kind, ("", r.kind))[1],
                "subject": r.subject,
                "severity": r.severity,
                "opened": r.opened,
                "device": r.name,
                "site": r.site,
            }
            for r in rows
        ],
    }


def _findings(tenant):
    """The recommendation rules, with the same finding on several devices as one line."""
    import recommendations

    found = recommendations.evaluate(reader(tenant))
    scores = [s["score"] for s in found["sites"].values() if s["devices"]]
    groups: dict = {}
    for x in found["findings"]:
        g = groups.setdefault(
            (x["severity"], x["title"]),
            {
                "severity": x["severity"],
                "title": x["title"],
                "action": x["action"],
                "where": [],
                "count": 0,
            },
        )
        g["count"] += 1
        place = x["device_name"] or x["site"]
        if place and place not in g["where"]:
            g["where"].append(place)
    return {
        # The mean of the sites: one total over many sites is always 0.
        "score": round(sum(scores) / len(scores)) if scores else None,
        "counts": found["overall"]["counts"],
        "groups": list(groups.values()),
    }


def _cves(tenant):
    import threat_intel

    found = threat_intel.report(reader(tenant))
    scanned = sum(d["state"] == "scanned" for d in found["devices"])
    if not scanned:
        return None
    import platforms

    return {
        "scanned": scanned,
        "devices": len(found["devices"]),
        "total": len(found["findings"]),
        "urgent": sum(f["priority"] == 1 for f in found["findings"]),
        "exploited": sum(bool(f["kev"]) for f in found["findings"]),
        "overdue": sum(f["overdue"] for f in found["findings"]),
        "releases": [
            {
                "name": f"{platforms.REGISTRY[p['platform']].label} {p['version']}"
                if p["platform"] in platforms.REGISTRY
                else f"{p['platform']} {p['version']}",
                "devices": len(p["devices"]),
                "urgent": p["counts"]["p1"],
                "total": p["counts"]["total"],
                "deadline": p["deadline"],
                "target": (p["target"] or {}).get("version"),
            }
            for p in found["plans"][:8]
        ],
    }


def _section(name, tenant, read):
    """A part that cannot be read is named in the report. It never looks like "no risks"."""
    try:
        return read(tenant)
    except Exception as exc:  # noqa: BLE001 - the rest of the report still counts
        events.emit(
            "alert.report.incomplete",
            tenant=tenant,
            part=name,
            error=_where(exc),
        )
        return {"unavailable": True}


def share(counts):
    return history._share(counts)


def _total(rows):
    return [sum(r[i] for r in rows) for i in range(3)]


def _up(pair):
    """Share of the measured time the internet connection worked."""
    import wan_quality

    return wan_quality._availability(pair[1], pair[0]) if pair else None


def gather(tenant, at, timezone, pause=0.01):
    """Everything the pages show for the seven days that ended at local midnight `at`."""
    tz = zone(timezone)
    marks = period(at, tz)
    start, end = marks[0], marks[-1]
    before = period(start, tz)[0]
    devices, days, ports = _devices(tenant, marks, before, pause)
    with db.engine.connect() as c:
        name = _organization(c, tenant)
        names = [
            r[0]
            for r in run(
                c, "SELECT name FROM sites WHERE tenant=:t ORDER BY name", t=tenant
            )
        ]
        pings, old_pings = (
            _internet(c, tenant, start, end),
            _internet(c, tenant, before, start),
        )
        outages = [
            {
                "site": r.site,
                "started": max(r.started, start),
                "seconds": min(r.ended, end) - max(r.started, start),
            }
            for r in run(
                c,
                """SELECT site,started,ended FROM site_outages WHERE tenant=:t
                AND ended>:a AND started<:b""",
                t=tenant,
                a=start,
                b=end,
            )
        ]
        found = _issues(c, tenant, start, end)
        previous = run(
            c,
            """SELECT summary FROM reports WHERE tenant=:t AND ended=:e
            AND kind='weekly' AND summary IS NOT NULL ORDER BY created DESC LIMIT 1""",
            t=tenant,
            e=start,
        ).scalar()
    sites = []
    for site in names:
        mine = [d for d in devices if d["site"] == site]
        sites.append(
            {
                "name": site,
                "devices": len(mine),
                "answered": share(_total([d["counts"] for d in mine])),
                "before": share(_total([d["past"] for d in mine])),
                "internet": _up(pings.get(site)),
                "down": pings[site][1] if site in pings else None,
                "outages": sum(
                    o["seconds"] >= 1 and o["site"] == site for o in outages
                ),
            }
        )

    def joined(found):
        return [sum(p[i] for p in found.values()) for i in (0, 1)] if found else None

    return {
        "name": name,
        "timezone": timezone,
        "marks": marks,
        "created": now(),
        "previous": json.loads(previous) if previous else None,
        "answered": share(_total([d["counts"] for d in devices])),
        "answered_before": share(_total([d["past"] for d in devices])),
        "internet": _up(joined(pings)),
        "internet_before": _up(joined(old_pings)),
        "days": [share(n) for n in days],
        "devices": devices,
        "sites": sites,
        "outages": sorted(outages, key=lambda o: -o["seconds"]),
        "ports": sorted(ports, key=lambda p: (-p["p95"], -p["peak"])),
        "issues": found,
        "findings": _section("recommendations", tenant, _findings),
        "cves": _section("CVEs", tenant, _cves),
    }


def summarize(data):
    """The figures kept with the report: for the list, the email and the next report."""
    risks = data["findings"]
    return {
        "devices": len(data["devices"]),
        "answered": data["answered"],
        "internet": data["internet"],
        "busy_ports": sum(p["p95"] >= HOT for p in data["ports"]),
        "open_issues": data["issues"]["open"],
        "critical_issues": data["issues"]["critical"],
        "score": risks.get("score"),
        "urgent_cves": (data["cves"] or {}).get("urgent"),
    }


# ================================================================ worker


def due(t=None):
    """Schedules whose time has come. Only active organizations get reports."""
    t = t or now()
    made = 0
    with db.engine.begin() as c:
        rows = (
            run(
                c,
                """SELECT s.*,o.status FROM report_schedules s
                JOIN organizations o ON o.id=s.tenant WHERE s.enabled=1 AND s.due<=:t""",
                t=t,
            )
            .mappings()
            .all()
        )
        for r in rows:
            if not run(
                c,
                "UPDATE report_schedules SET due=:next WHERE tenant=:t AND due=:due AND enabled=1",
                next=next_due(r["weekday"], r["hour"], zone(r["timezone"]), t),
                t=r["tenant"],
                due=r["due"],
            ).rowcount:
                continue  # Another worker was first, or it was changed just now.
            if r["status"] == "active" and _queue(
                c,
                r["tenant"],
                r["due"],
                r["timezone"],
                "Schedule",
                json.loads(r["recipients"]),
                scheduled=True,
            ):
                made += 1
        made += _due_flare(c, t)
    return made


def _due_flare(c, t):
    """The same for the monthly report about Stratum Flare, where it is on."""
    made = 0
    for r in (
        run(
            c,
            """SELECT s.*,o.status FROM report_schedules s
            JOIN organizations o ON o.id=s.tenant WHERE s.flare=1 AND s.flare_due<=:t""",
            t=t,
        )
        .mappings()
        .all()
    ):
        tz = zone(r["timezone"])
        if not run(
            c,
            """UPDATE report_schedules SET flare_due=:next WHERE tenant=:t
            AND flare_due=:due AND flare=1""",
            next=flare_report.next_due(r["hour"], tz, t),
            t=r["tenant"],
            due=r["flare_due"],
        ).rowcount:
            continue
        if (
            r["status"] == "active"
            and flare_report.available(c, r["tenant"])
            and _queue(
                c,
                r["tenant"],
                r["flare_due"],
                r["timezone"],
                "Schedule",
                json.loads(r["recipients"]),
                scheduled=True,
                kind="flare",
            )
        ):
            made += 1
    return made


def _finish(row, state, **fields):
    """Close or move on a claimed row. A row whose lease was taken over stays as it is."""
    values = {"state": state, "problem": None} | fields
    with db.engine.begin() as c:
        return run(
            c,
            f"UPDATE reports SET {','.join(f'{k}=:{k}' for k in values)} "
            "WHERE id=:i AND attempts=:tried AND state=:held",
            i=row["id"],
            tried=row["attempts"],
            held=row["state"],
            **values,
        ).rowcount


def _build(row):
    import report_layout

    if row["kind"] == "flare":
        data = flare_report.gather(
            row["tenant"], row["started"], row["ended"], row["timezone"]
        )
        pdf, summary = flare_report.draw(data), flare_report.summarize(data)
    else:
        data = gather(row["tenant"], row["ended"], row["timezone"])
        pdf, summary = report_layout.draw(data), summarize(data)
    people = json.loads(row["recipients"])
    with db.engine.begin() as c:
        if not run(
            c,
            """UPDATE reports SET state=:s,summary=:m,bytes=:b,problem=NULL,attempts=0,due=0
            WHERE id=:i AND attempts=:a AND state='queued'""",
            s="sending" if people else "done",
            m=json.dumps(summary),
            b=len(pdf),
            i=row["id"],
            a=row["attempts"],
        ).rowcount:
            return
        run(
            c,
            "INSERT INTO report_files(report,content) VALUES(:i,:body)",
            i=row["id"],
            body=db.vault().encrypt(pdf).decode(),
        )
    events.emit("alert.report.created", tenant=row["tenant"], bytes=len(pdf))


def _span(row):
    tz = zone(row["timezone"])
    first = datetime.fromtimestamp(row["started"], tz)
    last = datetime.fromtimestamp(row["ended"] - 1, tz)
    return f"{first:%b} {first.day} to {last:%b} {last.day}, {last.year}"


def message(name, row, summary):
    """Subject and text of the email."""
    if row["kind"] == "flare":
        return flare_report.message(name, _span(row), summary)

    def percent(value):
        return "not measured" if value is None else f"{value:g}%"

    lines = [
        f"The weekly network report for {name}, {_span(row)}, is attached as a PDF.",
        "",
        f"Device polls answered: {percent(summary['answered'])}",
        f"Internet availability: {percent(summary['internet'])}",
        f"Ports over {HOT}% full: {summary['busy_ports']}",
        f"Open issues: {summary['open_issues']}, {summary['critical_issues']} critical",
    ]
    if summary["score"] is not None:
        lines.append(f"Health score: {summary['score']} of 100")
    lines += [
        "",
        (
            "Sent by Stratum. An administrator of the organization can change who gets this "
            "report under Overview › Reports."
        ),
    ]
    return f"Weekly network report · {name} · {_span(row)}"[:200], "\n".join(lines)


def _send(row):
    with db.engine.connect() as c:
        content = _content(c, row["id"])
        name = _organization(c, row["tenant"])
    if content is None:
        raise mail.MailError("The file of this report is missing. Make a new report.")
    subject, body = message(name, row, json.loads(row["summary"]))
    if not mail.deliver(
        row["tenant"],
        None,
        subject,
        body,
        json.loads(row["recipients"]),
        attachments=[(filename(name, row), "application/pdf", content)],
    ):
        raise mail.MailError(NO_MAILBOX)
    if _finish(row, "done", emailed=now()):
        events.emit(
            "alert.report.sent",
            tenant=row["tenant"],
            recipients=len(json.loads(row["recipients"])),
        )


def _where(exc):
    """The kind of error and the line it came from. Its text could hold device data."""
    last = traceback.extract_tb(exc.__traceback__)[-1]
    return f"{type(exc).__name__} at {os.path.basename(last.filename)}:{last.lineno}"


def work():
    """Take one waiting report a step further. Returns whether there was one."""
    t = now()
    with db.engine.begin() as c:
        row = (
            run(
                c,
                """UPDATE reports SET attempts=attempts+1,due=:lease WHERE id=(
                SELECT id FROM reports WHERE state IN ('queued','sending') AND due<=:n
                ORDER BY created LIMIT 1) AND state IN ('queued','sending') AND due<=:n
                RETURNING *""",
                n=t,
                lease=t + LEASE,
            )
            .mappings()
            .first()
        )
    if not row:
        return False
    try:
        # A worker that stops in the middle, for whatever reason, is not tried forever.
        if row["attempts"] > ATTEMPTS:
            raise RuntimeError("stopped before it finished")
        _build(row) if row["state"] == "queued" else _send(row)
    except Exception as exc:  # noqa: BLE001 - told on the page, tried again
        building = row["state"] == "queued"
        last = row["attempts"] >= ATTEMPTS
        known = isinstance(exc, mail.MailError)  # written for administrators
        why = (
            str(exc)[:300]
            if known
            else "The report could not be made. The System log has the reason."
            if building
            else "The email could not be sent."
        )
        _finish(
            row,
            "failed" if last else row["state"],
            problem=why,
            due=now() + 60 * 4 ** min(row["attempts"], 4),
        )
        events.emit(
            "alert.report.failed",
            tenant=row["tenant"],
            step="build" if building else "email",
            attempt=row["attempts"],
            error=why if known else _where(exc),
        )
    return True


def prune(c, cut):
    """Reports past their time (history.prune). Their files go with them."""
    return run(
        c,
        "DELETE FROM reports WHERE created<:cut AND state IN ('done','failed')",
        cut=cut,
    ).rowcount


def turn():
    import dbfailover

    if dbfailover.mode() != "primary":
        return False  # The onboard fallback only collects.
    due()
    return work()


async def worker():
    while True:
        try:
            if await asyncio.to_thread(turn):
                continue
        except Exception as exc:  # noqa: BLE001 - retried on the next turn
            events.emit("alert.report.failed", step="worker", error=type(exc).__name__)
        await asyncio.sleep(10)
