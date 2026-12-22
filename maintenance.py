"""Maintenance windows: planned work that mutes alerts for sites or single devices.

A window runs once, on chosen weekdays, or monthly on a weekday such as the second
Tuesday, at a wall-clock time in a time zone. Times follow daylight saving.

While a window covers something, alerts.py keeps the last state it alerted on and only
notes what changed. When the window is over it compares again: a device that went down
and came back stays quiet, one that is still down raises its alert then, and one that
was already down before the window reports its recovery. The comparison waits one more
poll after the end (``settle``), so the last reading from inside the window does not
raise a false alert.
"""

import json
import os
import uuid
from datetime import UTC, date, datetime, timedelta
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

import db
import reboots
from db import now, run
from tenancy import audit, require_admin, scope

MAX_ONCE = 30 * 24 * 60
MAX_REPEAT = 24 * 60
KEEP = 90 * 86400  # One-time windows stay listed this long after they end.


class Window(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    id: str = Field(default="", max_length=64)
    name: str = Field(min_length=1, max_length=120)
    # Whole sites, or only these devices. Devices win when both are given.
    sites: list[str] = Field(default_factory=list, max_length=500)
    devices: list[str] = Field(default_factory=list, max_length=500)
    repeats: Literal["once", "weekly", "monthly"] = "once"
    # Empty date and time start a one-time window right away.
    date: str = Field(default="", pattern=r"^(\d{4}-\d{2}-\d{2})?$")
    time: str = Field(default="", pattern=r"^(\d{2}:\d{2})?$")
    timezone: str = Field(default="UTC", max_length=64)
    minutes: int = Field(ge=5, le=MAX_ONCE)
    # Monday is 0. Monthly uses one day and the week: 1 to 4, or -1 for the last.
    days: list[int] = Field(default_factory=list, max_length=7)
    week: Literal[-1, 0, 1, 2, 3, 4] = 0
    until: str = Field(default="", pattern=r"^(\d{4}-\d{2}-\d{2})?$")


def settle():
    """Seconds after a window ends until its devices have been polled again."""
    try:
        return max(30, int(os.getenv("INTERVAL", "120"))) + 60
    except ValueError:
        return 180


# ================================================================ time


def _on(w, day):
    if day.weekday() not in w["days"]:
        return False
    if w["repeats"] == "weekly":
        return True
    if w["week"] == -1:
        return (day + timedelta(days=7)).month != day.month
    return (day.day - 1) // 7 + 1 == w["week"]


def _periods(w, after, before):
    """(start, end) pairs, in order, that end after ``after`` and start by ``before``."""
    length = w["minutes"] * 60
    if w["repeats"] == "once":
        pairs = [(w["starts"], w["starts"] + length)]
    else:
        tz = reboots.zone(w["timezone"]) or UTC
        first = datetime.fromtimestamp(max(after - length, w["starts"]), tz).date()
        last = datetime.fromtimestamp(before, tz).date()
        if w["until"]:
            last = min(last, date.fromisoformat(w["until"]))
        clock = datetime.strptime(w["local_time"], "%H:%M").time()
        pairs = []
        # A day early: near midnight a late start can still be running.
        day = first - timedelta(days=1)
        while day <= last:
            if _on(w, day):
                # A time skipped by daylight saving moves on by the lost hour.
                start = int(datetime.combine(day, clock, tz).timestamp())
                if start >= w["starts"]:
                    pairs.append((start, start + length))
            day += timedelta(days=1)
    for start, end in pairs:
        if start <= w["skipped"]:
            end = min(end, w["skipped"])
        if end > after and start <= before:
            yield start, end


def _load(row):
    return {**row, "days": json.loads(row["days"])}


def coverage(c, tenant, t=None):
    """What is muted now: ({site: until}, {device: until}) with ``until`` the time the
    alerts resume, including the settling time."""
    t = t or now()
    extra = settle()
    sites: dict[str, int] = {}
    devices: dict[str, int] = {}
    for row in (
        run(
            c,
            """SELECT * FROM maintenance_windows WHERE tenant=:t AND starts<=:n
            AND (repeats<>'once' OR starts+minutes*60>:cut)""",
            t=tenant,
            n=t,
            cut=t - extra,
        )
        .mappings()
        .all()
    ):
        until = max((e for _, e in _periods(_load(row), t - extra, t)), default=0)
        if not until:
            continue
        for site, device in run(
            c,
            "SELECT site,device FROM maintenance_targets WHERE maintenance=:i",
            i=row["id"],
        ):
            where, key = (devices, device) if device else (sites, site)
            where[key] = max(where.get(key, 0), until + extra)
    return sites, devices


# ================================================================ API


def _visible(c, user):
    """Windows in scope with their targets. A site administrator sees every window that
    touches their site, but only their own site's part of it."""
    targets: dict[str, list] = {}
    for r in run(
        c,
        """SELECT m.maintenance,m.site,m.device,d.name FROM maintenance_targets m
        LEFT JOIN devices d ON d.id=m.device AND d.tenant=m.tenant
        WHERE m.tenant=:t ORDER BY m.site,d.name""",
        t=user["tenant"],
    ):
        targets.setdefault(r.maintenance, []).append(r)
    for row in run(
        c,
        "SELECT * FROM maintenance_windows WHERE tenant=:t",
        t=user["tenant"],
    ).mappings():
        every = targets.get(row["id"], [])
        mine = [r for r in every if not user["scope"] or r.site == user["scope"]]
        if mine:
            yield _load(row), mine, len(mine) == len(every)


def listing(c, user):
    t = now()
    out = []
    for w, targets, whole in _visible(c, user):
        upcoming = next(_periods(w, t, max(t, w["starts"]) + 70 * 86400), None)
        active = bool(upcoming and upcoming[0] <= t)
        if not upcoming and w["starts"] + w["minutes"] * 60 < t - KEEP:
            continue
        first = datetime.fromtimestamp(w["starts"], reboots.zone(w["timezone"]) or UTC)
        out.append(
            {
                **{
                    k: w[k]
                    for k in (
                        "id",
                        "name",
                        "repeats",
                        "minutes",
                        "timezone",
                        "days",
                        "week",
                        "until",
                        "creator",
                    )
                },
                "date": first.strftime("%Y-%m-%d"),
                "time": w["local_time"],
                "sites": sorted({r.site for r in targets if not r.device}),
                "devices": [
                    {"id": r.device, "name": r.name or "Removed device", "site": r.site}
                    for r in targets
                    if r.device
                ],
                "state": "active" if active else "planned" if upcoming else "ended",
                "start": upcoming[0] if upcoming else w["starts"],
                "end": upcoming[1]
                if upcoming
                else min(w["starts"] + w["minutes"] * 60, w["skipped"] or 1 << 60),
                "editable": whole,
            }
        )
    order = {"active": 0, "planned": 1, "ended": 2}
    return sorted(
        out,
        key=lambda w: (
            order[w["state"]],
            -w["start"] if w["state"] == "ended" else w["start"],
        ),
    )


def _owned(c, user, uid):
    for w, _, whole in _visible(c, user):
        if w["id"] == uid:
            if not whole:
                raise HTTPException(
                    403,
                    "This window also covers other sites. An organization administrator changes it",
                )
            return w
    raise HTTPException(404, "Maintenance window unavailable")


def _targets(c, user, data):
    known = {
        s
        for (s,) in run(
            c,
            "SELECT name FROM sites WHERE tenant=:tenant AND (:scope='' OR name=:scope)",
            **scope(user),
        )
    }
    if data.devices:
        homes = dict(
            run(
                c,
                "SELECT id,site FROM devices WHERE tenant=:tenant AND (:scope='' OR site=:scope)",
                **scope(user),
            ).all()
        )
        if not set(data.devices) <= set(homes):
            raise HTTPException(404, "Device unavailable")
        return sorted({(homes[d], d) for d in data.devices})
    if not data.sites:
        raise HTTPException(422, "Choose at least one site or device")
    if not set(data.sites) <= known:
        raise HTTPException(404, "Site unavailable")
    return sorted({(s, "") for s in data.sites})


def _schedule(data):
    """Checked columns for the window's time."""
    if data.date and data.date[:4] > str(datetime.now(UTC).year + 5):
        raise HTTPException(422, "Plan at most five years ahead")
    tz = reboots.zone(data.timezone)
    if tz is None:
        raise HTTPException(422, "Unknown time zone")
    if data.repeats == "once":
        if bool(data.date) != bool(data.time):
            raise HTTPException(422, "Enter both a date and a time")
        starts = (
            reboots.to_utc(data.date, data.time, data.timezone) if data.date else now()
        )
        if starts + data.minutes * 60 <= now():
            raise HTTPException(422, "This window would already be over")
        clock = datetime.fromtimestamp(starts, tz).strftime("%H:%M")
        return {"starts": starts, "clock": clock, "days": [], "week": 0, "until": ""}
    if data.minutes > MAX_REPEAT:
        raise HTTPException(422, "A repeating window can last up to 24 hours")
    days = sorted(set(data.days))
    if not days or days[0] < 0 or days[-1] > 6:
        raise HTTPException(422, "Choose the days it runs on")
    if data.repeats == "monthly" and (len(days) != 1 or not data.week):
        raise HTTPException(422, "Choose one weekday and which week of the month")
    if not data.time:
        raise HTTPException(422, "Enter a start time")
    try:
        clock = datetime.strptime(data.time, "%H:%M").time()
        first = date.fromisoformat(data.date) if data.date else datetime.now(tz).date()
        if data.until and date.fromisoformat(data.until) < first:
            raise HTTPException(422, "The last day is before the first")
        starts = int(datetime.combine(first, clock, tz).timestamp())
    except (ValueError, OverflowError):
        raise HTTPException(422, "Enter a valid date and time") from None
    return {
        "starts": starts,
        "clock": data.time,
        "days": days,
        "week": data.week if data.repeats == "monthly" else 0,
        "until": data.until,
    }


def save(user, data: Window):
    require_admin(user)
    plan = _schedule(data)
    t = now()
    uid = data.id or uuid.uuid4().hex
    values = {
        "i": uid,
        "t": user["tenant"],
        "n": data.name,
        "r": data.repeats,
        "s": plan["starts"],
        "m": data.minutes,
        "z": data.timezone,
        "l": plan["clock"],
        "d": json.dumps(plan["days"]),
        "w": plan["week"],
        "u": plan["until"],
    }
    if data.repeats != "once":
        trial = {
            "repeats": data.repeats,
            "starts": plan["starts"],
            "minutes": data.minutes,
            "timezone": data.timezone,
            "local_time": plan["clock"],
            "days": plan["days"],
            "week": plan["week"],
            "until": plan["until"],
            "skipped": 0,
        }
        if not next(_periods(trial, t, max(t, plan["starts"]) + 70 * 86400), None):
            raise HTTPException(422, "No date matches before the last day")
    with db.engine.begin() as c:
        targets = _targets(c, user, data)
        if data.id:
            _owned(c, user, data.id)
            run(
                c,
                """UPDATE maintenance_windows SET name=:n,repeats=:r,starts=:s,minutes=:m,
                timezone=:z,local_time=:l,days=:d,week=:w,until=:u,skipped=0
                WHERE id=:i AND tenant=:t""",
                **values,
            )
            run(c, "DELETE FROM maintenance_targets WHERE maintenance=:i", i=uid)
        else:
            run(
                c,
                """INSERT INTO maintenance_windows(id,tenant,name,repeats,starts,minutes,
                timezone,local_time,days,week,until,creator,created)
                VALUES(:i,:t,:n,:r,:s,:m,:z,:l,:d,:w,:u,:by,:now)""",
                by=user["name"],
                now=t,
                **values,
            )
        for site, device in targets:
            run(
                c,
                """INSERT INTO maintenance_targets(maintenance,tenant,site,device)
                VALUES(:i,:t,:s,:d)""",
                i=uid,
                t=user["tenant"],
                s=site,
                d=device,
            )
        sites = sorted({s for s, _ in targets})
        audit(
            c,
            user,
            "Maintenance window " + ("changed" if data.id else "added"),
            data.name,
            sites[0] if len(sites) == 1 else None,
        )
    return {"id": uid}


def end(user, uid):
    """Stop the period that is running. A repeating window runs again next time."""
    require_admin(user)
    with db.engine.begin() as c:
        w = _owned(c, user, uid)
        t = now()
        if not any(start <= t for start, _ in _periods(w, t, t)):
            raise HTTPException(409, "This window is not running")
        run(c, "UPDATE maintenance_windows SET skipped=:n WHERE id=:i", n=t, i=uid)
        audit(c, user, "Maintenance window ended early", w["name"])
    return {"ended": True}


def remove(user, uid):
    require_admin(user)
    with db.engine.begin() as c:
        w = _owned(c, user, uid)
        t = now()
        if any(start <= t for start, _ in _periods(w, t, t)):
            raise HTTPException(409, "End this window before you delete it")
        run(c, "DELETE FROM maintenance_targets WHERE maintenance=:i", i=uid)
        run(c, "DELETE FROM maintenance_windows WHERE id=:i", i=uid)
        audit(c, user, "Maintenance window deleted", w["name"])
    return {"removed": True}
