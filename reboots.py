"""Scheduled restarts, the site time zone and device clock checks.

An administrator picks a device, a date and a time in the site's own time zone. The
time is stored in UTC, so daylight saving changes cannot move it. The restart rides on
the device's first poll at or after that time, on whoever polls it (the central worker
or the site connector); drivers.restart reads the device clock first and refuses when
it is more than drivers.CLOCK_LIMIT seconds from Stratum's clock or NTP is configured
but not synchronized.

Before a restart can be scheduled the device's clock is checked live (a "clock check"
rides on the next poll, which the request makes immediate). Afterwards Stratum follows
the device until it answers again.

Writes stay off by default: Settings › Device writes › Scheduled restarts.
"""

import json
import uuid
from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError, available_timezones

from fastapi import HTTPException
from pydantic import BaseModel, Field

import config_save
import db
from db import now, run
from drivers import CLOCK_LIMIT, RESTARTS, clock_verdict
from tenancy import audit, log, require_admin, scope

SETTING = "restart"
# A clock check older than this cannot back a new schedule.
CLOCK_FRESH = 10 * 60
# A clock check that no poll picked up in this time is reported as not answered.
CLOCK_WAIT = 3 * 60
LEAD = 5 * 60
HORIZON = 60 * 24 * 3600
# A restart that no poll could send within this time of its slot is not sent at all.
LATE = 15 * 60
# The poller has this long to answer once a restart was handed out.
ANSWER = 5 * 60
# Followed until the device answers again; after this it is reported as not back.
RETURN = 45 * 60
OPEN = ("scheduled", "sending", "sent", "down")
DONE = ("done", "not_back", "failed", "missed", "cancelled")

# Platforms Stratum cannot restart through an API: the command to run instead.
MANUAL = {
    "ios": "reload",
    "aoss": "reload",
    "os10": "reload",
    "sonic": "sudo reboot",
    "aos8": "reload",
}
CLOCK_TEXT = {
    "clock": "The device clock is {offset} from Stratum's clock. Fix the clock (NTP) and check again.",
    "ntp": "NTP is configured on the device but not synchronized. Check its NTP servers and check again.",
    "unread": "Stratum could not read the device clock.",
}
CODES = {
    "sent": "Restart sent.",
    "clock": "Not restarted: the device clock was {offset} from Stratum's clock at the scheduled time.",
    "ntp": "Not restarted: NTP on the device was not synchronized at the scheduled time.",
    "unread": "Not restarted: Stratum could not read the device clock at the scheduled time.",
    "refused": "Not restarted: the device refused. The account needs write access (privilege 15 or an administrator role).",
    "unreachable": "Not restarted: the device could not be reached at the scheduled time.",
    "failed": "The device did not confirm the restart.",
    "image": "Not restarted: Stratum could not tell which software image the switch is running, so it did not choose one.",
    "save_failed": "Not restarted: saving the running configuration failed, so the restart was not sent.",
    "unsupported": "Stratum cannot restart this platform through its API.",
}
OLD_POLLER = "The Stratum Sensor is older than this server and ignored the restart. Update the Stratum Sensor."


class Schedule(BaseModel):
    date: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")
    time: str = Field(pattern=r"^\d{2}:\d{2}$")
    reason: str = Field(min_length=1, max_length=160)
    save: bool = True


class TimeZone(BaseModel):
    timezone: str = Field(max_length=64)


# ---------------------------------------------------------------- time zones


def zone(name):
    if not name or name not in zones():
        return None
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        return None


_ZONES: set = set()


def zones():
    if not _ZONES:
        _ZONES.update(n for n in available_timezones() if "/" in n or n == "UTC")
    return _ZONES


def to_utc(day, clock, name):
    """Unix time of a wall-clock time in a time zone. Refuses times that do not exist
    (clocks jump forward) and times that happen twice (clocks fall back)."""
    tz = zone(name)
    if tz is None:
        raise HTTPException(422, "Choose the site's time zone first.")
    try:
        naive = datetime.fromisoformat(f"{day}T{clock}")
    except ValueError:
        raise HTTPException(422, "Enter a valid date and time.") from None
    first, second = naive.replace(tzinfo=tz, fold=0), naive.replace(tzinfo=tz, fold=1)
    if first.utcoffset() != second.utcoffset():
        back = first.astimezone(UTC).astimezone(tz).replace(tzinfo=None)
        if back != naive:
            raise HTTPException(
                422,
                f"{naive:%H:%M} does not happen on {naive:%b} {naive.day} in {name}: clocks move "
                "forward that night. Choose another time.",
            )
        raise HTTPException(
            422,
            f"{naive:%H:%M} happens twice on {naive:%b} {naive.day} in {name}: clocks move back "
            "that night. Choose a time outside that hour.",
        )
    return int(first.timestamp())


def describe(at, name):
    """{"local", "abbr", "offset"} for a Unix time in a time zone."""
    tz = zone(name) or UTC
    moment = datetime.fromtimestamp(at, tz)
    offset = moment.utcoffset() or timedelta()
    minutes = int(offset.total_seconds() // 60)
    sign = "+" if minutes >= 0 else "-"
    return {
        "local": moment.strftime("%Y-%m-%dT%H:%M"),
        "abbr": moment.tzname() or "",
        "offset": f"UTC{sign}{abs(minutes) // 60:02d}:{abs(minutes) % 60:02d}",
    }


def site_zone(c, tenant, site):
    return (
        run(
            c,
            "SELECT timezone FROM sites WHERE tenant=:t AND name=:s",
            t=tenant,
            s=site,
        ).scalar()
        or ""
    )


def set_zone(user, site, data):
    if data.timezone and zone(data.timezone) is None:
        raise HTTPException(422, "Unknown time zone.")
    require_admin(user)
    if user["scope"] and user["scope"] != site:
        raise HTTPException(404, "Site unavailable")
    if user.get("sites") is not None and site not in user["sites"]:
        raise HTTPException(404, "Site unavailable")
    with db.engine.begin() as c:
        if not run(
            c,
            "UPDATE sites SET timezone=:z WHERE tenant=:t AND name=:s",
            z=data.timezone,
            t=user["tenant"],
            s=site,
        ).rowcount:
            raise HTTPException(404, "Site unavailable")
        audit(c, user, "Site time zone " + (data.timezone or "cleared"), site, site)
    return {"site": site, "timezone": data.timezone}


def zone_list():
    return sorted(zones())


# ---------------------------------------------------------------- clock checks


def offset_text(seconds):
    seconds = abs(float(seconds or 0))
    if seconds < 90:
        return f"{seconds:.0f} seconds"
    if seconds < 5400:
        return f"{seconds / 60:.0f} minutes"
    if seconds < 172800:
        return f"{seconds / 3600:.1f} hours"
    return f"{seconds / 86400:.0f} days"


def clock_job(c, uid):
    """{"server": now} when a clock check rides on this poll, else None."""
    t = now()
    if run(
        c,
        """UPDATE device_clocks SET checked=-1 WHERE device=:i AND checked IS NULL
        AND requested>:w""",
        i=uid,
        w=t - CLOCK_WAIT,
    ).rowcount:
        return {"server": t}
    return None


def clock_pending(c, uid):
    return bool(
        run(
            c, "SELECT 1 FROM device_clocks WHERE device=:i AND checked=-1", i=uid
        ).first()
    )


def clean_clock(report):
    """Only the fields Stratum shows, with fixed values."""
    if not isinstance(report, dict):
        return {"verdict": "unread", "error": "old"}
    offset = report.get("offset")
    ntp = report.get("ntp")
    clean = {
        "offset": round(float(offset), 1)
        if isinstance(offset, (int, float)) and abs(offset) < 10**10
        else None,
        "ntp": ntp if ntp in ("synced", "unsynced", "none", "unknown") else "unknown",
    }
    clean["verdict"] = clock_verdict(clean)
    if clean["verdict"] == "unread" and report.get("error") in (
        "refused",
        "unreachable",
        "unsupported",
        "failed",
    ):
        clean["error"] = report["error"]
    return clean


def record_clock(c, uid, report, error=False):
    """Store a clock check that rode on a poll. Called inside the poll's transaction."""
    clean = (
        {"verdict": "unread", "error": "unreachable"} if error else clean_clock(report)
    )
    run(
        c,
        "UPDATE device_clocks SET checked=:t,report=:r WHERE device=:i AND checked=-1",
        t=now(),
        r=json.dumps(clean),
        i=uid,
    )


def request_clock(user, uid):
    require_admin(user)
    with db.engine.begin() as c:
        row = _device(c, user, uid)
        support, _ = _support(row)
        if support != "api":
            raise HTTPException(409, "Stratum cannot read this device's clock.")
        t = now()
        if not run(
            c,
            "UPDATE device_clocks SET requested=:t,checked=NULL,report=NULL WHERE device=:i",
            t=t,
            i=uid,
        ).rowcount:
            run(
                c,
                "INSERT INTO device_clocks(device,requested) VALUES(:i,:t)",
                i=uid,
                t=t,
            )
        # Poll now unless a poll is running; its next turn picks the check up.
        run(c, "UPDATE devices SET due=0 WHERE id=:i AND until_at<=:t", i=uid, t=t)
    return status(user, uid)


def _clock_view(c, uid):
    row = (
        run(
            c,
            "SELECT requested,checked,report FROM device_clocks WHERE device=:i",
            i=uid,
        )
        .mappings()
        .first()
    )
    if not row or not row["requested"]:
        return {"state": "none"}
    t = now()
    if row["checked"] is None or row["checked"] == -1:
        if row["requested"] < t - CLOCK_WAIT:
            return {
                "state": "failed",
                "message": "The device was not polled in time to check its clock. Check that it is online and try again.",
            }
        return {"state": "checking", "requested": row["requested"]}
    report = json.loads(row["report"] or "{}")
    verdict = report.get("verdict", "unread")
    view = {
        "state": "ok" if verdict == "ok" else "failed",
        "checked": row["checked"],
        "fresh": row["checked"] > t - CLOCK_FRESH,
        "offset": report.get("offset"),
        "ntp": report.get("ntp", "unknown"),
        "verdict": verdict,
    }
    if verdict != "ok":
        message = CLOCK_TEXT[verdict].format(offset=offset_text(report.get("offset")))
        if verdict == "unread" and report.get("error") == "refused":
            message += " The account was refused."
        elif verdict == "unread":
            message += " Check that the device is online and its API answers."
        view["message"] = message
    return view


# ---------------------------------------------------------------- schedules


def _device(c, user, uid):
    row = (
        run(
            c,
            """SELECT id,name,site,platform,parent,latest,until_at FROM devices WHERE id=:i
            AND tenant=:tenant AND (:scope='' OR site=:scope)""",
            i=uid,
            **scope(user),
        )
        .mappings()
        .first()
    )
    if not row or (user.get("sites") is not None and row["site"] not in user["sites"]):
        raise HTTPException(404, "Device not found")
    return row


def _support(row):
    """("api"|"manual"|"unifi"|None, detail)."""
    if row["platform"] in ("fortiswitch", "fortiap"):
        return None, "Restart this device from its FortiGate."
    if row["platform"] == "unifi-device" or row["parent"]:
        return (
            "unifi",
            "UniFi devices restart through their console: use Wizards › Restart device.",
        )
    if row["platform"] in RESTARTS:
        return "api", ""
    if row["platform"] in MANUAL:
        return "manual", MANUAL[row["platform"]]
    return None, ""


def _schedule_view(r):
    item = dict(r)
    item.update(describe(r["at"], r["timezone"]))
    item["save_first"] = bool(r["save_first"])
    item["clock"] = json.loads(r["clock"]) if r["clock"] else None
    item["late"] = r["state"] == "down" and (r["sent"] or 0) < now() - RETURN
    return item


def _schedules(c, where, **params):
    return [
        _schedule_view(r)
        for r in run(
            c,
            f"""SELECT r.id,r.device,r.site,r.at,r.timezone,r.local_time,r.save_first,
            r.reason,r.actor,r.created,r.state,r.sent,r.finished,r.outcome,r.clock,
            r.cancelled_by,d.name AS device_name,d.platform
            FROM reboot_schedules r JOIN devices d ON d.id=r.device WHERE {where}
            ORDER BY r.created DESC, r.at DESC LIMIT 50""",
            **params,
        ).mappings()
    ]


def status(user, uid):
    with db.engine.begin() as c:
        row = _device(c, user, uid)
        support, detail = _support(row)
        tz = site_zone(c, user["tenant"], row["site"])
        on = config_save.enabled(c, SETTING)
        blocked = ""
        if user["role"] != "admin":
            blocked = "Administrator access required."
        elif support == "api" and not on:
            blocked = "Scheduled restarts are off. A platform administrator can turn them on in Settings › Device writes."
        latest = json.loads(row["latest"] or "{}")
        history = _schedules(c, "r.device=:i", i=uid)
        return {
            "support": support,
            "detail": detail,
            "enabled": on,
            "blocked": blocked,
            "site": row["site"],
            "timezone": tz,
            "now": describe(now(), tz) if tz else None,
            "online": latest.get("status") in ("online", "partial"),
            "clock": _clock_view(c, uid),
            "clock_limit": CLOCK_LIMIT,
            "save_supported": row["platform"] != "junos",
            "pending": next((s for s in history if s["state"] in OPEN), None),
            "history": [s for s in history if s["state"] not in OPEN][:10],
        }


def schedule(user, uid, data):
    require_admin(user)
    with db.engine.begin() as c:
        row = _device(c, user, uid)
        support, detail = _support(row)
        if support != "api":
            raise HTTPException(
                409,
                detail
                if support == "unifi"
                else "Stratum cannot restart this platform through its API.",
            )
        if not config_save.enabled(c, SETTING):
            raise HTTPException(
                409,
                "Scheduled restarts are off. A platform administrator can turn them on in Settings › Device writes.",
            )
        if run(
            c,
            "SELECT 1 FROM reboot_schedules WHERE device=:i AND state IN ('scheduled','sending','sent','down')",
            i=uid,
        ).first():
            raise HTTPException(
                409, "This device already has a restart scheduled. Cancel it first."
            )
        tz = site_zone(c, user["tenant"], row["site"])
        at = to_utc(data.date, data.time, tz)
        t = now()
        if at < t + LEAD:
            raise HTTPException(
                422, "Choose a time at least 5 minutes from now (site time)."
            )
        if at > t + HORIZON:
            raise HTTPException(422, "Choose a time within the next 60 days.")
        clock = _clock_view(c, uid)
        if clock["state"] != "ok" or not clock.get("fresh"):
            raise HTTPException(
                409,
                clock.get("message")
                or "Check the device clock first. Stratum restarts a device only when its clock is right.",
            )
        sid = uuid.uuid4().hex
        run(
            c,
            """INSERT INTO reboot_schedules(id,tenant,site,device,at,timezone,local_time,
            save_first,reason,actor,created,state)
            VALUES(:id,:t,:s,:d,:at,:z,:l,:save,:r,:a,:now,'scheduled')""",
            id=sid,
            t=user["tenant"],
            s=row["site"],
            d=uid,
            at=at,
            z=tz,
            l=f"{data.date}T{data.time}",
            save=int(data.save and row["platform"] != "junos"),
            r=data.reason.strip(),
            a=user["name"],
            now=t,
        )
        audit(
            c,
            user,
            f"Restart scheduled for {data.date} {data.time} {describe(at, tz)['abbr']}",
            row["name"],
            row["site"],
        )
    return status(user, uid)


def cancel(user, sid):
    require_admin(user)
    with db.engine.begin() as c:
        row = (
            run(
                c,
                """SELECT r.device,r.site,d.name FROM reboot_schedules r JOIN devices d ON d.id=r.device
                WHERE r.id=:id AND r.tenant=:tenant AND (:scope='' OR r.site=:scope)""",
                id=sid,
                **scope(user),
            )
            .mappings()
            .first()
        )
        if not row or (
            user.get("sites") is not None and row["site"] not in user["sites"]
        ):
            raise HTTPException(404, "Schedule not found")
        if not run(
            c,
            """UPDATE reboot_schedules SET state='cancelled',finished=:t,cancelled_by=:a
            WHERE id=:id AND state='scheduled'""",
            t=now(),
            a=user["name"],
            id=sid,
        ).rowcount:
            raise HTTPException(
                409,
                "This restart was already sent or finished, so it cannot be cancelled.",
            )
        audit(c, user, "Scheduled restart cancelled", row["name"], row["site"])
    return status(user, row["device"])


def site_view(user, site=""):
    """Every restart at the sites in scope, newest first, for Scheduled tasks."""
    where = "r.tenant=:tenant AND (:scope='' OR r.site=:scope) AND (:site='' OR r.site=:site)"
    with db.engine.connect() as c:
        # Open restarts first, so a long history never pushes an upcoming one out of the list.
        items = _schedules(
            c, where + f" AND r.state IN {OPEN!r}", site=site, **scope(user)
        )
        seen = {i["id"] for i in items}
        items += [
            i
            for i in _schedules(c, where, site=site, **scope(user))
            if i["id"] not in seen
        ]
    if user.get("sites") is not None:
        items = [i for i in items if i["site"] in user["sites"]]
    return items


# ---------------------------------------------------------------- poll hooks


def nudge(c):
    """Make devices with a restart due poll now, so the restart is on time."""
    t = now()
    run(
        c,
        """UPDATE devices SET due=0 WHERE due>:t AND id IN
        (SELECT device FROM reboot_schedules WHERE state='scheduled' AND at<=:t)""",
        t=t,
    )


def claim(c, uid):
    """The restart job for this poll, or None. Marks it as sending. A restart whose
    slot passed more than LATE ago, or with restarts turned off, is not sent."""
    t = now()
    row = (
        run(
            c,
            "SELECT id,at,save_first FROM reboot_schedules WHERE device=:i AND state='scheduled' AND at<=:t",
            i=uid,
            t=t,
        )
        .mappings()
        .first()
    )
    if not row:
        return None
    if row["at"] < t - LATE or not config_save.enabled(c, SETTING):
        run(
            c,
            "UPDATE reboot_schedules SET state='missed',finished=:t,outcome=:o WHERE id=:id",
            t=t,
            o="Not sent: the device was not polled within 15 minutes of the scheduled time."
            if row["at"] < t - LATE
            else "Not sent: scheduled restarts were turned off.",
            id=row["id"],
        )
        _note(c, row["id"], "missed")
        return None
    run(
        c,
        "UPDATE reboot_schedules SET state='sending',sent=:t WHERE id=:id AND state='scheduled'",
        t=t,
        id=row["id"],
    )
    return {"id": row["id"], "server": t, "save": bool(row["save_first"])}


def sending(c, uid):
    return (
        run(
            c,
            "SELECT id FROM reboot_schedules WHERE device=:i AND state='sending'",
            i=uid,
        ).scalar()
        is not None
    )


def _note(c, sid, what):
    row = run(
        c,
        "SELECT r.tenant,r.site,d.name FROM reboot_schedules r JOIN devices d ON d.id=r.device WHERE r.id=:id",
        id=sid,
    ).first()
    if row:
        log(c, "stratum", "Scheduled restart " + what, row[2], row[0], row[1])


def record(c, uid, outcome, error=False):
    """Store the restart outcome that rode on a poll (inside the poll's transaction).
    outcome is {"code", "clock"} from drivers.restart, or None from an older poller."""
    sid = run(
        c,
        "SELECT id FROM reboot_schedules WHERE device=:i AND state='sending'",
        i=uid,
    ).scalar()
    if sid is None:
        return
    t = now()
    if error:
        code, clock = "unreachable", {}
    elif not isinstance(outcome, dict):
        code, clock = None, {}
    else:
        code = outcome.get("code")
        clock = clean_clock(outcome.get("clock")) if outcome.get("clock") else {}
        if code not in CODES:
            code = "failed"
    if code is None:
        state, text = "failed", OLD_POLLER
    else:
        state = "sent" if code == "sent" else "failed"
        text = CODES[code].format(offset=offset_text(clock.get("offset")))
    run(
        c,
        """UPDATE reboot_schedules SET state=:s,outcome=:o,clock=:k,
        finished=CASE WHEN :s='failed' THEN :t ELSE finished END WHERE id=:id""",
        s=state,
        o=text,
        k=json.dumps(clock) if clock else None,
        t=t,
        id=sid,
    )
    _note(c, sid, "sent" if state == "sent" else "failed")


BOOT_SLACK = 120  # seconds of uptime rounding and clock drift between polls


def after_poll(c, uid, online, booted=None):
    """Follow a sent restart: down once a poll fails, done once it answers again.

    ``booted`` is when the device last started (poll stamp minus its uptime), or
    None where the platform does not report uptime. With it, Stratum confirms the
    restart happened rather than inferring it from a failed poll.
    """
    t = now()
    if not online:
        run(
            c,
            "UPDATE reboot_schedules SET state='down' WHERE device=:i AND state='sent'",
            i=uid,
        )
        return
    for row in run(
        c,
        "SELECT id,state,sent FROM reboot_schedules WHERE device=:i AND state IN ('sent','down','not_back')",
        i=uid,
    ).mappings():
        sent = row["sent"] or 0
        restarted = booted is not None and booted >= sent - BOOT_SLACK
        settled = sent <= t - 10 * 60
        if booted is not None and not restarted:
            # Uptime says it has been running since before the restart was sent.
            if not settled:
                continue
            run(
                c,
                "UPDATE reboot_schedules SET state='failed',finished=:t,outcome=:o WHERE id=:id",
                t=t,
                o="The device did not restart: its uptime shows it has run since before the restart was sent.",
                id=row["id"],
            )
            _note(c, row["id"], "failed")
            continue
        if row["state"] == "sent" and not restarted and not settled:
            # Still answering right after the restart was sent: it may not be down yet.
            continue
        if restarted:
            text = "Restarted and back online."
        elif row["state"] != "sent":
            text = "Back online."
        else:
            text = "The device answered every poll since the restart was sent. Check its uptime to confirm it restarted."
        run(
            c,
            "UPDATE reboot_schedules SET state='done',finished=:t,outcome=:o WHERE id=:id",
            t=t,
            o=text,
            id=row["id"],
        )
        _note(c, row["id"], "finished")


def expire(c):
    """Answers that never came, and devices that did not come back."""
    t = now()
    for sid in run(
        c,
        "SELECT id FROM reboot_schedules WHERE state='sending' AND sent<:t",
        t=t - ANSWER,
    ).scalars():
        run(
            c,
            "UPDATE reboot_schedules SET state='failed',finished=:t,outcome=:o WHERE id=:id",
            t=t,
            o="No answer from the poller. The restart may or may not have been sent; check the device.",
            id=sid,
        )
        _note(c, sid, "failed")
    for sid in run(
        c,
        "SELECT id FROM reboot_schedules WHERE state='down' AND sent<:t",
        t=t - RETURN,
    ).scalars():
        run(
            c,
            "UPDATE reboot_schedules SET state='not_back',outcome=:o WHERE id=:id",
            o="Not back after 45 minutes. Check the device's power and uplink, or its console.",
            id=sid,
        )
        _note(c, sid, "not back")
