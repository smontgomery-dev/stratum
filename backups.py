"""Configuration backups: schedules, captures, history and comparison.

A backup rides on a device's poll, central or through its site connector, and is
encrypted after config_reader.sanitize removed the secrets. The poll lease fences
local and remote snapshots. See docs/config-backups.md.
"""

import hashlib
import re
import uuid
from collections import Counter
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, Field

import alerts
import config_restore
import config_save
import db
import platforms
from config_reader import KEY_NUMBER, REASONS, REDACTED, sanitize
from db import now, run, vault
from tenancy import audit, require_admin, scope

Hours = Literal[0, 1, 6, 12, 24, 168]
RETRY = (
    300  # The first retry after a failed capture; each next one waits twice as long.
)
RETRY_MAX = 6 * 3600
TRIES = 3  # Captures asked for once give up after this many failures.
ALERT_AFTER = 3  # Failures in a row before the alert rule speaks up.
SETTLE = 60  # Wait after a change message, so one editing session is one version.
QUIET = 600  # At most one capture per device in this time because of change messages.
BATCH = 1000

WHY = {
    "offline": "The device did not answer its last poll.",
    "timeout": "The device took too long to send its configuration.",
    "denied": "The account may not read the configuration. Give it the rights to show the running configuration.",
    "too_large": "The configuration is larger than Stratum keeps.",
    "release": "Backups are not supported on this software release.",
    "token": "Add a FortiOS REST API token with read and write access to System to this FortiGate.",
    "certificate": "The device's certificate or SSH key is not trusted yet. Confirm it on the device page.",
    "incomplete": "The device sent only part of its configuration.",
    "unreadable": "The device's answer could not be read as a configuration.",
}
# Waiting on someone to set something up, or on the device: not a failure to alert on.
EXPECTED = ("offline", "token")


class Schedule(BaseModel):
    # None keeps the schedule and only asks for a capture.
    hours: Hours | None = None
    immediate: bool = False
    # Go back to the site's schedule.
    follow: bool = False


class Policy(BaseModel):
    # An empty site means every site the administrator can see.
    site: str = Field(default="", max_length=160)
    hours: Hours
    # Also replace schedules set on single devices.
    replace: bool = False


class Bulk(BaseModel):
    devices: list[str] = Field(min_length=1, max_length=BATCH)
    hours: Hours | None = None
    immediate: bool = False
    follow: bool = False


class Note(BaseModel):
    note: str = Field(default="", max_length=200)
    kept: bool = False


def supported(platform):
    return platforms.has(platform, platforms.BACKUP)


def why_not(platform):
    """Why a device has no backups of its own, for people."""
    p = platforms.get(platform)
    if platform in ("fortiswitch", "fortiap"):
        return "Included in the backup of its FortiGate"
    if platform == "unifi-device":
        return "Included in the settings snapshot of its UniFi console"
    if platform.startswith("meraki"):
        return "Kept in the Meraki Dashboard"
    if p and "SNMP" in p.api:
        return "Read over SNMP, which has no configuration"
    return "Stratum has no configuration read for this platform"


def authorize(c, user, uid):
    require_admin(user)
    site = run(
        c,
        "SELECT site FROM devices WHERE id=:i AND tenant=:tenant AND (:scope='' OR site=:scope)",
        i=uid,
        **scope(user),
    ).scalar()
    if not site:
        raise HTTPException(404, "Device unavailable")
    return site


# ------------------------------------------------------------ schedules


def _plan(c, d, data, t):
    """Apply a schedule, a capture request or both to one device."""
    hours, own = data.hours, 1
    if data.follow:
        hours = (
            run(
                c,
                "SELECT hours FROM backup_policies WHERE tenant=:t AND site=:s",
                t=d["tenant"],
                s=d["site"],
            ).scalar()
            or 0
        )
        own = 0
    if hours is None:
        run(
            c,
            """INSERT INTO backup_jobs(device,hours,due) VALUES(:i,0,:d)
            ON CONFLICT(device) DO UPDATE SET due=:d""",
            i=d["id"],
            d=t,
        )
    else:
        run(
            c,
            """INSERT INTO backup_jobs(device,hours,due,own) VALUES(:i,:h,:d,:own)
            ON CONFLICT(device) DO UPDATE SET hours=:h,due=:d,own=:own""",
            i=d["id"],
            h=hours,
            d=t if hours or data.immediate else 0,
            own=own,
        )
    if hours is None or data.immediate:
        run(c, "UPDATE devices SET due=0 WHERE id=:i", i=d["id"])
    return hours


def schedule(user, uid, data):
    return bulk(
        user,
        Bulk(
            devices=[uid],
            hours=data.hours,
            immediate=data.immediate,
            follow=data.follow,
        ),
    )


def bulk(user, data):
    """The same schedule or capture request for one or many devices, or for none."""
    require_admin(user)
    if data.hours is None and not data.immediate and not data.follow:
        raise HTTPException(422, "Choose a schedule or a capture")
    t = now()
    with db.engine.begin() as c:
        rows = {
            r["id"]: r
            for r in run(
                c,
                "SELECT id,name,site,tenant,platform FROM devices WHERE tenant=:tenant AND (:scope='' OR site=:scope)",
                **scope(user),
            ).mappings()
        }
        wanted = list(dict.fromkeys(data.devices))
        if any(i not in rows for i in wanted):
            raise HTTPException(404, "Device unavailable")
        for i in wanted:
            if not supported(rows[i]["platform"]):
                raise HTTPException(
                    422, f"{rows[i]['name']}: {why_not(rows[i]['platform'])}"
                )
        for i in wanted:
            hours = _plan(c, rows[i], data, t)
            words = (
                "Backup requested"
                if hours is None
                else "Backup schedule "
                + ("of the site" if data.follow else f"{hours}h" if hours else "off")
            )
            audit(c, user, words, i, rows[i]["site"])
    queued = data.immediate or bool(data.hours) or data.follow
    return {"queued": queued, "devices": len(wanted)}


def policy(user, data):
    """One schedule for every device at a site, present and future."""
    require_admin(user)
    t = now()
    with db.engine.begin() as c:
        sites = [
            r[0]
            for r in run(
                c,
                """SELECT name FROM sites WHERE tenant=:tenant AND (:scope='' OR name=:scope)
                AND (:s='' OR name=:s) ORDER BY name""",
                s=data.site,
                **scope(user),
            )
        ]
        if not sites:
            raise HTTPException(404, "Site unavailable")
        for site in sites:
            key = {"t": user["tenant"], "s": site}
            run(
                c,
                """INSERT INTO backup_policies(tenant,site,hours) VALUES(:t,:s,:h)
                ON CONFLICT(tenant,site) DO UPDATE SET hours=:h""",
                h=data.hours,
                **key,
            )
            # Devices without a job of their own get one at their next poll (adopt).
            run(
                c,
                f"""UPDATE backup_jobs SET hours=:h,own=0,
                due=CASE WHEN :h=0 THEN 0 WHEN due>0 AND due<:d THEN due ELSE :d END
                WHERE device IN (SELECT id FROM devices WHERE tenant=:t AND site=:s)
                {"" if data.replace else "AND own=0"}""",
                h=data.hours,
                d=t,
                **key,
            )
            audit(
                c,
                user,
                f"Site backup schedule {data.hours}h"
                if data.hours
                else "Site backup schedule off",
                site,
                site,
            )
    return {"saved": True, "sites": len(sites)}


def adopt(c, uid):
    """Give a new or moved device the schedule of its site."""
    row = run(
        c,
        """SELECT d.platform,p.hours FROM devices d
        JOIN backup_policies p ON p.tenant=d.tenant AND p.site=d.site
        WHERE d.id=:i AND p.hours>0
        AND NOT EXISTS(SELECT 1 FROM backup_jobs j WHERE j.device=d.id)""",
        i=uid,
    ).first()
    if row and supported(row.platform):
        run(
            c,
            "INSERT INTO backup_jobs(device,hours,due) VALUES(:i,:h,:t) ON CONFLICT(device) DO NOTHING",
            i=uid,
            h=row.hours,
            t=now(),
        )


def changed(c, uid):
    """The device said its configuration changed: bring its next capture forward."""
    t = now()
    run(
        c,
        """UPDATE backup_jobs SET due=CASE WHEN COALESCE(checked,0)+:quiet>:soon
            THEN checked+:quiet ELSE :soon END
        WHERE device=:i AND hours>0 AND fails=0
        AND due>CASE WHEN COALESCE(checked,0)+:quiet>:soon THEN checked+:quiet ELSE :soon END""",
        i=uid,
        soon=t + SETTLE,
        quiet=QUIET,
    )


# ------------------------------------------------------------ captures


def claim(c, uid):
    """Whether the poll that starts now reads the configuration. Marks it as asked, so
    a capture that becomes due during the poll is left for the next one."""
    adopt(c, uid)
    if config_save.holding(c, uid):
        return False
    return bool(
        run(
            c,
            "UPDATE backup_jobs SET asked=:t WHERE device=:i AND due>0 AND due<=:t",
            i=uid,
            t=now(),
        ).rowcount
    )


def asked(c, uid):
    return bool(
        run(
            c,
            "SELECT 1 FROM backup_jobs WHERE device=:i AND asked IS NOT NULL",
            i=uid,
        ).scalar()
    )


def text_of(encrypted):
    """A stored version, redacted by today's rules, which may be stricter than those
    it was stored with. Every reader of a stored configuration goes through here."""
    text = vault().decrypt(encrypted.encode()).decode()
    try:
        return sanitize(text)
    except ValueError:
        return REDACTED


def same(old, new):
    """Whether two versions are the same configuration. Versions stored before redacted
    lines kept their command words, or before NTP servers with a key number were kept,
    match those lines. So do structured ones from before empty containers were kept."""
    if old == new:
        return True
    a, b = old.split("\n"), new.split("\n")
    if old.startswith("/") and not any(x.endswith(" = {}") for x in a):
        b = [x for x in b if not x.endswith(" = {}")]
    return len(a) == len(b) and all(
        x == y or (x == REDACTED and (y.endswith(REDACTED) or KEY_NUMBER.match(y)))
        for x, y in zip(a, b, strict=True)
    )


def _failed(c, uid, job, code, t):
    code = code if code in REASONS else "unreadable"
    fails = (job.fails or 0) + 1
    if job.hours:
        limit = min(job.hours * 3600, RETRY_MAX)
        due = t + min(RETRY * 2 ** min(fails - 1, 10), limit)
    else:
        due = t + RETRY if fails < TRIES else 0
    alert = (
        job.hours > 0
        and not job.alerted
        and fails >= ALERT_AFTER
        and code not in EXPECTED
    )
    if alert:
        alert = alerts.backup(
            c, uid, "configuration backup failing. " + WHY[code], failing=True
        )
    run(
        c,
        """UPDATE backup_jobs SET checked=:t,outcome='unavailable',reason=:r,due=:n,
        fails=:f,failing_since=COALESCE(failing_since,:t),alerted=:a,asked=NULL
        WHERE device=:i""",
        i=uid,
        t=t,
        r=code,
        n=due,
        f=fails if job.hours or fails < TRIES else 0,
        a=1 if alert or job.alerted else 0,
    )


def record(c, uid, release, text, t, error=None):
    """Keep what a poll read, or why it read nothing."""
    import compliance  # It reads stored versions through this module.

    job = run(
        c,
        "SELECT hours,due,fails,alerted,asked FROM backup_jobs WHERE device=:i AND asked IS NOT NULL",
        i=uid,
    ).first()
    if not job:
        return
    try:
        # A connector's text is redacted again here: it may run older rules.
        config = sanitize(text) if text else None
    except ValueError as exc:
        config, error = None, getattr(exc, "code", None)
    if config is None:
        _failed(c, uid, job, error, t)
        return
    digest = hashlib.sha256(config.encode()).hexdigest()
    previous = run(
        c,
        "SELECT id,digest,encrypted FROM site_versions WHERE device=:i ORDER BY sequence_no DESC LIMIT 1",
        i=uid,
    ).first()
    outcome = "unchanged"
    if previous is None or previous.digest != digest:
        encrypted = vault().encrypt(config.encode()).decode()
        before = text_of(previous.encrypted) if previous else None
        if before is not None and same(before, config):
            # Only the redaction got better. That is not a change on the device.
            run(
                c,
                "UPDATE config_versions SET digest=:h,encrypted=:e WHERE id=:v",
                h=digest,
                e=encrypted,
                v=previous.id,
            )
        else:
            version_id = uuid.uuid4().hex
            added, removed = tally(before, config) if before is not None else (None, 0)
            run(
                c,
                """INSERT INTO config_versions(id,device,stamp,digest,encrypted,release)
                VALUES(:v,:i,:t,:h,:e,:r)""",
                v=version_id,
                i=uid,
                t=t,
                h=digest,
                e=encrypted,
                r=release,
            )
            run(
                c,
                """INSERT INTO version_sites(version,tenant,site,sequence_no)
                SELECT :v,tenant,site,COALESCE((SELECT MAX(sequence_no) FROM site_versions WHERE device=:i),0)+1 FROM devices WHERE id=:i""",
                v=version_id,
                i=uid,
            )
            run(
                c,
                "INSERT INTO version_details(version,added,removed) VALUES(:v,:a,:r)",
                v=version_id,
                a=added,
                r=removed if previous else None,
            )
            outcome = "changed" if previous else "baseline"
            if previous:
                alerts.config_changed(c, uid, added, removed)
            compliance.captured(c, uid, before, config)
    if job.alerted:
        alerts.backup(c, uid, "configuration backup working again", failing=False)
    run(
        c,
        """UPDATE backup_jobs SET checked=:t,good=:t,outcome=:o,due=:n,reason=NULL,
        fails=0,failing_since=NULL,alerted=0,asked=NULL WHERE device=:i""",
        i=uid,
        t=t,
        o=outcome,
        # Asked for again while this one was being read: read once more.
        n=job.due if job.due > job.asked else t + 3600 * job.hours if job.hours else 0,
    )


# ------------------------------------------------------------ comparison

PATH = re.compile(r"^(/.*?) = (.*)$")
INDEX = re.compile(r"\[(\d+)\]")
NAMES = ("name", "id", "sequence", "seq", "number", "vlan-id", "address", "prefix")


def readable(text):
    """Flattened JSON with list positions replaced by names: /interface[3]/mtu becomes
    /interface[Vlan10]/mtu. Without this, one new interface renumbers every line after
    it. CLI text is returned as it is."""
    lines = text.split("\n")
    if not lines or not lines[0].startswith("/"):
        return lines
    found: dict[str, dict] = {}
    for line in lines:
        m = PATH.match(line)
        if m:
            holder, _, leaf = m[1].rpartition("/")
            leaf = leaf.rpartition(":")[2]
            if holder.endswith("]") and leaf in NAMES:
                found.setdefault(holder, {}).setdefault(leaf, m[2].strip('"'))
    named, taken = {}, Counter()
    for holder, leaves in found.items():
        value = next(leaves[n] for n in NAMES if n in leaves)
        named[holder] = value
        taken[holder[: holder.rindex("[")], value] += 1
    out = []
    for line in lines:
        m = PATH.match(line)
        path = m[1] if m else ""
        parts, last = [], 0
        for i in INDEX.finditer(path):
            value = named.get(path[: i.end()])
            if value and taken[path[: i.start()], value] == 1 and REDACTED != value:
                parts.append(path[last : i.start()] + f"[{value}]")
                last = i.end()
        out.append("".join(parts) + line[last:] if parts else line)
    return out


def tally(old, new):
    """Lines added and removed. Lines that only moved count as neither."""
    a, b = Counter(readable(old)), Counter(readable(new))
    return (b - a).total(), (a - b).total()


def opcodes(a, b):
    """SequenceMatcher without the equal start and end, which on a large
    configuration is nearly all of it."""
    from difflib import SequenceMatcher

    start = 0
    while start < min(len(a), len(b)) and a[start] == b[start]:
        start += 1
    end = 0
    while end < min(len(a), len(b)) - start and a[-1 - end] == b[-1 - end]:
        end += 1
    if start:
        yield "equal", 0, start, 0, start
    middle = SequenceMatcher(None, a[start : len(a) - end], b[start : len(b) - end])
    for op, i, j, m, n in middle.get_opcodes():
        yield op, i + start, j + start, m + start, n + start
    if end:
        yield "equal", len(a) - end, len(a), len(b) - end, len(b)


def difference(a, b, context=None):
    """Side by side rows [op, line, text, line, text]. With context, a long unchanged
    stretch becomes one ["skip", number of lines] row."""
    rows: list[list] = []
    codes = list(opcodes(a, b))
    for at, (op, i, j, m, n) in enumerate(codes):
        if op == "equal" and context is not None:
            head = context if at else 0
            tail = context if at < len(codes) - 1 else 0
            if j - i > head + tail + 1:
                rows += [
                    ["equal", i + k + 1, a[i + k], m + k + 1, b[m + k]]
                    for k in range(head)
                ]
                rows.append(["skip", j - i - head - tail])
                rows += [
                    ["equal", j - k, a[j - k - 1], n - k, b[n - k - 1]]
                    for k in reversed(range(tail))
                ]
                continue
        for offset in range(max(j - i, n - m)):
            x, y = i + offset, m + offset
            rows.append(
                [
                    op,
                    x + 1 if x < j else None,
                    a[x] if x < j else "",
                    y + 1 if y < n else None,
                    b[y] if y < n else "",
                ]
            )
    return rows


def compare(user, uid, left, right, context=None):
    old, new = version(user, uid, left), version(user, uid, right)
    added, removed = tally(old, new)
    return {
        "rows": difference(readable(old), readable(new), context),
        "added": added,
        "removed": removed,
    }


# ------------------------------------------------------------ views


def state(job, t):
    """One word for how a device's backups are doing."""
    if job is None or not (job["hours"] or job["checked"] or job["due"]):
        return "off"
    if job["outcome"] == "unavailable":
        if job["reason"] in EXPECTED:
            return "setup" if job["reason"] == "token" else "offline"
        return "failing"
    if not job["checked"]:
        return "waiting"
    if not job["hours"]:
        return "once"
    if job["due"] and t - (job["good"] or job["checked"]) > 2 * 3600 * job["hours"]:
        return "late"
    return "ok"


def overview(user):
    """Every device an administrator can see, with how its backups are doing."""
    require_admin(user)
    t = now()
    with db.engine.connect() as c:
        jobs = {
            r["device"]: dict(r)
            for r in run(
                c,
                """SELECT j.* FROM backup_jobs j JOIN devices d ON d.id=j.device
                WHERE d.tenant=:tenant AND (:scope='' OR d.site=:scope)""",
                **scope(user),
            ).mappings()
        }
        counts = {
            r.device: r
            for r in run(
                c,
                """SELECT device,COUNT(*) AS versions,MAX(stamp) AS newest,
                MAX(sequence_no) AS last FROM site_versions
                WHERE tenant=:tenant AND (:scope='' OR site=:scope) GROUP BY device""",
                **scope(user),
            )
        }
        recent = {
            r.device: r
            for r in run(
                c,
                """SELECT v.device,v.sequence_no,x.added,x.removed FROM site_versions v
                JOIN version_details x ON x.version=v.id
                WHERE v.tenant=:tenant AND (:scope='' OR v.site=:scope)
                AND NOT EXISTS(SELECT 1 FROM version_sites s JOIN config_versions n ON n.id=s.version
                    WHERE n.device=v.device AND s.tenant=v.tenant AND s.site=v.site
                    AND s.sequence_no>v.sequence_no)""",
                **scope(user),
            )
        }
        devices, without = [], []
        for d in run(
            c,
            """SELECT id,name,site,platform,offline_at FROM devices
            WHERE tenant=:tenant AND (:scope='' OR site=:scope) ORDER BY site,name""",
            **scope(user),
        ).mappings():
            d = dict(d)
            away = d.pop("offline_at") is not None
            if not supported(d["platform"]):
                without.append(dict(d, why=why_not(d["platform"])))
                continue
            job, held, last = (
                jobs.get(d["id"]),
                counts.get(d["id"]),
                recent.get(d["id"]),
            )
            job = job or dict.fromkeys(
                ("hours", "due", "checked", "good", "outcome", "reason", "own")
            )
            devices.append(
                dict(
                    d,
                    # Marked offline (offline.py): backups go on when it is back in use.
                    state="ignored" if away else state(job, t),
                    hours=job["hours"] or 0,
                    own=bool(job["own"]),
                    due=job["due"] or 0,
                    good=job["good"],
                    checked=job["checked"],
                    why=WHY.get(job["reason"] or ""),
                    versions=held.versions if held else 0,
                    # The first version is where history starts, not a change.
                    changed=held.newest if held and held.last > 1 else None,
                    added=last.added if last else None,
                    removed=last.removed if last else None,
                )
            )
        policies = {
            r.site: r.hours
            for r in run(
                c,
                "SELECT site,hours FROM backup_policies WHERE tenant=:tenant AND (:scope='' OR site=:scope)",
                **scope(user),
            )
        }
    return {"now": t, "devices": devices, "without": without, "policies": policies}


def timeline(user, uid):
    with db.engine.connect() as c:
        site = authorize(c, user, uid)
        job = (
            run(
                c,
                """SELECT hours,due,checked,outcome,reason,fails,good,own,asked
                FROM backup_jobs WHERE device=:i""",
                i=uid,
            )
            .mappings()
            .first()
        )
        versions = run(
            c,
            """SELECT v.id,v.stamp,v.release,v.digest,x.note,COALESCE(x.kept,0) AS kept,
            x.added,x.removed FROM site_versions v
            LEFT JOIN version_details x ON x.version=v.id
            WHERE v.device=:i AND v.site=:s ORDER BY v.sequence_no DESC""",
            i=uid,
            s=site,
        )
        return {
            "schedule": dict(job, state=state(job, now()), why=WHY.get(job["reason"]))
            if job
            else {},
            "versions": [dict(v._mapping, kept=bool(v.kept)) for v in versions],
        }


def _stored(c, uid, vid, site):
    encrypted = run(
        c,
        "SELECT encrypted FROM site_versions WHERE device=:i AND id=:v AND site=:s",
        i=uid,
        s=site,
        v=vid,
    ).scalar()
    if not encrypted:
        raise HTTPException(404, "Version unavailable")
    return encrypted


def version(user, uid, vid):
    with db.engine.begin() as c:
        site = authorize(c, user, uid)
        encrypted = _stored(c, uid, vid, site)
        audit(c, user, "Read config version", vid, site)
        return text_of(encrypted)


def annotate(user, uid, vid, data):
    """A note on a version, and whether it outlives the history time."""
    with db.engine.begin() as c:
        site = authorize(c, user, uid)
        _stored(c, uid, vid, site)
        run(
            c,
            """INSERT INTO version_details(version,note,kept) VALUES(:v,:n,:k)
            ON CONFLICT(version) DO UPDATE SET note=:n,kept=:k""",
            v=vid,
            n=" ".join(data.note.split()) or None,
            k=int(data.kept),
        )
        audit(c, user, "Config version note", vid, site)
    return {"saved": True}


def restore(user, uid, vid):
    """The lines that would bring the device from its newest backup back to this one.
    Nothing is sent: an administrator reviews and applies them."""
    with db.engine.connect() as c:
        authorize(c, user, uid)
        platform = run(c, "SELECT platform FROM devices WHERE id=:i", i=uid).scalar()
        newest = run(
            c,
            "SELECT id,stamp FROM site_versions WHERE device=:i ORDER BY sequence_no DESC LIMIT 1",
            i=uid,
        ).first()
    target = version(user, uid, vid)
    current = version(user, uid, newest.id)
    return dict(
        config_restore.plan(platform, current, target),
        platform=platform,
        current=newest.stamp,
    )


def prune(c, cut, keep=10):
    """Remove versions older than cut, except kept ones and each device's newest."""
    return run(
        c,
        """DELETE FROM config_versions WHERE stamp<:cut
        AND id NOT IN (SELECT version FROM version_details WHERE kept=1)
        AND (SELECT COUNT(*) FROM config_versions n WHERE n.device=config_versions.device
            AND n.stamp>config_versions.stamp)>=:keep""",
        cut=cut,
        keep=keep,
    ).rowcount


def access_lists(user, uid, vid):
    """ACLs in an already scoped, audited, redacted backup, in the vendor-neutral model."""
    import acl

    config = version(user, uid, vid)
    with db.engine.connect() as c:
        platform = run(c, "SELECT platform FROM devices WHERE id=:i", i=uid).scalar()
    return acl.project(platform or "", config)


def latest_config(c, user, uid):
    """The newest saved configuration for an administrator's ACL plan, audited."""
    if user.get("role") != "admin":
        return None
    row = run(
        c,
        "SELECT id,encrypted,site FROM site_versions WHERE device=:i AND tenant=:t AND (:scope='' OR site=:scope) ORDER BY sequence_no DESC LIMIT 1",
        i=uid,
        t=user["tenant"],
        scope=user.get("scope") or "",
    ).first()
    if row is None:
        return None
    audit(c, user, "Read config version", row.id, row.site)
    return text_of(row.encrypted)
