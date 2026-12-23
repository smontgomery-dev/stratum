"""Site rollouts: one software release on many Catalyst 9000 switches, in waves.

software_updates.py updates one switch: copy the image ahead, activate it with the
switch's auto-abort timer, commit once it is back. A rollout runs that for a site:

1. Pre-checks before anything is scheduled (review), and the images are copied to every
   switch right away. No wave starts while a copy is still running.
2. A pilot switch first, then waves of up to WAVE_MAX switches. Right before its wave,
   each switch is checked again and the links it has up are stored as its baseline.
3. After the reload the links are compared with the baseline before the commit
   (software_updates._settled). A switch that lost links returns to its previous release.
4. A soak time after each wave, then the updated switches are compared once more, and
   only then the next wave starts, inside the maintenance window.

Anything that goes wrong pauses the rollout: later waves wait for an administrator.
A finished rollout can be rolled back with the image of the previous release, which is
another rollout with the same checks.

advance() runs in the central worker for every site; the switch steps themselves run on
whichever side polls the switch. Writes need Settings › Device writes › Scheduled
software updates, like a single update.
"""

import json
import uuid

from fastapi import HTTPException
from pydantic import BaseModel, Field

import approvals
import config_save
import db
import reboots
import software_updates as su
import threat_intel
from db import now, run
from drivers import release_numbers
from tenancy import audit, log, require_admin, scope

WAVE_MAX = 8  # Steps run one at a time: more would outlast the 15 minutes for a start.
DEVICES_MAX = 200
OPEN = ("scheduled", "running", "paused")
# Steps before the switch was told to reload: such a job can simply be tried again.
NOT_STARTED = (
    "",
    "queued",
    "download",
    "check",
    "copy",
    "verify",
    "add",
    "ready",
)
BAD = ("failed", "rolled_back", "not_back", "missed")
FRESH = 15 * 60
BACKUP_AGE = 7 * 86400


class Review(BaseModel):
    site: str = Field(min_length=1, max_length=100)
    devices: list[str] = Field(default_factory=list, max_length=DEVICES_MAX)
    image: str = Field(default="", max_length=40)
    clocks: bool = False


class Create(BaseModel):
    site: str = Field(min_length=1, max_length=100)
    image: str = Field(min_length=8, max_length=40)
    waves: list[list[str]] = Field(min_length=1, max_length=DEVICES_MAX)
    date: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")
    time: str = Field(pattern=r"^\d{2}:\d{2}$")
    window_minutes: int = Field(default=240, ge=60, le=1440)
    soak_minutes: int = Field(default=15, ge=0, le=1440)
    abort_minutes: int = Field(default=90, ge=60, le=240)
    backup: bool = True


class Resume(BaseModel):
    date: str = Field(default="", pattern=r"^(\d{4}-\d{2}-\d{2})?$")
    time: str = Field(default="", pattern=r"^(\d{2}:\d{2})?$")


class Switch(BaseModel):
    job: str = Field(min_length=8, max_length=40)


def _site(c, user, name):
    """The site, when this person may see it."""
    found = run(
        c,
        "SELECT name FROM sites WHERE tenant=:tenant AND name=:n AND (:scope='' OR name=:scope)",
        n=name,
        **scope(user),
    ).scalar()
    if not found or (user.get("sites") is not None and found not in user["sites"]):
        raise HTTPException(404, "Site not found")
    return found


# ---------------------------------------------------------------- review


def _devices(c, user, site):
    return {
        r["id"]: r
        for r in run(
            c,
            """SELECT id,name,site,platform,parent,address,latest FROM devices
            WHERE tenant=:t AND site=:s AND platform='iosxe' AND COALESCE(parent,'')=''
            ORDER BY name""",
            t=user["tenant"],
            s=site,
        ).mappings()
        if any(
            su.fits(family, json.loads(r["latest"] or "{}").get("model"))
            for family in su.FAMILIES
        )
        or not json.loads(r["latest"] or "{}").get("model")
    }


def links(rows):
    """{device: set of devices it is cabled to}, from LLDP and CDP names and addresses."""
    names, addresses = {}, {}
    for uid, r in rows.items():
        addresses[r["address"]] = uid
        for name in (r["name"], json.loads(r["latest"] or "{}").get("hostname")):
            if su.short_name(name):
                names[su.short_name(name)] = uid
    out: dict = {uid: set() for uid in rows}
    for uid, r in rows.items():
        for n in json.loads(r["latest"] or "{}").get("neighbors") or []:
            other = names.get(su.short_name(n.get("remote_name"))) or addresses.get(
                n.get("remote_address")
            )
            if other and other != uid:
                out[uid].add(other)
                out[other].add(uid)
    return out


def suggest(order, near):
    """Waves: one pilot, then growing groups, with cabled switches never together.

    order lists the devices from the edge to the core, so the switches that carry
    others come last."""
    if not order:
        return []
    waves, rest = [[order[0]]], order[1:]
    size = max(1, min(WAVE_MAX, -(-len(rest) // 3)))
    for uid in rest:
        # Never earlier than the wave after a switch behind it.
        first = max(
            [1] + [i + 1 for i, w in enumerate(waves) if any(x in near[uid] for x in w)]
        )
        for wave in waves[first:]:
            if len(wave) < size:
                wave.append(uid)
                break
        else:
            waves.append([uid])
    return waves


def _review(c, user, row, image, stored):
    """(problems, warnings) for one switch. A problem keeps it out of the rollout."""
    uid = row["id"]
    latest = json.loads(row["latest"] or "{}")
    problems = [
        p for p in su._checks(c, user, row, image) if not p.startswith("Scheduled ")
    ]
    if run(
        c,
        f"SELECT 1 FROM firmware_jobs WHERE device=:i AND state IN {su.OPEN!r}",
        i=uid,
    ).first():
        problems.append("This switch already has an update scheduled.")
    if run(
        c,
        "SELECT 1 FROM reboot_schedules WHERE device=:i AND state IN ('scheduled','sending')",
        i=uid,
    ).first():
        problems.append("This switch has a restart scheduled. Cancel it first.")
    clock = reboots._clock_view(c, uid)
    if clock["state"] == "failed":
        problems.append(clock["message"])
    warnings = []
    if not isinstance(latest.get("ports"), list):
        warnings.append(
            "Stratum does not read this switch's ports, so it cannot check its links after the reload."
        )
    good = run(c, "SELECT good FROM backup_jobs WHERE device=:i", i=uid).scalar()
    if not good or good < now() - BACKUP_AGE:
        warnings.append("No configuration backup from the last 7 days.")
    running = release_numbers(latest.get("release"))
    if image is not None:
        if running and (release_numbers(image["version"]) or running) < running:
            warnings.append(
                f"{image['version']} is older than the running {latest['release']}. Settings the older release does not know are lost."
            )
        if running and not _previous(stored, image["family"], latest.get("release")):
            warnings.append(
                f"No image of {latest['release']} is stored here. Upload it if you want to be able to roll back after the commit."
            )
    return problems, warnings, clock


def _previous(stored, family, release):
    """The stored image that brings a switch back to a release, or None."""
    wanted = release_numbers(release)
    for i in stored:
        if (
            wanted
            and i["family"] == family
            and release_numbers(i["version"]) == wanted
            and su.path_of(i).is_file()
        ):
            return i
    return None


def _stored(c, tenant):
    return (
        run(
            c,
            "SELECT * FROM firmware_images WHERE tenant=:t ORDER BY stamp DESC",
            t=tenant,
        )
        .mappings()
        .all()
    )


def review(user, data):
    """Every Catalyst 9000 switch at a site with its pre-checks, the images that fit,
    what each clears of the known CVEs, and suggested waves for the chosen switches."""
    require_admin(user)
    with db.engine.begin() as c:
        site = _site(c, user, data.site)
        rows = _devices(c, user, site)
        stored = _stored(c, user["tenant"])
        image = next((i for i in stored if i["id"] == data.image), None)
        if data.image and image is None:
            raise HTTPException(404, "Image not found")
        chosen = [d for d in data.devices if d in rows] or list(rows)
        zone = reboots.site_zone(c, user["tenant"], site)
        if data.clocks:
            _ask_clocks(c, chosen)
        near = links(rows)
        devices, ready = [], []
        for uid, r in rows.items():
            latest = json.loads(r["latest"] or "{}")
            problems, warnings, clock = _review(c, user, r, image, stored)
            if uid in chosen and not problems:
                ready.append(uid)
            devices.append(
                {
                    "id": uid,
                    "name": r["name"],
                    "model": latest.get("model"),
                    "release": latest.get("release"),
                    "online": latest.get("status") in ("online", "partial"),
                    "chosen": uid in chosen,
                    "problems": problems,
                    "warnings": warnings,
                    "clock": clock["state"],
                    "near": sorted(near[uid]),
                    "ports_up": len((su.baseline(latest) or {"up": ()})["up"]),
                }
            )
        ports = {d["id"]: d["ports_up"] for d in devices}
        order = sorted(ready, key=lambda i: (len(near[i]), ports[i], rows[i]["name"]))
        releases = {d["release"] for d in devices if d["id"] in chosen and d["release"]}
        exposure = threat_intel.compare(
            c, "iosxe", releases, [i["version"] for i in stored]
        )
        enabled = config_save.enabled(c, su.SETTING)
    return {
        "site": site,
        "timezone": zone,
        "now": reboots.describe(now(), zone) if zone else None,
        "enabled": enabled,
        "wave_max": WAVE_MAX,
        "devices": devices,
        "waves": suggest(order, near),
        "images": [
            dict(
                su._image_dict(i),
                fits=[
                    d["id"]
                    for d in devices
                    if su.fits(i["family"], d["model"])
                    and release_numbers(d["release"]) != release_numbers(i["version"])
                ],
                cves=exposure.get(i["version"]),
            )
            for i in stored
        ],
    }


def _ask_clocks(c, devices):
    """Check the clocks that were not checked in the last minutes, on the next polls."""
    t = now()
    for uid in devices:
        clock = reboots._clock_view(c, uid)
        if clock["state"] == "checking" or clock["state"] == "ok" and clock["fresh"]:
            continue
        run(
            c,
            """INSERT INTO device_clocks(device,requested) VALUES(:i,:t)
            ON CONFLICT(device) DO UPDATE SET requested=:t,checked=NULL,report=NULL""",
            i=uid,
            t=t,
        )
        run(c, "UPDATE devices SET due=0 WHERE id=:i AND until_at<=:t", i=uid, t=t)


# ---------------------------------------------------------------- create


def _checked(c, user, data):
    """Everything create() needs, with every pre-check passed, or an HTTPException.
    Nothing is written here."""
    site = _site(c, user, data.site)
    if not config_save.enabled(c, su.SETTING):
        raise HTTPException(
            409,
            "Scheduled software updates are off. A platform administrator can turn them on in Settings › Device writes.",
        )
    zone = reboots.site_zone(c, user["tenant"], site)
    if not zone:
        raise HTTPException(409, "Set the site's time zone first.")
    at = reboots.to_utc(data.date, data.time, zone)
    t = now()
    if at < t + su.LEAD or at > t + su.HORIZON:
        raise HTTPException(
            422,
            "Choose a start at least 15 minutes and at most 60 days from now (site time). The images are copied before it.",
        )
    image = su._image_row(c, user, data.image)
    rows = _devices(c, user, site)
    waves = [w for w in data.waves if w]
    ids = [d for w in waves for d in w]
    if not ids or len(ids) > DEVICES_MAX or len(set(ids)) != len(ids):
        raise HTTPException(422, "Choose each switch once, up to 200 switches.")
    if any(len(w) > WAVE_MAX for w in waves):
        raise HTTPException(422, f"A wave holds up to {WAVE_MAX} switches.")
    if any(d not in rows for d in ids):
        raise HTTPException(404, "Switch not found at this site")
    stored = _stored(c, user["tenant"])
    for uid in ids:
        problems, _, _ = _review(c, user, rows[uid], image, stored)
        if problems:
            raise HTTPException(409, f"{rows[uid]['name']}: {problems[0]}")
    return site, zone, at, image, rows, waves, ids


def _create(c, user, data):
    site, zone, at, image, rows, waves, ids = _checked(c, user, data)
    rid = _insert(
        c,
        user,
        site,
        [[(rows[d], image) for d in w] for w in waves],
        kind="upgrade",
        at=at,
        zone=zone,
        local=f"{data.date}T{data.time}",
        window=data.window_minutes,
        soak=data.soak_minutes,
        abort=data.abort_minutes,
    )
    if data.backup:
        t = now()
        for uid in ids:
            run(
                c,
                """INSERT INTO backup_jobs(device,hours,due) VALUES(:i,0,:t)
                ON CONFLICT(device) DO UPDATE SET due=:t""",
                i=uid,
                t=t,
            )
            run(c, "UPDATE devices SET due=0 WHERE id=:i", i=uid)
    audit(
        c,
        user,
        f"Firmware rollout of {image['version']} scheduled for {data.date} {data.time}: {len(ids)} switches in {len(waves)} waves",
        site,
        site,
    )
    return rid


def _request(c, user, data):
    """Hold a rollout for a second administrator (approvals.py). The pre-checks pass
    now, so nobody is asked to approve what cannot be scheduled, and run again when it
    is approved."""
    site, zone, _, image, rows, waves, ids = _checked(c, user, data)
    abbr = reboots.describe(reboots.to_utc(data.date, data.time, zone), zone)["abbr"]
    return approvals.ask(
        c,
        user,
        "rollout",
        target=f"rollout {site}",
        device={"id": None, "site": site},
        payload={
            "title": f"{image['version']} on {len(ids)} switch{'es' * (len(ids) != 1)} at {site}",
            "request": data.model_dump(),
            "changes": [
                {"label": label, "before": "", "after": value}
                for label, value in (
                    ("Image", image["filename"]),
                    ("Start", f"{data.date} {data.time} {abbr}"),
                    ("Maintenance window", f"{data.window_minutes} minutes"),
                    ("Wait after each wave", f"{data.soak_minutes} minutes"),
                    ("Automatic rollback timer", f"{data.abort_minutes} minutes"),
                )
            ],
            "devices": [
                {
                    "name": rows[uid]["name"],
                    "lines": [
                        f"Wave {number}: "
                        + str(
                            json.loads(rows[uid]["latest"] or "{}").get("release")
                            or "unknown release"
                        )
                        + f" to {image['version']}"
                    ],
                }
                for number, wave in enumerate(waves, 1)
                for uid in wave
            ],
            "warnings": [
                "Every switch reloads once in its wave. Expect an outage on each."
            ],
        },
    )


def create(user, data):
    require_admin(user)
    with db.engine.begin() as c:
        if approvals.required(c, user["tenant"]):
            return {"asked": _request(c, user, data)}
        rid = _create(c, user, data)
    return view(user, rid)


def create_approved(c, user, request):
    """Schedule the rollout a second administrator approved, as its requester."""
    require_admin(user)
    return _create(c, user, Create(**request))


def _insert(
    c, user, site, waves, *, kind, at, zone, local, window, soak, abort, source=None
):
    t, rid = now(), uuid.uuid4().hex
    image = waves[0][0][1]
    run(
        c,
        """INSERT INTO firmware_rollouts(id,tenant,site,kind,source,version,filename,at,
        timezone,local_time,window_minutes,soak_minutes,abort_minutes,actor,created,state,
        detail,log) VALUES(:id,:t,:s,:kind,:src,:v,:f,:at,:z,:l,:win,:soak,:abort,:a,:now,
        'scheduled',:d,:log)""",
        id=rid,
        t=user["tenant"],
        s=site,
        kind=kind,
        src=source,
        v=", ".join(dict.fromkeys(i["version"] for w in waves for _, i in w)),
        f=image["filename"],
        at=at,
        z=zone,
        l=local,
        win=window,
        soak=soak,
        abort=abort,
        a=user["name"],
        now=t,
        d="Copying the image to the switches.",
        log=json.dumps([[t, f"Created by {user['name']}"]]),
    )
    for number, wave in enumerate(waves, 1):
        for row, picked in wave:
            latest = json.loads(row["latest"] or "{}")
            run(
                c,
                """INSERT INTO firmware_jobs(id,tenant,site,device,image,at,timezone,local_time,
                abort_minutes,actor,created,state,step,detail,from_version,log,rollout,wave,released)
                VALUES(:id,:t,:s,:d,:img,:at,:z,:l,:abort,:a,:now,'staging','queued',:detail,:v,
                :log,:r,:w,0)""",
                id=uuid.uuid4().hex,
                t=user["tenant"],
                s=site,
                d=row["id"],
                img=picked["id"],
                at=at,
                z=zone,
                l=local,
                abort=abort,
                a=user["name"],
                now=t,
                detail="Waiting to copy the image to the switch.",
                v=str(latest.get("release") or ""),
                log=json.dumps([[t, f"Wave {number} of a rollout by {user['name']}"]]),
                r=rid,
                w=number,
            )
    return rid


# ---------------------------------------------------------------- views


def _where(user):
    return "r.tenant=:tenant AND (:scope='' OR r.site=:scope)", scope(user)


def _row(c, user, rid):
    where, params = _where(user)
    row = (
        run(
            c,
            f"SELECT r.* FROM firmware_rollouts r WHERE r.id=:i AND {where}",
            i=rid,
            **params,
        )
        .mappings()
        .first()
    )
    if not row or (user.get("sites") is not None and row["site"] not in user["sites"]):
        raise HTTPException(404, "Rollout not found")
    return row


def _dict(c, r, stored):
    item = {
        k: r[k]
        for k in (
            "id",
            "site",
            "kind",
            "source",
            "version",
            "filename",
            "at",
            "timezone",
            "local_time",
            "window_minutes",
            "soak_minutes",
            "abort_minutes",
            "actor",
            "created",
            "state",
            "wave",
            "detail",
            "finished",
        )
    }
    item.update(reboots.describe(r["at"], r["timezone"]))
    item["log"] = json.loads(r["log"] or "[]")
    jobs = su._jobs(c, "j.rollout=:r", DEVICES_MAX, r=r["id"])
    item["jobs"] = sorted(jobs, key=lambda j: (j["wave"], j["device_name"]))
    item["waves"] = max((j["wave"] for j in jobs), default=0)
    item["counts"] = {
        "total": len(jobs),
        "done": sum(j["state"] == "done" for j in jobs),
        "bad": sum(j["state"] in BAD for j in jobs),
        "skipped": sum(j["state"] == "cancelled" for j in jobs),
    }
    # Rolling back needs the image each switch ran before.
    done = [j for j in jobs if j["state"] == "done"]
    missing = sorted(
        {
            j["from_version"] or "the previous release"
            for j in done
            if not _previous(
                stored,
                (su.parse_name(j["image"]["filename"]) or ("",))[0],
                j["from_version"],
            )
        }
    )
    later = run(
        c,
        "SELECT 1 FROM firmware_rollouts WHERE source=:i AND state<>'cancelled'",
        i=r["id"],
    ).first()
    item["rollback"] = {
        "possible": bool(done) and r["kind"] == "upgrade" and not later,
        "missing": missing,
    }
    return item


def view(user, rid):
    with db.engine.connect() as c:
        return _dict(c, _row(c, user, rid), _stored(c, user["tenant"]))


def listing(user, site=""):
    where, params = _where(user)
    with db.engine.connect() as c:
        rows = (
            run(
                c,
                f"""SELECT r.* FROM firmware_rollouts r WHERE {where} AND (:site='' OR r.site=:site)
                ORDER BY CASE WHEN r.state IN {OPEN!r} THEN 0 ELSE 1 END,r.created DESC LIMIT 20""",
                site=site,
                **params,
            )
            .mappings()
            .all()
        )
        if user.get("sites") is not None:
            rows = [r for r in rows if r["site"] in user["sites"]]
        stored = _stored(c, user["tenant"])
        return [_dict(c, r, stored) for r in rows]


def upgrading(user, site=""):
    """Switches in an open rollout, for the CVE page: {device: {site, version, state}}."""
    where, params = _where(user)
    with db.engine.connect() as c:
        rows = run(
            c,
            f"""SELECT j.device,r.id,r.site,r.version,r.state FROM firmware_jobs j
            JOIN firmware_rollouts r ON r.id=j.rollout WHERE {where}
            AND (:site='' OR r.site=:site) AND r.state IN {OPEN!r} AND r.kind='upgrade'
            AND j.state NOT IN ('done','cancelled') AND j.acked=0""",
            site=site,
            **params,
        ).all()
    allowed = user.get("sites")
    return {
        r[0]: {"rollout": r[1], "site": r[2], "version": r[3], "state": r[4]}
        for r in rows
        if allowed is None or r[2] in allowed
    }


# ---------------------------------------------------------------- controls


def _note(c, rid, text):
    entries = json.loads(
        run(c, "SELECT log FROM firmware_rollouts WHERE id=:i", i=rid).scalar() or "[]"
    )[-60:]
    if entries and entries[-1][1] == text:
        return
    entries.append([now(), text])
    run(
        c,
        "UPDATE firmware_rollouts SET log=:l WHERE id=:i",
        l=json.dumps(entries),
        i=rid,
    )


def _set(c, r, state, detail, **extra):
    """Change a rollout's state or its status line, and log it once."""
    sets = "".join(f",{k}=:{k}" for k in extra)
    run(
        c,
        f"UPDATE firmware_rollouts SET state=:st,detail=:d{sets} WHERE id=:i",
        st=state,
        d=detail,
        i=r["id"],
        **extra,
    )
    if state != r["state"]:
        _note(c, r["id"], detail)


def _hold(c, rid):
    """Switches whose reload was not sent yet wait for the rollout again."""
    run(
        c,
        "UPDATE firmware_jobs SET released=0 WHERE rollout=:r AND state='staged'",
        r=rid,
    )


def _open(c, user, rid, *states):
    require_admin(user)
    r = _row(c, user, rid)
    if r["state"] not in states:
        raise HTTPException(
            409, f"This rollout is {r['state']}, so that is not possible now."
        )
    # Serialize with advance(), which runs in the worker.
    run(c, "UPDATE firmware_rollouts SET ticked=ticked+1 WHERE id=:i", i=rid)
    r = _row(c, user, rid)
    if r["state"] not in states:
        raise HTTPException(409, "The rollout just moved on. Look at it again.")
    return r


def pause(user, rid):
    with db.engine.begin() as c:
        r = _open(c, user, rid, "scheduled", "running")
        _hold(c, rid)
        _set(
            c,
            r,
            "paused",
            f"Paused by {user['name']}. A switch that is already reloading finishes on its own.",
        )
        audit(c, user, "Firmware rollout paused", r["version"], r["site"])
    return view(user, rid)


def resume(user, rid, data):
    """Continue now, or at a new start. Switches that never reloaded are tried again;
    the ones that failed after it stay as they are."""
    with db.engine.begin() as c:
        r = _open(c, user, rid, "paused")
        t = at = now()
        if bool(data.date) != bool(data.time):
            raise HTTPException(422, "Choose both a date and a time, or neither.")
        local = r["local_time"]
        if data.date:
            at = reboots.to_utc(data.date, data.time, r["timezone"])
            local = f"{data.date}T{data.time}"
            if at < t or at > t + su.HORIZON:
                raise HTTPException(422, "Choose a time within the next 60 days.")
        else:
            local = reboots.describe(t, r["timezone"])["local"]
        _requeue(c, "j.rollout=:r AND j.acked=0", r=rid)
        run(
            c,
            f"UPDATE firmware_jobs SET acked=1 WHERE rollout=:r AND state IN {(*BAD, 'done')!r}",
            r=rid,
        )
        run(
            c,
            """UPDATE firmware_jobs SET at=:at,local_time=:l WHERE rollout=:r
            AND state IN ('staging','staged')""",
            at=at,
            l=local,
            r=rid,
        )
        _set(
            c,
            r,
            "scheduled",
            f"Resumed by {user['name']}.",
            at=at,
            local_time=local,
        )
        audit(c, user, "Firmware rollout resumed", r["version"], r["site"])
    return view(user, rid)


def _requeue(c, where, **params):
    """Copy and check again for switches that failed before their reload."""
    ids = [
        x[0]
        for x in run(
            c,
            f"""SELECT j.id FROM firmware_jobs j WHERE {where} AND j.state IN ('failed','missed')
            AND j.step IN {NOT_STARTED!r}""",
            **params,
        ).all()
    ]
    for jid in ids:
        run(
            c,
            """UPDATE firmware_jobs SET state='staging',step='queued',progress=0,released=0,
            staged=NULL,activated=NULL,finished=NULL,lease=NULL,until_at=0,remote_owner=NULL,
            baseline=NULL,fault=NULL,up_at=NULL,detail=:d WHERE id=:i""",
            d="Waiting to copy the image to the switch.",
            i=jid,
        )
        su._log(c, jid, "Trying again")
    return len(ids)


def _job(c, r, jid):
    row = (
        run(
            c,
            """SELECT j.*,d.name FROM firmware_jobs j JOIN devices d ON d.id=j.device
            WHERE j.id=:j AND j.rollout=:r""",
            j=jid,
            r=r["id"],
        )
        .mappings()
        .first()
    )
    if not row:
        raise HTTPException(404, "Switch not found in this rollout")
    return row


def retry(user, rid, data):
    with db.engine.begin() as c:
        r = _open(c, user, rid, *OPEN)
        job = _job(c, r, data.job)
        if not _requeue(c, "j.id=:j", j=job["id"]):
            raise HTTPException(
                409, "Only a switch that failed before its reload can be tried again."
            )
        audit(c, user, "Firmware rollout: switch tried again", job["name"], r["site"])
    return view(user, rid)


def skip(user, rid, data):
    with db.engine.begin() as c:
        r = _open(c, user, rid, *OPEN)
        job = _job(c, r, data.job)
        never = job["state"] in ("failed", "missed") and job["step"] in NOT_STARTED
        if job["state"] not in su.CANCELLABLE and not never:
            raise HTTPException(
                409,
                "The update already started on this switch, so it cannot be left out.",
            )
        _leave(c, user, "id=:j", j=job["id"])
        audit(c, user, "Firmware rollout: switch left out", job["name"], r["site"])
    return view(user, rid)


def _leave(c, user, where, **params):
    run(
        c,
        f"""UPDATE firmware_jobs SET state='cancelled',finished=:t,cancelled_by=:a,lease=NULL,
        detail=:d WHERE {where} AND state IN ('staging','staged','failed','missed')
        AND step IN {NOT_STARTED!r}""",
        t=now(),
        a=user["name"],
        d=f"Left out by {user['name']}. The switch was not changed; a copied image stays on its flash until you remove it.",
        **params,
    )


def cancel(user, rid):
    with db.engine.begin() as c:
        r = _open(c, user, rid, *OPEN)
        _stop(c, user, r)
    return view(user, rid)


def _stop(c, user, r):
    _leave(c, user, "rollout=:r", r=r["id"])
    _set(
        c,
        r,
        "cancelled",
        f"Cancelled by {user['name']}. Switches already updated keep the new release; one that is reloading finishes on its own.",
        finished=now(),
    )
    audit(c, user, "Firmware rollout cancelled", r["version"], r["site"])


def rollback(user, rid):
    """Bring every switch this rollout updated back to the release it ran before: a new
    rollout in the same waves, starting as soon as the images are copied."""
    with db.engine.begin() as c:
        r = _open(c, user, rid, "done", "cancelled", "paused")
        if r["kind"] != "upgrade":
            raise HTTPException(409, "This rollout already is a rollback.")
        if run(
            c,
            "SELECT 1 FROM firmware_rollouts WHERE source=:i AND state<>'cancelled'",
            i=rid,
        ).first():
            raise HTTPException(409, "This rollout was already rolled back.")
        if run(
            c,
            f"SELECT 1 FROM firmware_jobs WHERE rollout=:r AND state IN {su.IN_FLIGHT!r}",
            r=rid,
        ).first():
            raise HTTPException(
                409, "A switch is still reloading. Wait until it is finished."
            )
        if r["state"] == "paused":
            _stop(c, user, r)
        stored = _stored(c, user["tenant"])
        rows = _devices(c, user, r["site"])
        waves: dict = {}
        for j in run(
            c,
            """SELECT j.device,j.wave,j.from_version,i.family,i.version FROM firmware_jobs j
            JOIN firmware_images i ON i.id=j.image WHERE j.rollout=:r AND j.state='done'
            ORDER BY j.wave""",
            r=rid,
        ).mappings():
            row = rows.get(j["device"])
            if row is None or release_numbers(
                json.loads(row["latest"] or "{}").get("release")
            ) != release_numbers(j["version"]):
                continue  # Moved, removed or on another release by now.
            image = _previous(stored, j["family"], j["from_version"])
            if image is None:
                raise HTTPException(
                    409,
                    f"Upload the image of {j['from_version'] or 'the previous release'} first. Stratum installs it to go back.",
                )
            problems, _, _ = _review(c, user, row, image, stored)
            if problems:
                raise HTTPException(409, f"{row['name']}: {problems[0]}")
            waves.setdefault(j["wave"], []).append((row, image))
        if not waves:
            raise HTTPException(409, "No switch still runs the release it installed.")
        t = now()
        new = _insert(
            c,
            user,
            r["site"],
            [waves[w] for w in sorted(waves)],
            kind="rollback",
            at=t,
            zone=r["timezone"],
            local=reboots.describe(t, r["timezone"])["local"],
            window=1440,
            soak=min(5, r["soak_minutes"]),
            abort=r["abort_minutes"],
            source=rid,
        )
        audit(c, user, "Firmware rollback started", r["version"], r["site"])
    return view(user, new)


# ---------------------------------------------------------------- worker


def advance(c):
    """Move every open rollout one step on. Runs every 20 seconds."""
    for r in (
        run(
            c,
            "SELECT * FROM firmware_rollouts WHERE state IN ('scheduled','running') ORDER BY at",
        )
        .mappings()
        .all()
    ):
        # Only one worker, and no control at the same time, moves a rollout.
        if run(
            c,
            """UPDATE firmware_rollouts SET ticked=ticked+1 WHERE id=:i AND ticked=:k
            AND state=:s""",
            i=r["id"],
            k=r["ticked"],
            s=r["state"],
        ).rowcount:
            _advance(c, r, now())


def _stop_for(c, r, why):
    _hold(c, r["id"])
    _set(c, r, "paused", why + " Later waves wait for you.")
    log(
        c,
        "stratum",
        "Firmware rollout paused",
        r["version"],
        r["tenant"],
        r["site"],
        {"reason": why},
    )


def _names(jobs):
    names = [j["name"] for j in jobs]
    return ", ".join(names[:4]) + (
        f" and {len(names) - 4} more" if len(names) > 4 else ""
    )


def _advance(c, r, t):
    jobs = (
        run(
            c,
            """SELECT j.*,d.name,d.latest,i.version AS target FROM firmware_jobs j
            JOIN devices d ON d.id=j.device JOIN firmware_images i ON i.id=j.image
            WHERE j.rollout=:r ORDER BY j.wave,d.name""",
            r=r["id"],
        )
        .mappings()
        .all()
    )
    live = [
        j for j in jobs if j["state"] not in ("done", "cancelled") and not j["acked"]
    ]
    done = [j for j in jobs if j["state"] == "done"]
    if not config_save.enabled(c, su.SETTING) and live:
        _stop_for(c, r, "Scheduled software updates were turned off.")
        return
    wave = min((j["wave"] for j in live), default=None)
    # A failure in this wave stops the rollout. One further on shows on the switch and
    # can be tried again before its wave comes.
    bad = [j for j in live if j["wave"] == wave and j["state"] in BAD]
    if bad and (t >= r["at"] or any(j["step"] not in NOT_STARTED for j in bad)):
        _stop_for(c, r, f"Wave {wave}: {_names(bad)} did not finish.")
        return
    current = [j for j in live if j["wave"] == wave]
    moving = [j for j in current if j["released"]]
    if moving:
        _set(c, r, "running", f"Wave {wave}: updating {_names(moving)}.", wave=wave)
        return
    if done:
        # Soak: the switches updated so far must still have their links.
        settled = max(j["finished"] or 0 for j in done) + r["soak_minutes"] * 60
        reloading = su.reloading_names(c, r["id"])
        for j in done:
            if j["acked"]:
                continue  # An administrator saw it and resumed.
            latest = json.loads(j["latest"] or "{}")
            if latest.get("status") not in ("online", "partial"):
                if t >= settled:
                    _stop_for(c, r, f"{j['name']} stopped answering after its update.")
                    return
                continue
            lost = su.faults(json.loads(j["baseline"] or "null"), latest, reloading)
            if lost and t >= settled:
                _stop_for(c, r, f"{j['name']}: {' '.join(lost)}")
                return
        if t < settled:
            _set(
                c,
                r,
                "running",
                f"Watching the updated switches for {max(1, round((settled - t) / 60))} more minutes before "
                + (f"wave {wave}." if wave else "finishing."),
            )
            return
    if not live:
        acked = [j for j in jobs if j["acked"] and j["state"] != "done"]
        left = [j for j in jobs if j["state"] == "cancelled"]
        text = f"{len(done)} of {len(jobs)} switches now run {r['version']}."
        if acked:
            text += f" Not updated: {_names(acked)}."
        if left:
            text += f" Left out: {_names(left)}."
        _set(c, r, "done", text, finished=t)
        log(
            c,
            "stratum",
            "Firmware rollout finished",
            r["version"],
            r["tenant"],
            r["site"],
        )
        return
    copying = [j for j in live if j["state"] == "staging"]
    if t < r["at"]:
        ready = sum(j["state"] == "staged" for j in live)
        failed = [j for j in live if j["state"] in BAD]
        text = (
            f"{ready} of {len(live)} switches have the image and are ready."
            if copying or failed
            else "Every switch has the image and is ready."
        )
        if failed:
            text += f" Needs attention before the start: {_names(failed)}."
        _set(c, r, "scheduled", text)
        return
    if t > r["at"] + r["window_minutes"] * 60:
        _stop_for(c, r, f"The maintenance window ended before wave {wave}.")
        return
    if copying:
        _set(
            c,
            r,
            r["state"],
            f"Wave {wave} starts once the image is on {_names(copying)}.",
        )
        return
    _start(c, r, wave, current, t)


def _start(c, r, wave, jobs, t):
    """Check the switches of a wave once more, store what they have up and let them go."""
    waiting = []
    for j in jobs:
        latest = json.loads(j["latest"] or "{}")
        if latest.get("status") not in ("online", "partial"):
            _stop_for(c, r, f"Wave {wave}: {j['name']} does not answer.")
            return
        if release_numbers(latest.get("release")) != release_numbers(j["from_version"]):
            _stop_for(
                c,
                r,
                f"Wave {wave}: {j['name']} now runs {latest.get('release') or 'an unknown release'}, not {j['from_version']}. Leave it out or check it.",
            )
            return
        if int(latest.get("stamp") or 0) < t - FRESH:
            waiting.append(j)
    if waiting:
        run(
            c,
            f"UPDATE devices SET due=0 WHERE id IN ({','.join(f':d{n}' for n in range(len(waiting)))}) AND until_at<=:t",
            t=t,
            **{f"d{n}": j["device"] for n, j in enumerate(waiting)},
        )
        _set(
            c,
            r,
            r["state"],
            f"Wave {wave} waits for a fresh poll of {_names(waiting)}.",
        )
        return
    for j in jobs:
        run(
            c,
            """UPDATE firmware_jobs SET released=1,at=:t,baseline=:b WHERE id=:i
            AND state='staged'""",
            t=t,
            b=json.dumps(su.baseline(json.loads(j["latest"]))),
            i=j["id"],
        )
    _note(c, r["id"], f"Wave {wave} started: {_names(jobs)}")
    _set(c, r, "running", f"Wave {wave}: updating {_names(jobs)}.", wave=wave)
