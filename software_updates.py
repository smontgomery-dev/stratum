"""Scheduled software updates for Cisco Catalyst 9000 switches (IOS XE, install mode).

An administrator uploads a Cisco image to Stratum once, then schedules an update for a
switch at a time in the site's own time zone. The work is split so the maintenance
window does as little as possible:

1. Stage, right away: the poller (central worker or site connector) copies the image
   to the switch's flash over SCP, checks its MD5 on the switch and runs install add.
   Nothing changes on the running switch; a cancelled update only leaves the file.
2. Activate, at the scheduled time: the poller checks the switch clock (as for a
   scheduled restart), saves the configuration and activates the staged image with
   the install auto-abort timer. The switch reloads.
3. Commit, once the switch answers on the new release: Stratum commits it. If the
   switch does not come back reachable in time, the auto-abort timer rolls it back to
   the release it ran before, without anyone having to reach it.

Site rollouts (firmware_rollouts.py) run the same steps in waves. Their switches carry a
baseline taken right before the reload: the links that were up. Stratum compares it once
the switch is back and tells the switch to return to its previous release (install abort)
instead of committing when links stay down.

Images are stored in STATE/software, shared by the api, worker and hub containers.
Device calls live in drivers.py (xe_stage, xe_activate, xe_commit, xe_abort), which connectors
ship; the hub streams the image to a connector over its authenticated connection.

Writes stay off by default: Settings › Device writes › Scheduled software updates.
"""

import asyncio
import hashlib
import json
import logging
import os
import re
import secrets
import shutil
import uuid
from pathlib import Path

from fastapi import HTTPException, Request
from pydantic import BaseModel, Field

import approvals
import config_save
import db
import issues
import reboots
import routing
from db import now, run, vault
from drivers import (
    IMAGE_NAME,
    firmware_step,
    release_numbers,
    ssh_key_line,
)
from tenancy import audit, log, require_admin, scope

LOG = logging.getLogger(__name__)
SETTING = "firmware"
FOLDER = db.root / "software"
INCOMING = FOLDER / "incoming"
MAX_IMAGE = 3 * 1024**3
CHUNK = 16 * 1024 * 1024
# Leases: how long a poller may hold each step before Stratum stops waiting for it.
LEASES = {"stage": 2 * 3600, "activate": 6 * 60, "commit": 15 * 60, "abort": 5 * 60}
LEAD = 15 * 60
HORIZON = 60 * 24 * 3600
LATE = 15 * 60
ABORT_DEFAULT = 60
OPEN = (
    "staging",
    "staged",
    "activating",
    "reloading",
    "committing",
    "aborting",
    "reverting",
)
# The switch is reloading or waiting for its commit, with its auto-abort timer running.
IN_FLIGHT = ("activating", "reloading", "committing", "aborting", "reverting")
# How long a rollout switch gets to bring its links back before it returns to its
# previous release, and the time kept free before its own timer would do the same.
SETTLE = 10 * 60
SPARE = 10 * 60
CANCELLABLE = ("staging", "staged")
# Images Stratum can install, by file name, and the switch models each one fits.
FAMILIES = {
    "cat9k_lite_iosxe": ("C9200",),
    "cat9k_iosxe": ("C9300", "C9350", "C9400", "C9500", "C9600"),
    "cat9k_iosxeldpe": ("C9300", "C9400", "C9500", "C9600"),
}
FAMILY_NAMES = {
    "cat9k_lite_iosxe": "Catalyst 9200",
    "cat9k_iosxe": "Catalyst 9300, 9350, 9400, 9500 and 9600",
    "cat9k_iosxeldpe": "Catalyst 9300, 9400, 9500 and 9600 (no payload encryption)",
}
FILENAME = re.compile(
    r"^(cat9k_lite_iosxe|cat9k_iosxeldpe|cat9k_iosxe)\.(\d{2})\.(\d{2})\.(\d{2})[a-z]?\.SPA\.bin$"
)

STAGE_TEXT = {
    "staged": "Image copied, checked and added on the switch. Ready for the scheduled time.",
    "bundle": "The switch boots in bundle mode. Stratum installs only on switches in install mode (boot flash:packages.conf).",
    "busy": "Another install operation is running on the switch. Wait for it to finish and schedule again.",
    "space": "Not enough free flash on the switch: {free} free, {need} needed. Remove old images (install remove inactive) and schedule again.",
    "ssh_key": "The switch's SSH host key is not confirmed. Confirm it in the device's Terminal setup or on the Routing page.",
    "scp": "The switch refused the file copy. Turn on its SCP server (ip scp server enable) and make sure the account has privilege 15.",
    "copy": "The copy to the switch did not finish.",
    "verify": "The copy on the switch failed its MD5 check. Schedule again to copy it once more.",
    "add": "The switch did not add the image (install add). Check the image matches the switch and its free flash.",
    "refused": "The switch refused the account. It needs privilege 15 for RESTCONF and SSH.",
    "unreachable": "The switch could not be reached.",
    "failed": "The switch did not confirm the step.",
    "download": "The site connector could not download the image from Stratum.",
    "old": "The site connector is older than this server. Update the connector and schedule again.",
}
ACTIVATE_TEXT = {
    "sent": "Activation sent. The switch is reloading on {version}.",
    "busy": "Not started: another install operation was running on the switch.",
    "missing": "Not started: the staged image is no longer on the switch's flash.",
    "save_failed": "Not started: saving the running configuration failed.",
    "clock": "Not started: the switch clock was {offset} from Stratum's clock at the scheduled time. Fix NTP and schedule again; the image stays staged.",
    "ntp": "Not started: NTP on the switch was not synchronized at the scheduled time. The image stays staged.",
    "unread": "Not started: Stratum could not read the switch clock at the scheduled time.",
    "refused": "Not started: the switch refused the account. It needs privilege 15.",
    "unreachable": "Not started: the switch could not be reached at the scheduled time.",
    "failed": "The switch did not accept the activation. It did not reload.",
}
COMMIT_TEXT = {
    "committed": "Committed. The switch runs {version}.",
    "refused": "The switch refused the commit. It will roll back when the auto-abort timer ends unless you run install commit on it.",
    "unreachable": "The switch could not be reached to commit. It will roll back when the auto-abort timer ends unless you run install commit on it.",
    "failed": "The switch did not confirm the commit. It will roll back when the auto-abort timer ends unless you run install commit on it.",
}


class Upload(BaseModel):
    filename: str = Field(max_length=128)
    size: int = Field(gt=0, le=MAX_IMAGE)


class Finish(BaseModel):
    published: str = Field(default="", max_length=140)


class Plan(BaseModel):
    image: str = Field(min_length=8, max_length=40)
    date: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")
    time: str = Field(pattern=r"^\d{2}:\d{2}$")
    abort_minutes: int = Field(default=ABORT_DEFAULT, ge=30, le=240)


def size_text(n):
    n = float(n or 0)
    for unit in ("bytes", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "bytes" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"


def parse_name(filename):
    """(family, "17.12.04") from a Cisco image file name, or None."""
    found = FILENAME.match(filename or "")
    if not found:
        return None
    family, major, minor, patch = found.groups()
    return family, f"{major}.{minor}.{patch}"


def fits(family, model):
    model = str(model or "").upper()
    return any(model.startswith(prefix) for prefix in FAMILIES.get(family, ()))


def path_of(image):
    return FOLDER / image["id"] / image["filename"]


# ---------------------------------------------------------------- images


def _user_ok(user):
    require_admin(user)


def begin_upload(user, data):
    # Images are shared by every site in the organization.
    require_admin(user, organization=True)
    name = Path(data.filename).name
    parsed = parse_name(name)
    if not parsed or not IMAGE_NAME.match(name):
        raise HTTPException(
            422,
            "Use a Cisco Catalyst 9000 install image, such as cat9k_iosxe.17.12.04.SPA.bin or cat9k_lite_iosxe.17.12.04.SPA.bin, with its original file name.",
        )
    INCOMING.mkdir(parents=True, exist_ok=True)
    free = shutil.disk_usage(FOLDER).free
    if free < data.size * 2 + 512 * 1024**2:
        raise HTTPException(
            507,
            f"Not enough free space on the Stratum server: {size_text(free)} free, about {size_text(data.size * 2)} needed.",
        )
    uid = uuid.uuid4().hex
    (INCOMING / f"{uid}.json").write_text(
        json.dumps(
            {
                "tenant": user["tenant"],
                "actor": user["name"],
                "filename": name,
                "size": data.size,
                "started": now(),
            }
        )
    )
    (INCOMING / f"{uid}.part").touch()
    return {"id": uid, "chunk": CHUNK, "received": 0}


def _incoming(user, uid):
    if not re.fullmatch(r"[0-9a-f]{32}", uid):
        raise HTTPException(404, "Upload not found")
    meta_path = INCOMING / f"{uid}.json"
    if not meta_path.is_file():
        raise HTTPException(404, "Upload not found")
    meta = json.loads(meta_path.read_text())
    if meta["tenant"] != user["tenant"]:
        raise HTTPException(404, "Upload not found")
    return meta, INCOMING / f"{uid}.part"


async def receive_chunk(user, uid, offset, request: Request):
    require_admin(user)
    meta, part = _incoming(user, uid)
    have = part.stat().st_size
    if offset != have:
        # The browser resumes from what arrived.
        return {"id": uid, "received": have}
    total = 0
    with part.open("ab") as out:
        async for block in request.stream():
            total += len(block)
            if total > CHUNK or have + total > meta["size"]:
                out.truncate(have)
                raise HTTPException(413, "Chunk too large")
            out.write(block)
    return {"id": uid, "received": have + total}


def _hashes(path):
    md5, sha256, sha512 = (
        hashlib.md5(usedforsecurity=False),
        hashlib.sha256(),
        hashlib.sha512(),
    )
    with path.open("rb") as source:
        while block := source.read(4 * 1024 * 1024):
            md5.update(block)
            sha256.update(block)
            sha512.update(block)
    return md5.hexdigest(), sha256.hexdigest(), sha512.hexdigest()


def finish_upload(user, uid, data):
    # Images are shared by every site in the organization.
    require_admin(user, organization=True)
    meta, part = _incoming(user, uid)
    if part.stat().st_size != meta["size"]:
        raise HTTPException(409, "The upload is not complete yet.")
    md5, sha256, sha512 = _hashes(part)
    published = data.published.strip().lower()
    if published and published not in (md5, sha512):
        part.unlink(missing_ok=True)
        (INCOMING / f"{uid}.json").unlink(missing_ok=True)
        raise HTTPException(
            422,
            "The file does not match the checksum you entered. It was not kept; download the image from Cisco again.",
        )
    family, version = parse_name(meta["filename"])
    target = FOLDER / uid
    target.mkdir(parents=True, exist_ok=True)
    os.replace(part, target / meta["filename"])
    (INCOMING / f"{uid}.json").unlink(missing_ok=True)
    with db.engine.begin() as c:
        run(
            c,
            """INSERT INTO firmware_images(id,tenant,filename,size,sha256,md5,sha512,family,
            version,actor,stamp,published) VALUES(:id,:t,:f,:s,:a,:m,:x,:fam,:v,:actor,:now,:p)""",
            id=uid,
            t=user["tenant"],
            f=meta["filename"],
            s=meta["size"],
            a=sha256,
            m=md5,
            x=sha512,
            fam=family,
            v=version,
            actor=user["name"],
            now=now(),
            p="md5" if published == md5 else "sha512" if published else "",
        )
        audit(c, user, "Software image uploaded " + meta["filename"], uid)
    return image_view(user, uid)


def _image_row(c, user, iid):
    row = (
        run(
            c,
            "SELECT * FROM firmware_images WHERE id=:i AND tenant=:t",
            i=iid,
            t=user["tenant"],
        )
        .mappings()
        .first()
    )
    if not row:
        raise HTTPException(404, "Image not found")
    return row


def _image_dict(row, used=0):
    return {
        "id": row["id"],
        "filename": row["filename"],
        "size": row["size"],
        "md5": row["md5"],
        "sha256": row["sha256"],
        "sha512": row["sha512"],
        "family": row["family"],
        "models": FAMILY_NAMES.get(row["family"], ""),
        "version": row["version"],
        "actor": row["actor"],
        "stamp": row["stamp"],
        "published": row["published"],
        "in_use": used,
        "present": path_of(row).is_file(),
    }


def image_view(user, iid):
    with db.engine.connect() as c:
        return _image_dict(_image_row(c, user, iid))


def images(user):
    with db.engine.connect() as c:
        rows = run(
            c,
            f"""SELECT i.*, (SELECT count(*) FROM firmware_jobs j WHERE j.image=i.id
            AND j.state IN {OPEN!r}) AS used
            FROM firmware_images i WHERE i.tenant=:t ORDER BY i.stamp DESC""",
            t=user["tenant"],
        ).mappings()
        return [_image_dict(r, r["used"]) for r in rows]


def delete_image(user, iid):
    # Images are shared by every site in the organization.
    require_admin(user, organization=True)
    with db.engine.begin() as c:
        row = _image_row(c, user, iid)
        if run(
            c,
            f"SELECT 1 FROM firmware_jobs WHERE image=:i AND state IN {OPEN!r}",
            i=iid,
        ).first():
            raise HTTPException(
                409, "An update still uses this image. Cancel it first."
            )
        if run(
            c,
            """SELECT 1 FROM firmware_jobs j JOIN firmware_rollouts r ON r.id=j.rollout
            WHERE j.image=:i AND r.state IN ('scheduled','running','paused')""",
            i=iid,
        ).first():
            raise HTTPException(
                409, "A site rollout still uses this image. Cancel it first."
            )
        run(c, "DELETE FROM firmware_jobs WHERE image=:i", i=iid)
        run(
            c,
            """DELETE FROM firmware_rollouts WHERE tenant=:t AND NOT EXISTS
            (SELECT 1 FROM firmware_jobs j WHERE j.rollout=firmware_rollouts.id)""",
            t=user["tenant"],
        )
        run(c, "DELETE FROM firmware_images WHERE id=:i", i=iid)
        audit(c, user, "Software image deleted " + row["filename"], iid)
    shutil.rmtree(FOLDER / iid, ignore_errors=True)
    return {"deleted": iid}


# ---------------------------------------------------------------- schedules


def _device(c, user, uid):
    row = (
        run(
            c,
            """SELECT id,name,site,platform,parent,latest FROM devices WHERE id=:i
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


def _job_view(r):
    item = {
        k: r[k]
        for k in (
            "id",
            "device",
            "site",
            "at",
            "timezone",
            "local_time",
            "abort_minutes",
            "actor",
            "created",
            "state",
            "step",
            "progress",
            "detail",
            "from_version",
            "staged",
            "activated",
            "finished",
            "cancelled_by",
            "rollout",
            "wave",
            "released",
            "acked",
            "fault",
        )
    }
    item.update(reboots.describe(r["at"], r["timezone"]))
    item["log"] = json.loads(r["log"] or "[]")
    item["image"] = {
        "id": r["image"],
        "filename": r["filename"],
        "version": r["version"],
        "size": r["size"],
    }
    item["device_name"] = r["device_name"]
    return item


def _jobs(c, where, limit=50, **params):
    return [
        _job_view(r)
        for r in run(
            c,
            f"""SELECT j.*, i.filename, i.version, i.size, d.name AS device_name
            FROM firmware_jobs j JOIN firmware_images i ON i.id=j.image
            JOIN devices d ON d.id=j.device WHERE {where}
            ORDER BY j.created DESC,j.wave,d.name LIMIT :limit""",
            limit=limit,
            **params,
        ).mappings()
    ]


def _checks(c, user, row, image=None):
    """Blocking problems for scheduling, as sentences. Empty when ready."""
    problems = []
    latest = json.loads(row["latest"] or "{}")
    if row["platform"] != "iosxe" or row["parent"]:
        return [
            "Scheduled software updates are for Cisco Catalyst 9000 switches running IOS XE."
        ]
    if not config_save.enabled(c, SETTING):
        problems.append(
            "Scheduled software updates are off. A platform administrator can turn them on in Settings › Device writes."
        )
    if latest.get("status") not in ("online", "partial"):
        problems.append("The switch did not answer its last poll.")
    if not ssh_key_line(routing.host_key(c, row["id"])):
        problems.append(
            "Confirm the switch's SSH host key first (Terminal setup on the device page, or the Routing page). Stratum copies the image over SSH."
        )
    if image is not None:
        if not fits(image["family"], latest.get("model")):
            problems.append(
                f"{image['filename']} is for {FAMILY_NAMES.get(image['family'])}; this switch is a {latest.get('model') or 'model Stratum could not read'}."
            )
        if release_numbers(latest.get("release")) == release_numbers(image["version"]):
            problems.append(f"The switch already runs {image['version']}.")
        if not path_of(image).is_file():
            problems.append(
                "The image file is missing on the Stratum server. Upload it again."
            )
    return problems


def status(user, uid):
    with db.engine.begin() as c:
        row = _device(c, user, uid)
        latest = json.loads(row["latest"] or "{}")
        tz = reboots.site_zone(c, user["tenant"], row["site"])
        jobs = _jobs(c, "j.device=:i", i=uid)
        supported = row["platform"] == "iosxe" and not row["parent"]
        usable = []
        if supported:
            for image in images(user):
                usable.append(
                    dict(
                        image,
                        fits=fits(image["family"], latest.get("model")),
                        older=(release_numbers(image["version"]) or (0,))
                        < (release_numbers(latest.get("release")) or (0,)),
                        same=release_numbers(image["version"])
                        == release_numbers(latest.get("release")),
                    )
                )
        return {
            "supported": supported,
            "enabled": config_save.enabled(c, SETTING),
            "blocked": "Administrator access required."
            if user["role"] != "admin"
            else "",
            "problems": _checks(c, user, row) if supported else [],
            "model": latest.get("model"),
            "release": latest.get("release"),
            "site": row["site"],
            "timezone": tz,
            "now": reboots.describe(now(), tz) if tz else None,
            "clock": reboots._clock_view(c, uid),
            "images": usable,
            "pending": next((j for j in jobs if j["state"] in OPEN), None),
            "history": [j for j in jobs if j["state"] not in OPEN][:10],
        }


def _schedule(c, user, uid, data, ask=False):
    """Schedule one update, or with ask hold it for a second administrator: the
    checks pass now and run again when it is approved (approvals.py)."""
    row = _device(c, user, uid)
    image = _image_row(c, user, data.image)
    problems = _checks(c, user, row, image)
    if problems:
        raise HTTPException(409, problems[0])
    if run(
        c,
        f"SELECT 1 FROM firmware_jobs WHERE device=:i AND state IN {OPEN!r}",
        i=uid,
    ).first():
        raise HTTPException(
            409, "This switch already has an update scheduled. Cancel it first."
        )
    if run(
        c,
        "SELECT 1 FROM reboot_schedules WHERE device=:i AND state IN ('scheduled','sending')",
        i=uid,
    ).first():
        raise HTTPException(
            409,
            "This switch has a restart scheduled. Cancel it first: the update restarts the switch.",
        )
    tz = reboots.site_zone(c, user["tenant"], row["site"])
    at = reboots.to_utc(data.date, data.time, tz)
    t = now()
    if at < t + LEAD:
        raise HTTPException(
            422,
            "Choose a time at least 15 minutes from now (site time), so the image can be copied first. A few hours ahead is safer for large images.",
        )
    if at > t + HORIZON:
        raise HTTPException(422, "Choose a time within the next 60 days.")
    clock = reboots._clock_view(c, uid)
    if clock["state"] != "ok" or not clock.get("fresh"):
        raise HTTPException(
            409,
            clock.get("message")
            or "Check the switch clock first. Stratum updates a switch only when its clock is right.",
        )
    if ask:
        return approvals.ask(
            c,
            user,
            "firmware",
            target=f"firmware {uid}",
            device=row,
            payload={
                "title": f"{image['version']} on {row['name']}",
                "request": data.model_dump(),
                "changes": [
                    {"label": label, "before": "", "after": value}
                    for label, value in (
                        ("Image", image["filename"]),
                        (
                            "Start",
                            f"{data.date} {data.time} {reboots.describe(at, tz)['abbr']}",
                        ),
                        (
                            "Automatic rollback timer",
                            f"{data.abort_minutes} minutes",
                        ),
                    )
                ],
                "warnings": ["The switch reloads once. Expect an outage on it."],
            },
        )
    latest = json.loads(row["latest"] or "{}")
    jid = uuid.uuid4().hex
    run(
        c,
        """INSERT INTO firmware_jobs(id,tenant,site,device,image,at,timezone,local_time,
        abort_minutes,actor,created,state,step,detail,from_version,log)
        VALUES(:id,:t,:s,:d,:img,:at,:z,:l,:abort,:a,:now,'staging','queued',:detail,:v,:log)""",
        id=jid,
        t=user["tenant"],
        s=row["site"],
        d=uid,
        img=image["id"],
        at=at,
        z=tz,
        l=f"{data.date}T{data.time}",
        abort=data.abort_minutes,
        a=user["name"],
        now=t,
        detail="Waiting to copy the image to the switch.",
        v=str(latest.get("release") or ""),
        log=json.dumps([[t, f"Scheduled by {user['name']}"]]),
    )
    audit(
        c,
        user,
        f"Software update to {image['version']} scheduled for {data.date} {data.time} {reboots.describe(at, tz)['abbr']}",
        row["name"],
        row["site"],
    )
    return jid


def schedule(user, uid, data):
    require_admin(user)
    with db.engine.begin() as c:
        if approvals.required(c, user["tenant"]):
            asked = _schedule(c, user, uid, data, ask=True)
        else:
            asked = None
            _schedule(c, user, uid, data)
    return dict(status(user, uid), asked=asked) if asked else status(user, uid)


def schedule_approved(c, user, uid, request):
    """Schedule the update a second administrator approved, as its requester."""
    require_admin(user)
    return _schedule(c, user, uid, Plan(**request))


def cancel(user, jid):
    require_admin(user)
    with db.engine.begin() as c:
        row = (
            run(
                c,
                """SELECT j.device,j.site,j.state,d.name FROM firmware_jobs j JOIN devices d ON d.id=j.device
                WHERE j.id=:id AND j.tenant=:tenant AND (:scope='' OR j.site=:scope)""",
                id=jid,
                **scope(user),
            )
            .mappings()
            .first()
        )
        if not row or (
            user.get("sites") is not None and row["site"] not in user["sites"]
        ):
            raise HTTPException(404, "Update not found")
        if not run(
            c,
            f"""UPDATE firmware_jobs SET state='cancelled',finished=:t,cancelled_by=:a,lease=NULL,
            detail=:d WHERE id=:id AND state IN {CANCELLABLE!r}""",
            t=now(),
            a=user["name"],
            d="Cancelled. A copy already running finishes on its own; the image stays on flash until you remove it (install remove inactive).",
            id=jid,
        ).rowcount:
            raise HTTPException(
                409,
                "The update already started on the switch, so it cannot be cancelled.",
            )
        _log(c, jid, f"Cancelled by {user['name']}")
        audit(c, user, "Software update cancelled", row["name"], row["site"])
    return status(user, row["device"])


def site_view(user, site=""):
    where = "j.tenant=:tenant AND (:scope='' OR j.site=:scope) AND (:site='' OR j.site=:site)"
    with db.engine.connect() as c:
        # Open updates first, so a long history never pushes an upcoming one out of the list.
        items = _jobs(
            c, where + f" AND j.state IN {OPEN!r}", 500, site=site, **scope(user)
        )
        seen = {i["id"] for i in items}
        items += [
            i for i in _jobs(c, where, site=site, **scope(user)) if i["id"] not in seen
        ]
    if user.get("sites") is not None:
        items = [i for i in items if i["site"] in user["sites"]]
    return items


def targets(user, site=""):
    """The devices Scheduled tasks can plan work for, with what each one supports.

    restart is reboots' support kind ("api", "manual", "unifi" or None); software is
    true for Catalyst 9000 switches. Open tasks are flagged so the picker can say a
    device already has one, since each device takes one restart and one update at a time.
    """
    params = dict(site=site, **scope(user))
    with db.engine.connect() as c:
        rows = (
            run(
                c,
                """SELECT id,name,site,platform,parent,latest FROM devices WHERE tenant=:tenant
            AND (:scope='' OR site=:scope) AND (:site='' OR site=:site) ORDER BY site,name""",
                **params,
            )
            .mappings()
            .all()
        )
        restarts = {
            r[0]
            for r in run(
                c,
                f"""SELECT device FROM reboot_schedules WHERE tenant=:tenant AND state IN {reboots.OPEN!r}
                AND (:scope='' OR site=:scope) AND (:site='' OR site=:site)""",
                **params,
            )
        }
        updates = {
            r[0]
            for r in run(
                c,
                f"""SELECT device FROM firmware_jobs WHERE tenant=:tenant AND state IN {OPEN!r}
                AND (:scope='' OR site=:scope) AND (:site='' OR site=:site)""",
                **params,
            )
        }
        allowed = user.get("sites")
        rows = [r for r in rows if allowed is None or r["site"] in allowed]
        zones = {
            name: reboots.site_zone(c, user["tenant"], name)
            for name in {r["site"] for r in rows}
        }
        restart_on = config_save.enabled(c, reboots.SETTING)
        update_on = config_save.enabled(c, SETTING)
    devices = []
    for r in rows:
        latest = json.loads(r["latest"] or "{}")
        devices.append(
            {
                "id": r["id"],
                "name": r["name"],
                "site": r["site"],
                "platform": r["platform"],
                "model": latest.get("model"),
                "release": latest.get("release"),
                "online": latest.get("status") in ("online", "partial"),
                "restart": reboots._support(r)[0],
                "software": r["platform"] == "iosxe" and not r["parent"],
                "restart_open": r["id"] in restarts,
                "update_open": r["id"] in updates,
            }
        )
    return {
        "restarts_on": restart_on,
        "updates_on": update_on,
        "zones": zones,
        "devices": devices,
    }


# ---------------------------------------------------------------- steps


def _log(c, jid, text):
    current = run(c, "SELECT log FROM firmware_jobs WHERE id=:i", i=jid).scalar()
    entries = json.loads(current or "[]")[-30:]
    entries.append([now(), text])
    run(c, "UPDATE firmware_jobs SET log=:l WHERE id=:i", l=json.dumps(entries), i=jid)


def _event(c, jid, what):
    row = run(
        c,
        "SELECT j.tenant,j.site,d.name FROM firmware_jobs j JOIN devices d ON d.id=j.device WHERE j.id=:i",
        i=jid,
    ).first()
    if row:
        log(c, "stratum", "Software update " + what, row[2], row[0], row[1])


def _remote_clause(remote):
    if remote is None:
        return (
            "AND NOT EXISTS (SELECT 1 FROM remote_sites r WHERE r.tenant=j.tenant AND r.site=j.site)",
            {},
        )
    return (
        "AND j.tenant=:rt AND j.site=:rs AND d.collector=:pool",
        {"rt": remote["tenant"], "rs": remote["site"], "pool": remote["collector"]},
    )


def claim(c, remote=None, copies=None):
    """The next step for the central worker, or for a connector. The central worker takes
    copies (True) and all other steps (False) in separate lanes."""
    """The next step to run: central worker (remote=None) or a site connector."""
    t = now()
    expire(c)
    extra, params = _remote_clause(remote)
    if copies is not None:
        extra += f" AND j.state{'=' if copies else '<>'}'staging'"
    # A connector runs one step at a time, and a copy can take an hour. A switch that waits for its
    # commit goes first, and no copy starts at a site while one is reloading there.
    row = (
        run(
            c,
            f"""SELECT j.id,j.state,j.at,j.rollout FROM firmware_jobs j JOIN devices d ON d.id=j.device
            WHERE j.lease IS NULL AND j.until_at<=:t {extra} AND (
                (j.state='staging' AND NOT EXISTS (SELECT 1 FROM firmware_jobs o
                    WHERE o.tenant=j.tenant AND o.site=j.site AND o.state IN {IN_FLIGHT!r}
                    AND o.activated>:recent))
                OR (j.state='staged' AND j.released=1 AND j.at<=:t)
                OR (j.state IN ('committing','aborting')))
            ORDER BY CASE j.state WHEN 'staging' THEN 2 WHEN 'staged' THEN 1 ELSE 0 END,
            j.at,j.created,j.wave,d.name LIMIT 1""",
            t=t,
            recent=t - 45 * 60,
            **params,
        )
        .mappings()
        .first()
    )
    if not row:
        return None
    # The switches of a wave are activated one after the other, so the last one may wait.
    limit = LATE * 4 if row["rollout"] else LATE
    if row["state"] == "staged" and (
        row["at"] < t - limit or not config_save.enabled(c, SETTING)
    ):
        late = row["at"] < t - limit
        run(
            c,
            "UPDATE firmware_jobs SET state='missed',finished=:t,detail=:d WHERE id=:i AND state='staged'",
            t=t,
            d=f"Not started: the switch was not reached within {limit // 60} minutes of the scheduled time. The image stays staged; schedule again."
            if late
            else "Not started: scheduled software updates were turned off.",
            i=row["id"],
        )
        _event(c, row["id"], "missed")
        return None
    step = {
        "staging": "stage",
        "staged": "activate",
        "committing": "commit",
        "aborting": "abort",
    }[row["state"]]
    lease = secrets.token_hex(24)
    state = "activating" if step == "activate" else row["state"]
    if not run(
        c,
        """UPDATE firmware_jobs SET lease=:l,until_at=:u,remote_owner=:o,state=:s,
        activated=CASE WHEN :s='activating' THEN :t ELSE activated END
        WHERE id=:i AND lease IS NULL AND state=:old""",
        l=lease,
        u=t + LEASES[step],
        o=remote["id"] if remote else None,
        s=state,
        t=t,
        i=row["id"],
        old=row["state"],
    ).rowcount:
        return None
    job = _job(c, row["id"], lease, step)
    _log(
        c,
        row["id"],
        {
            "stage": "Copying the image to the switch",
            "activate": "Activating the new release",
            "commit": "Committing the new release",
            "abort": "Telling the switch to return to its previous release",
        }[step]
        + (" through the site connector" if remote else ""),
    )
    return job


def _job(c, jid, lease, step):
    row = (
        run(
            c,
            """SELECT j.id,j.abort_minutes,d.id AS device,d.address,d.secret,i.id AS image,
            i.filename,i.size,i.md5,i.sha256,i.version FROM firmware_jobs j
            JOIN devices d ON d.id=j.device JOIN firmware_images i ON i.id=j.image
            WHERE j.id=:i""",
            i=jid,
        )
        .mappings()
        .first()
    )
    username, password = json.loads(vault().decrypt(row["secret"].encode()))
    return {
        "id": lease,
        "job": jid,
        "step": step,
        "address": row["address"],
        "username": username,
        "password": password,
        "host_key": ssh_key_line(routing.host_key(c, row["device"])),
        "filename": row["filename"],
        "size": row["size"],
        "md5": row["md5"],
        "sha256": row["sha256"],
        "version": row["version"],
        "image": row["image"],
        "abort_minutes": row["abort_minutes"],
        "server": now(),
    }


def progress(c, lease, step, done, total, owner=None):
    """A running step's progress, from the central worker or a connector."""
    if (
        not isinstance(lease, str)
        or len(lease) > 64
        or step
        not in (
            "download",
            "check",
            "copy",
            "verify",
            "add",
        )
    ):
        return
    try:
        done, total = int(done), max(1, int(total))
    except (TypeError, ValueError):
        return
    percent = max(0, min(100, done * 100 // total))
    text = {
        "download": "Sending the image to the site connector ({p}%)",
        "check": "Checking the switch's install mode and free flash",
        "copy": "Copying the image to the switch ({p}%)",
        "verify": "Checking the image on the switch (MD5)",
        "add": "Adding the image on the switch (install add)",
    }[step].format(p=percent)
    run(
        c,
        """UPDATE firmware_jobs SET step=:s,progress=:p,detail=:d WHERE lease=:l
        AND (CAST(:o AS TEXT) IS NULL OR remote_owner=:o)""",
        s=step,
        p=percent,
        d=text,
        l=lease,
        o=owner,
    )


def finish(c, lease, result, owner=None):
    """Record a step's outcome. result is {"code", ...} from drivers, or None."""
    if not isinstance(lease, str) or len(lease) > 64:
        raise ValueError()
    row = (
        run(
            c,
            """SELECT j.id,j.state,i.version,j.abort_minutes,j.device,j.from_version,j.fault
            FROM firmware_jobs j
            JOIN firmware_images i ON i.id=j.image WHERE j.lease=:l
            AND (CAST(:o AS TEXT) IS NULL OR j.remote_owner=:o)""",
            l=lease,
            o=owner,
        )
        .mappings()
        .first()
    )
    if not row:
        return
    t = now()
    code = result.get("code") if isinstance(result, dict) else None
    jid, version = row["id"], row["version"]

    def update(state, detail, **extra):
        sets = ",".join(f"{k}=:{k}" for k in extra)
        run(
            c,
            f"""UPDATE firmware_jobs SET state=:state,detail=:detail,lease=NULL,until_at=0,
            remote_owner=NULL{"," + sets if sets else ""} WHERE id=:id""",
            state=state,
            detail=detail,
            id=jid,
            **extra,
        )
        _log(c, jid, detail)

    if row["state"] == "staging":
        if code == "staged":
            update("staged", STAGE_TEXT["staged"], staged=t, step="ready", progress=100)
            _event(c, jid, "staged")
        else:
            code = code if code in STAGE_TEXT else ("old" if code is None else "failed")
            detail = STAGE_TEXT[code].format(
                free=size_text(result.get("free")) if isinstance(result, dict) else "",
                need=size_text(result.get("need")) if isinstance(result, dict) else "",
            )
            update("failed", "Not staged: " + detail, finished=t)
            _event(c, jid, "failed")
    elif row["state"] == "activating":
        clock = (
            reboots.clean_clock(result.get("clock"))
            if isinstance(result, dict) and result.get("clock")
            else {}
        )
        if code == "sent":
            update(
                "reloading",
                ACTIVATE_TEXT["sent"].format(version=version),
                step="reloading",
                progress=0,
            )
            _event(c, jid, "activated")
            return
        if code is None:
            detail = reboots.OLD_POLLER
        else:
            detail = ACTIVATE_TEXT.get(code, ACTIVATE_TEXT["failed"]).format(
                offset=reboots.offset_text(clock.get("offset")), version=version
            )
        update("failed", detail, finished=t)
        _event(c, jid, "failed")
    elif row["state"] == "committing":
        code = code if code in COMMIT_TEXT else "failed"
        if code == "committed":
            update(
                "done",
                COMMIT_TEXT[code].format(version=version),
                finished=t,
                step="done",
                progress=100,
            )
            _event(c, jid, "finished")
        else:
            update(
                "failed",
                COMMIT_TEXT[code],
                finished=t,
            )
            _event(c, jid, "failed")
    elif row["state"] == "aborting":
        # An older connector does not know this step: the switch's own timer does it.
        update("reverting", _returning(row, code == "sent"), step="reverting")


def _returning(row, told):
    old = row["from_version"] or "its previous release"
    if told:
        return f"{row['fault']} The switch is returning to {old}."
    return (
        f"{row['fault']} Stratum did not commit {row['version']}, so the switch returns to "
        f"{old} on its own when its auto-abort timer ends ({row['abort_minutes']} minutes "
        "after the activation)."
    )


# ---------------------------------------------------------------- link check


def short_name(value):
    return str(value or "").split(".")[0].strip().casefold()


def baseline(latest):
    """What a rollout switch had up right before its reload, or None without ports."""
    ports = latest.get("ports")
    if not isinstance(ports, list):
        return None
    up = [
        p["port"]
        for p in ports
        if isinstance(p, dict)
        and p.get("port")
        and issues.port_state(p.get("state")) == "up"
    ]
    links = latest.get("neighbors") or []
    infra: dict = {}
    for name in up:
        if issues.infrastructure(name, links):
            infra[name] = next(
                (n.get("remote_name") or "" for n in links if n.get("port") == name), ""
            )
    return {"up": up, "infra": infra}


def faults(before, latest, reloading=()):
    """Sentences for what did not come back, compared with a baseline.

    A link to another switch, router or access point must be up again, unless that
    neighbor is reloading too (reloading holds short names). Of the other ports, up to
    two, or a fifth, may be down: people switch things off."""
    if not before:
        return []
    ports = latest.get("ports")
    if not isinstance(ports, list):
        return ["Stratum could not read the switch's ports."]
    now_up = {
        p.get("port")
        for p in ports
        if isinstance(p, dict) and issues.port_state(p.get("state")) == "up"
    }
    infra = before["infra"]
    down = [p for p in before["up"] if p not in now_up]
    links = [p for p in down if p in infra and short_name(infra[p]) not in reloading]
    other = [p for p in down if p not in infra]
    found = []
    if links:
        names = [p + (f" to {infra[p]}" if infra[p] else "") for p in links]
        found.append(
            f"{len(links)} network link{'s' if len(links) > 1 else ''} did not come back: "
            + ", ".join(names[:4])
            + (f" and {len(names) - 4} more" if len(names) > 4 else "")
            + "."
        )
    if len(other) > max(2, (len(before["up"]) - len(infra)) * 0.2):
        found.append(
            f"{len(other)} of {len(before['up'])} ports that were up are down: "
            + ", ".join(other[:4])
            + (f" and {len(other) - 4} more" if len(other) > 4 else "")
            + "."
        )
    return found


def reloading_names(c, rollout):
    """Short names of the switches of a rollout that are reloading right now."""
    names = set()
    for r in run(
        c,
        f"""SELECT d.name,d.latest FROM firmware_jobs j JOIN devices d ON d.id=j.device
        WHERE j.rollout=:r AND j.state IN {IN_FLIGHT!r}""",
        r=rollout,
    ):
        names.add(short_name(r[0]))
        names.add(short_name(json.loads(r[1] or "{}").get("hostname")))
    return names - {""}


def _booted(result):
    """When the switch last started (poll stamp minus uptime), or None."""
    uptime, stamp = result.get("uptime_seconds"), result.get("stamp")
    if isinstance(uptime, bool) or not isinstance(uptime, int):
        return None
    if isinstance(stamp, bool) or not isinstance(stamp, (int, float)):
        return None
    return stamp - uptime


def after_poll(c, uid, result):
    """Follow a reloading switch: commit once it answers twice on the new release,
    report a rollback when it comes back on the old one."""
    row = (
        run(
            c,
            """SELECT j.id,j.state,j.step,j.activated,j.abort_minutes,j.from_version,
            j.rollout,j.baseline,j.fault,j.up_at,i.version FROM firmware_jobs j
            JOIN firmware_images i ON i.id=j.image
            WHERE j.device=:d AND j.state IN ('reloading','reverting')""",
            d=uid,
        )
        .mappings()
        .first()
    )
    if not row:
        return
    t = now()
    online = result.get("status") in ("online", "partial")
    # Poll often while the switch reloads, so the commit lands well inside the timer.
    run(c, "UPDATE devices SET due=:d WHERE id=:i AND due>:d", d=t + 30, i=uid)
    if row["state"] == "reverting":
        if online:
            _reverted(c, row, result, t)
        return
    if not online:
        if row["step"] != "down":
            run(
                c,
                "UPDATE firmware_jobs SET step='down',detail=:d WHERE id=:i",
                d="The switch is reloading.",
                i=row["id"],
            )
            _log(c, row["id"], "The switch stopped answering (reloading)")
        return
    running = release_numbers(result.get("release"))
    if running == release_numbers(row["version"]):
        if row["step"] in ("up", "links"):
            if row["baseline"] and not _settled(c, row, result, t):
                return
            run(
                c,
                """UPDATE firmware_jobs SET state='committing',step='commit',detail=:d
                WHERE id=:i AND state='reloading'""",
                d=f"Back on {row['version']}. Committing.",
                i=row["id"],
            )
            _log(c, row["id"], f"Back online on {row['version']}")
        else:
            run(
                c,
                "UPDATE firmware_jobs SET step='up',detail=:d,up_at=COALESCE(up_at,:t) WHERE id=:i",
                d=f"Back online on {row['version']}. Checking it stays up before committing.",
                t=t,
                i=row["id"],
            )
        return
    booted = _booted(result)
    if row["step"] == "down" or (
        booted is not None and booted >= (row["activated"] or 0) - 120
    ):
        # It went down, or its uptime shows it started after activation: it reloaded
        # and came back on the old release.
        detail = (
            f"The switch came back on {result.get('release') or 'its previous release'}, not {row['version']}. "
            "The activation did not complete or the switch rolled back. Nothing was committed."
        )
        run(
            c,
            "UPDATE firmware_jobs SET state='rolled_back',finished=:t,detail=:d WHERE id=:i",
            t=t,
            d=detail,
            i=row["id"],
        )
        _log(c, row["id"], detail)
        _event(c, row["id"], "rolled back")
    elif (row["activated"] or 0) < t - 20 * 60:
        detail = "The switch kept answering on its previous release for 20 minutes after activation. It did not reload; nothing changed."
        run(
            c,
            "UPDATE firmware_jobs SET state='failed',finished=:t,detail=:d WHERE id=:i",
            t=t,
            d=detail,
            i=row["id"],
        )
        _log(c, row["id"], detail)
        _event(c, row["id"], "failed")


def _settled(c, row, result, t):
    """Whether the links are back, so the release can be committed. Otherwise wait, and
    at the deadline have the switch return to its previous release."""
    found = faults(
        json.loads(row["baseline"]), result, reloading_names(c, row["rollout"])
    )
    if not found:
        return True
    deadline = min(
        (row["up_at"] or t) + SETTLE,
        (row["activated"] or t) + row["abort_minutes"] * 60 - SPARE,
    )
    fault = " ".join(found)
    if t < deadline:
        run(
            c,
            "UPDATE firmware_jobs SET step='links',detail=:d WHERE id=:i",
            d=f"Back on {row['version']}, not committed yet. {fault} Waiting up to "
            f"{max(1, round((deadline - t) / 60))} more minutes.",
            i=row["id"],
        )
        if row["step"] != "links":
            _log(c, row["id"], f"Waiting for its links. {fault}")
        return False
    run(
        c,
        """UPDATE firmware_jobs SET state='aborting',step='abort',fault=:f,detail=:d
        WHERE id=:i AND state='reloading'""",
        f=fault,
        d=f"{fault} Returning to {row['from_version'] or 'the previous release'}.",
        i=row["id"],
    )
    _log(c, row["id"], f"Not committed. {fault}")
    return False


def _reverted(c, row, result, t):
    """Follow a switch that was told to return to its previous release."""
    if release_numbers(result.get("release")) != release_numbers(row["version"]):
        detail = f"{row['fault']} The switch is back on {result.get('release') or 'its previous release'}. {row['version']} was not committed."
        state, event = "rolled_back", "rolled back"
    elif (row["activated"] or t) < t - (row["abort_minutes"] + 15) * 60:
        detail = (
            f"{row['fault']} The switch still runs {row['version']} after its auto-abort timer. "
            "Check show install summary on it, then commit or roll back by hand."
        )
        state, event = "failed", "failed"
    else:
        return
    run(
        c,
        "UPDATE firmware_jobs SET state=:s,finished=:t,detail=:d WHERE id=:i",
        s=state,
        t=t,
        d=detail,
        i=row["id"],
    )
    _log(c, row["id"], detail)
    _event(c, row["id"], event)


def expire(c):
    """Steps whose poller never answered, and switches that never came back."""
    t = now()
    for row in run(
        c,
        f"""SELECT j.id,j.state,j.fault,j.from_version,j.abort_minutes,i.version
        FROM firmware_jobs j JOIN firmware_images i ON i.id=j.image
        WHERE j.lease IS NOT NULL AND j.until_at<:t AND j.state IN {OPEN!r}""",
        t=t,
    ).mappings():
        detail = {
            "staging": "Not staged: the copy did not finish in time. Schedule again; a partial file on flash is replaced.",
            "activating": "No answer after the activation was sent. Check the switch: it may be reloading.",
            "committing": "No answer to the commit. If the switch runs the new release, run install commit on it before the auto-abort timer ends.",
            "aborting": _returning(row, False),
        }.get(row["state"], "No answer from the poller.")
        # An activation without an answer is followed like a sent one: the switch may reload.
        state = {"activating": "reloading", "aborting": "reverting"}.get(
            row["state"], "failed"
        )
        run(
            c,
            """UPDATE firmware_jobs SET state=:s,lease=NULL,until_at=0,remote_owner=NULL,detail=:d,
            finished=CASE WHEN :s='failed' THEN :t ELSE finished END WHERE id=:i""",
            s=state,
            d=detail,
            t=t,
            i=row["id"],
        )
        _log(c, row["id"], detail)
    for row in run(
        c,
        "SELECT id,activated,abort_minutes FROM firmware_jobs WHERE state IN ('reloading','reverting')",
    ).mappings():
        if (row["activated"] or t) < t - (row["abort_minutes"] + 30) * 60:
            detail = (
                "The switch has not answered since the activation. By now its auto-abort timer "
                "should have rolled it back; check its power, uplink or console."
            )
            run(
                c,
                "UPDATE firmware_jobs SET state='not_back',finished=:t,detail=:d WHERE id=:i",
                t=t,
                d=detail,
                i=row["id"],
            )
            _log(c, row["id"], detail)
            _event(c, row["id"], "not back")


def busy(c, uid):
    """True while an update owns the switch (restarts wait)."""
    return bool(
        run(
            c,
            f"SELECT 1 FROM firmware_jobs WHERE device=:d AND state IN {IN_FLIGHT!r}",
            d=uid,
        ).first()
    )


# ---------------------------------------------------------------- central worker


async def run_local(copies=None):
    """One step for a switch the central worker polls. False when there is none."""

    def take():
        with db.engine.begin() as c:
            return claim(c, copies=copies)

    job = await asyncio.to_thread(take)
    if not job:
        return False
    job["received"] = job["server"]
    image = {"id": job["image"], "filename": job["filename"]}
    last = [0.0]
    loop = asyncio.get_running_loop()

    def report(step, done, total):
        moment = loop.time()
        if moment - last[0] < 3 and done < total:
            return
        last[0] = moment

        def write():
            with db.engine.begin() as c:
                progress(c, job["id"], step, done, total)

        loop.run_in_executor(None, write)

    result = await firmware_step(job, path_of(image), report)

    def done():
        with db.engine.begin() as c:
            finish(c, job["id"], result)

    await asyncio.to_thread(done)
    return True


async def _lane(copies):
    while True:
        try:
            if await run_local(copies):
                continue
        except Exception:
            LOG.exception("Software update step failed")
        await asyncio.sleep(5)


async def worker():
    """Two lanes, so a long copy at one site never delays the commit of a switch at
    another one past its auto-abort timer."""
    await asyncio.gather(_lane(True), _lane(False))


# ---------------------------------------------------------------- site connectors


def claim_remote(c, remote):
    return claim(c, remote)


def accept_remote(c, remote, reports):
    """Progress and results from a connector: [{"id", "progress": [step, done, total]}
    or {"id", "result": {"code", ...}}], at most 4 per exchange."""
    if not isinstance(reports, list):
        return
    for item in reports[:4]:
        if not isinstance(item, dict):
            continue
        lease = item.get("id")
        if isinstance(item.get("progress"), list) and len(item["progress"]) == 3:
            progress(c, lease, *item["progress"], owner=remote["id"])
        elif "result" in item:
            result = item["result"]
            if isinstance(result, dict):
                result = {
                    k: result[k]
                    for k in ("code", "free", "need", "clock", "already")
                    if k in result
                }
                if not isinstance(result.get("code"), str):
                    result = None
            try:
                finish(c, lease, result, owner=remote["id"])
            except ValueError:
                continue


def stream_check(c, fingerprint, lease):
    """The image a connector may download for the stage step it holds, or None."""
    import console_relay

    remote = console_relay.connector(c, fingerprint)
    row = (
        run(
            c,
            """SELECT i.id,i.filename,i.size,i.sha256 FROM firmware_jobs j
            JOIN firmware_images i ON i.id=j.image
            WHERE j.lease=:l AND j.remote_owner=:o AND j.state='staging'""",
            l=lease,
            o=remote["id"],
        )
        .mappings()
        .first()
    )
    return dict(row) if row else None
