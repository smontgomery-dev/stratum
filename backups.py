"""Encrypted, scoped history. The poll lease fences local and remote snapshots."""

import hashlib
import uuid
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel

import alerts
import db
from config_reader import sanitize
from db import now, run, vault
from tenancy import audit, require_admin, scope


class Schedule(BaseModel):
    hours: Literal[0, 1, 6, 12, 24, 168]
    immediate: bool = False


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


def schedule(user, uid, data):
    with db.engine.begin() as c:
        site = authorize(c, user, uid)
        due = now() if data.hours or data.immediate else 0
        run(
            c,
            """INSERT INTO backup_jobs(device,hours,due) VALUES(:i,:h,:d)
        ON CONFLICT(device) DO UPDATE SET hours=:h,due=:d""",
            i=uid,
            h=data.hours,
            d=due,
        )
        if due:
            run(c, "UPDATE devices SET due=0 WHERE id=:i", i=uid)
        audit(c, user, "Backup schedule " + str(data.hours) + "h", uid, site)
    return {"queued": bool(due)}


def due(c, uid):
    return bool(
        run(
            c,
            "SELECT 1 FROM backup_jobs WHERE device=:i AND due>0 AND due<=:t",
            i=uid,
            t=now(),
        ).scalar()
    )


def record(c, uid, release, text, t):
    job = run(
        c,
        "SELECT hours FROM backup_jobs WHERE device=:i AND due>0 AND due<=:t",
        i=uid,
        t=t,
    ).first()
    if not job:
        return
    outcome = "unavailable"
    try:
        config = sanitize(text).encode()
    except ValueError:
        config = None
    if config:
        digest = hashlib.sha256(config).hexdigest()
        previous = run(
            c,
            "SELECT digest FROM site_versions WHERE device=:i ORDER BY sequence_no DESC LIMIT 1",
            i=uid,
        ).scalar()
        outcome = "unchanged"
        if previous != digest:
            version_id = uuid.uuid4().hex
            run(
                c,
                "INSERT INTO config_versions VALUES(:v,:i,:t,:h,:e,:r)",
                v=version_id,
                i=uid,
                t=t,
                h=digest,
                e=vault().encrypt(config).decode(),
                r=release,
            )
            run(
                c,
                """INSERT INTO version_sites(version,tenant,site,sequence_no)
                SELECT :v,tenant,site,COALESCE((SELECT MAX(sequence_no) FROM site_versions WHERE device=:i),0)+1 FROM devices WHERE id=:i""",
                v=version_id,
                i=uid,
            )
            outcome = "changed" if previous else "baseline"
            if previous:
                alerts.config_changed(c, uid)
    run(
        c,
        "UPDATE backup_jobs SET checked=:t,outcome=:o,due=:n WHERE device=:i",
        i=uid,
        t=t,
        o=outcome,
        n=t + 3600 * job.hours if job.hours else 0,
    )


def timeline(user, uid):
    with db.engine.connect() as c:
        site = authorize(c, user, uid)
        job = (
            run(
                c,
                "SELECT hours,due,checked,outcome FROM backup_jobs WHERE device=:i",
                i=uid,
            )
            .mappings()
            .first()
        )
        versions = run(
            c,
            "SELECT id,stamp,release,digest FROM site_versions WHERE device=:i AND site=:s ORDER BY sequence_no DESC",
            i=uid,
            s=site,
        )
        return {
            "schedule": dict(job or {}),
            "versions": [dict(v._mapping) for v in versions],
        }


def version(user, uid, vid):
    with db.engine.begin() as c:
        site = authorize(c, user, uid)
        encrypted = run(
            c,
            "SELECT encrypted FROM site_versions WHERE device=:i AND id=:v AND site=:s",
            i=uid,
            s=site,
            v=vid,
        ).scalar()
        if not encrypted:
            raise HTTPException(404, "Version unavailable")
        audit(c, user, "Read config version", vid, site)
        return vault().decrypt(encrypted.encode()).decode()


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
    return vault().decrypt(row.encrypted.encode()).decode()


def compare(user, uid, left, right):
    from difflib import SequenceMatcher

    a = version(user, uid, left).splitlines()
    b = version(user, uid, right).splitlines()
    rows = []
    for op, i, j, m, n in SequenceMatcher(None, a, b).get_opcodes():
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
    return {"rows": rows}
