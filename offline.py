"""Devices an administrator marked as offline: Stratum ignores them until told otherwise.

For equipment that is unplugged, in storage or out of season. A maintenance window mutes
alerts for planned work and ends by itself; offboarding removes a device for good. This
is the state in between, with no end date: the device stays listed with its last
readings, history, backups and credentials, but it is not polled, raises no issues or
alerts, and counts neither as up nor as down.

Two things carry the state. ``devices.offline_at`` keeps the pollers away (poll.claim,
connector_hub.claim_poll, the member syncs) and is what queries filter on. The stored
sample says ``"status": "ignored"``, so whatever judges a device by its last sample sees
neither an answer nor a failure.

A console, FortiGate or Meraki organization takes the devices read through it along:
nothing would report them any more. Members marked with it come back with it.
"""

import json

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

import db
from db import now, run
from tenancy import audit, require_admin, scope

STATUS = "ignored"
# The poller never claims a member of a console. Same value as unifi_members.NEVER.
NEVER = 2**62


class Mark(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    offline: bool
    note: str = Field(default="", max_length=200)


def is_offline(c, device):
    return (
        run(c, "SELECT offline_at FROM devices WHERE id=:i", i=device).scalar()
        is not None
    )


def _put_aside(c, row, t, user, note):
    try:
        sample = json.loads(row.latest or "{}")
    except ValueError:
        sample = {}
    # The last readings stay for the device page. The old reason no longer applies.
    sample = {k: v for k, v in sample.items() if k != "reason"} | {"status": STATUS}
    # Clearing the lease drops a poll that is still running (poll.record).
    run(
        c,
        """UPDATE devices SET offline_at=:t,offline_by=:by,offline_note=:n,latest=:l,
        due=0,lease=NULL,until_at=0,remote_owner=NULL WHERE id=:i""",
        t=t,
        by=user["name"],
        n=note or None,
        l=json.dumps(sample),
        i=row.id,
    )
    run(
        c,
        "UPDATE issues SET closed=:t WHERE device=:i AND closed IS NULL",
        t=t,
        i=row.id,
    )
    # What it last knew about clients and Wi-Fi is not current any more.
    for table in ("wired_reports", "ap_reports", "wlan_reports"):
        run(c, f"DELETE FROM {table} WHERE device=:i", i=row.id)


def mark(user, uid, data: Mark):
    require_admin(user)
    with db.engine.begin() as c:
        # A write first: two administrators and the poller take turns on this row.
        row = run(
            c,
            """UPDATE devices SET site=site WHERE id=:i AND tenant=:tenant
            AND (:scope='' OR site=:scope)
            RETURNING id,name,site,parent,latest,offline_at""",
            i=uid,
            **scope(user),
        ).first()
        if not row:
            raise HTTPException(404, "Device unavailable")
        if data.offline == (row.offline_at is not None):
            return {"offline": data.offline, "devices": 0}
        t = now()
        members = run(
            c, "SELECT id,name,latest,offline_at FROM devices WHERE parent=:i", i=uid
        ).all()
        if data.offline:
            _check_idle(c, [uid, *(m.id for m in members)])
            _put_aside(c, row, t, user, data.note)
            # One that was marked on its own keeps its own mark.
            touched = [m for m in members if m.offline_at is None]
            for m in touched:
                _put_aside(c, m, t, user, data.note)
        else:
            if row.parent and is_offline(c, row.parent):
                raise HTTPException(
                    409,
                    "This device is read through another one that is marked offline. Turn that one on first",
                )
            touched = [m for m in members if m.offline_at == row.offline_at]
            for one in (row, *touched):
                # As a new device: the first poll is not compared with old readings,
                # so nothing that changed meanwhile raises an issue.
                run(
                    c,
                    """UPDATE devices SET offline_at=NULL,offline_by=NULL,offline_note=NULL,
                    latest=NULL,due=CASE WHEN parent IS NULL THEN 0 ELSE :never END
                    WHERE id=:i""",
                    never=NEVER,
                    i=one.id,
                )
            if row.parent:
                # Its console reads it, so ask that one now.
                run(
                    c,
                    "UPDATE devices SET due=0 WHERE id=:i AND until_at<=:t",
                    i=row.parent,
                    t=t,
                )
        audit(
            c,
            user,
            "mark device offline" if data.offline else "mark device in use",
            row.name,
            row.site,
            detail={"note": data.note, "members": len(touched)}
            if data.offline
            else None,
        )
    return {"offline": data.offline, "devices": 1 + len(touched)}


def _check_idle(c, ids):
    import software_updates  # it imports issues, which imports this module

    for uid in ids:
        if run(
            c,
            f"""SELECT 1 FROM reserved_devices WHERE device=:i
            UNION ALL SELECT 1 FROM firmware_jobs WHERE device=:i AND finished IS NULL
            AND state NOT IN {software_updates.CANCELLABLE!r}""",
            i=uid,
        ).first():
            raise HTTPException(
                409,
                "A configuration change or software update is running on this device. Try again when it ends",
            )
