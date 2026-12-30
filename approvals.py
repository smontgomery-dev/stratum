"""Change approvals: a second administrator signs off before a change is pushed.

Off until an organization's administrator turns it on. While it is on, the places
that send configuration to a device call required() and, instead of sending, ask():

- port:    a port change (port_config.change). Sent as soon as it is approved.
- switch:  a change on the Configure page of a switch (switch_config.change). Sent as
           soon as it is approved.
- wireless: a change to the Wi-Fi of a controller (wireless_config.change). Sent as
           soon as it is approved.
- vlan:    a VLAN on a FortiGate (port_config.add_vlan). Sent as soon as it is approved.
- guard:   a ChangeGuard deployment (changeguard.enqueue). It arms a 60 second timer
           that somebody must confirm, so the requester starts it once it is approved.
- vpc:     a vPC deployment (vpc.stage), started by the requester for the same reason.
- rollout: a firmware rollout of a site (firmware_rollouts.create), and
- firmware: a software update of one switch (software_updates.schedule). Both are
           scheduled as soon as they are approved, with every pre-check run again.
           Rolling a rollout back, pausing and cancelling never wait.
- console: a configure-mode console (gateway.issue). Stratum cannot limit what is
           typed there, so the approval opens it for one person, one switch and a
           few hours.
- client:  a client quarantine, or its early release (quarantine.py). Sent as soon as
           it is approved.
- rotation: new passwords or SNMP secrets on many switches (credential_rotation.py).
           Starts as soon as it is approved.
- replace: the VLANs and ports of a replaced switch (replacement.py). Starts as soon as
           it is approved.
- policy:  turning approvals off again. One person cannot switch the rule off.

Rules that hold for every kind:
- Nobody approves their own request, and only a Full administrator of the site may.
- What was approved is what is sent: the change is stored with the request (encrypted)
  and compared again before it goes out. A port is also re-read by the driver, which
  stops when it changed on the switch in the meantime.
- The requester's access is checked again at that moment.
- A change to many ports (port_config.bulk) is stored as one request for each port,
  tied together by batch. The approver answers them together, naming the ones they
  were shown, and each port is still sent, read back and logged on its own.

Any new code that writes configuration to a device must pass through here.
"""

import hashlib
import json
import secrets
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.exc import IntegrityError

import db
from db import now, run, vault
from tenancy import context, log, require_admin, scope

WAIT = 7 * 86400  # A request nobody answered.
START = 24 * 3600  # An approved change that was not started or could not be sent.
KEEP = 365 * 86400
HOURS = (1, 2, 4, 8)
BULK = 200  # Ports in one bulk change.
SENT_ON_APPROVAL = ("port", "vlan", "vrf", "switch", "firewall", "wireless", "unifi", "client", "replace")
STARTED = ("guard", "vpc")
# Put on the schedule as the requester the moment they are approved.
SCHEDULED = ("rollout", "firmware")
KINDS = {
    "port": "Port change",
    "vlan": "New VLAN",
    "vrf": "New VRF",
    "switch": "Switch configuration",
    "firewall": "Firewall configuration",
    "wireless": "Wi-Fi configuration",
    "unifi": "UniFi networks and Wi-Fi",
    "client": "Client quarantine",
    "rotation": "Password rotation",
    "replace": "Ports of a replaced switch",
    "guard": "Configuration change",
    "vpc": "vPC setup",
    "rollout": "Firmware rollout",
    "firmware": "Software update",
    "console": "Configure-mode console",
    "policy": "Turn off change approvals",
}
CONSOLE_NEEDED = (
    "This organization requires a second administrator to approve a configure-mode "
    "console. Ask for approval first."
)


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    required: bool
    reason: str = Field("", max_length=300)


class Decision(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    note: str = Field("", max_length=300)


class Batch(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    what: Literal["approve", "reject", "cancel"]
    # The requests that were on the screen: only what was seen is answered.
    ids: list[str] = Field(min_length=1, max_length=BULK)
    note: str = Field("", max_length=300)


class Console(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    reason: str = Field(min_length=1, max_length=300)
    hours: Literal[1, 2, 4, 8] = 1
    # What the requester means to run, for the approver to read.
    lines: str = Field("", max_length=20000)


# ---------------------------------------------------------------- policy


def required(c, tenant):
    return bool(
        run(
            c, "SELECT required FROM approval_policies WHERE tenant=:t", t=tenant
        ).scalar()
    )


def _approvers(c, tenant, besides):
    """Active accounts, other than one, that can approve anywhere in the organization."""
    return run(
        c,
        """SELECT COUNT(*) FROM users u WHERE u.disabled IS NULL AND u.name<>:n AND
        (u.role='admin' OR EXISTS (SELECT 1 FROM memberships m WHERE m.username=u.name
         AND m.tenant=:t AND m.access='full'))""",
        n=besides,
        t=tenant,
    ).scalar_one()


def _set(c, tenant, on, actor):
    values = {"t": tenant, "r": int(on), "a": actor, "u": now()}
    if not run(
        c,
        "UPDATE approval_policies SET required=:r,actor=:a,updated=:u WHERE tenant=:t",
        **values,
    ).rowcount:
        run(
            c,
            """INSERT INTO approval_policies(tenant,required,actor,updated)
            VALUES(:t,:r,:a,:u)""",
            **values,
        )


def _policy(c, user):
    row = (
        run(
            c,
            "SELECT required,actor,updated FROM approval_policies WHERE tenant=:t",
            t=user["tenant"],
        )
        .mappings()
        .first()
    )
    return {
        "required": bool(row and row["required"]),
        "actor": row["actor"] if row else None,
        "updated": row["updated"] if row else None,
        "can_change": not user["scope"],
        "others": _approvers(c, user["tenant"], user["name"]),
    }


def save_policy(user, data):
    """Turn approvals on at once. Turning them off is itself a request."""
    require_admin(user, organization=True)
    with db.engine.begin() as c:
        on = required(c, user["tenant"])
        if data.required and not on:
            if not _approvers(c, user["tenant"], user["name"]):
                raise HTTPException(
                    409,
                    "Add a second administrator with Full organization access first. "
                    "Nobody can approve their own changes.",
                )
            _set(c, user["tenant"], True, user["name"])
            log(c, user["name"], "Change approvals turned on", "", user["tenant"])
        elif on and not data.required:
            ask(
                c,
                user,
                "policy",
                target="",
                payload={"title": "Changes are pushed without a second administrator"},
                reason=data.reason,
            )
    return listing(user)


def turn_off_from_host(tenant):
    """Break glass: `python db.py --approvals-off ORGANIZATION` on the server."""
    with db.engine.begin() as c:
        found = run(
            c, "SELECT id FROM organizations WHERE id=:t OR name=:t", t=tenant
        ).all()
        if len(found) != 1:
            raise SystemExit("Unknown organization")
        _set(c, found[0][0], False, "local")
        log(c, "local", "Change approvals turned off", "from the host", found[0][0])


# ---------------------------------------------------------------- requests


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def _seal(value):
    return vault().encrypt(json.dumps(value).encode()).decode()


def _open(row):
    return json.loads(vault().decrypt(row["payload"].encode()))


def expire(c, tenant=None):
    t = now()
    run(
        c,
        """UPDATE change_requests SET finished=:t,state='expired' WHERE expires<=:t AND
        state IN ('pending','approved') AND (:tenant='' OR tenant=:tenant)""",
        t=t,
        tenant=tenant or "",
    )


def ask(
    c,
    user,
    kind,
    *,
    target,
    payload,
    device=None,
    core=None,
    reason="",
    batch=None,
    position=0,
):
    """Store a change for a second administrator. Returns what the browser shows.

    target names what the change touches: one open request for each. core is what must
    still be the same when the change is sent."""
    expire(c, user["tenant"])
    site = device["site"] if device else None
    held = run(
        c,
        """SELECT actor FROM change_requests WHERE tenant=:t AND kind=:k AND target=:g
        AND state='pending'""",
        t=user["tenant"],
        k=kind,
        g=target,
    ).scalar()
    if held:
        raise HTTPException(
            409,
            f"A request from {held} for this is already waiting for approval. "
            "See Configuration › Approvals.",
        )
    t = now()
    run(c, "DELETE FROM change_requests WHERE created<:t", t=t - KEEP)
    rid = secrets.token_hex(12)
    try:
        run(
            c,
            """INSERT INTO change_requests(id,tenant,site,device,kind,state,actor,reason,
            created,expires,target,fingerprint,payload,batch,position)
            VALUES(:id,:t,:s,:d,:k,'pending',:a,:r,:now,:e,:g,:f,:p,:b,:o)""",
            id=rid,
            t=user["tenant"],
            s=site,
            d=device.get("id") if device else None,
            k=kind,
            a=user["name"],
            r=reason.strip()[:300],
            now=t,
            e=t + WAIT,
            g=target,
            f=_digest(core if core is not None else payload),
            p=_seal(payload),
            b=batch,
            o=position,
        )
    except IntegrityError:
        raise HTTPException(
            409, "A request for this is already waiting for approval."
        ) from None
    _log(c, user["name"], "Approval requested", user["tenant"], site, kind, rid)
    waiting = WAITING_SCHEDULE if kind in SCHEDULED else WAITING
    return {"id": rid, "kind": kind, "state": "pending", "message": waiting}


CONSOLE_WARNING = (
    "Stratum cannot limit what is typed in the console. The lines are what the "
    "requester plans to run."
)
WAITING_SCHEDULE = "Sent for approval. Nothing is scheduled or copied to a switch until a second administrator approves it."
WAITING = "Sent for approval. Nothing is sent to the device until a second administrator approves it."


def _log(c, actor, action, tenant, site, kind, rid, **detail):
    # The kind and the request only: descriptions and lines stay out of the audit.
    log(c, actor, action, f"{KINDS[kind]} {rid}", tenant, site, detail or None)


def _lookup(c, user, rid):
    row = (
        run(
            c,
            """SELECT r.*,d.name AS device_name FROM change_requests r
            LEFT JOIN devices d ON d.id=r.device WHERE r.id=:i AND r.tenant=:tenant
            AND (:scope='' OR r.site=:scope)""",
            i=rid,
            **scope(user),
        )
        .mappings()
        .first()
    )
    if not row:
        raise HTTPException(404, "Request not found")
    return row


def _move(c, row, before, state, **values):
    """One step, once: False when somebody else got there first."""
    values = {"state": state, **values}
    return bool(
        run(
            c,
            f"UPDATE change_requests SET {','.join(f'{k}=:{k}' for k in values)} "
            "WHERE id=:id AND state=:was",
            id=row["id"],
            was=before,
            **values,
        ).rowcount
    )


GONE = "This request was already answered. Refresh the list."


def _requester(c, row):
    """The requester with the access they have now, or None."""
    account = (
        run(
            c,
            "SELECT name,role FROM users WHERE name=:n AND disabled IS NULL",
            n=row["actor"],
        )
        .mappings()
        .first()
    )
    if not account:
        return None
    try:
        user = context(
            c, {**account, "app_tenant": None}, row["tenant"], row["site"] or ""
        )
    except HTTPException:
        return None
    if user["role"] != "admin" or user["scope"] not in ("", row["site"]):
        return None
    return user


def decide(user, rid, approve, data):
    require_admin(user)
    with db.engine.begin() as c:
        expire(c, user["tenant"])
        _decide(c, user, rid, approve, data.note)
    return listing(user)


def decide_batch(user, data):
    """Answer the ports of one bulk change together: all of them, or none when one
    was already answered."""
    require_admin(user)
    with db.engine.begin() as c:
        expire(c, user["tenant"])
        rows = [_lookup(c, user, rid) for rid in dict.fromkeys(data.ids)]
        if not rows[0]["batch"] or len({r["batch"] for r in rows}) != 1:
            raise HTTPException(409, "These requests do not belong to one change.")
        for row in sorted(rows, key=lambda r: r["position"]):
            if data.what == "cancel":
                _cancel(c, user, row["id"])
            else:
                _decide(c, user, row["id"], data.what == "approve", data.note)
    return listing(user)


def _decide(c, user, rid, approve, note):
    row = _lookup(c, user, rid)
    if approve and row["actor"] == user["name"]:
        raise HTTPException(
            403, "You cannot approve your own change. Ask another administrator."
        )
    t = now()
    state = "approved" if approve else "rejected"
    kind = row["kind"]
    requester = _requester(c, row) if approve else None
    if approve and not requester:
        raise HTTPException(
            409,
            f"{row['actor']} no longer has administrator access here. Reject this request.",
        )
    span = START
    if kind == "console":
        span = _open(row)["hours"] * 3600
    if not _move(
        c,
        row,
        "pending",
        state,
        decided_by=user["name"],
        decided=t,
        note=note,
        expires=t + span,
        finished=None if approve else t,
    ):
        raise HTTPException(409, GONE)
    _log(
        c,
        user["name"],
        "Change approved" if approve else "Change rejected",
        row["tenant"],
        row["site"],
        kind,
        rid,
        requested_by=row["actor"],
    )
    if approve and kind == "policy":
        _set(c, row["tenant"], False, user["name"])
        _move(c, row, "approved", "done", finished=t)
        log(
            c,
            user["name"],
            "Change approvals turned off",
            f"requested by {row['actor']}",
            row["tenant"],
        )
    elif approve and kind in SENT_ON_APPROVAL:
        _push(c, _lookup(c, user, rid))
    elif approve and kind in SCHEDULED:
        _schedule(c, _lookup(c, user, rid))
    elif approve and kind == "rotation":
        import credential_rotation

        row = _lookup(c, user, rid)
        why = credential_rotation.approved(c, row, _open(row))
        _move(
            c,
            row,
            "approved",
            "failed" if why else "done",
            result=why or "Started. Follow it under Configuration, Switch passwords.",
            finished=now(),
        )


def cancel(user, rid):
    """Withdraw a request, or take an approval back before it is used."""
    require_admin(user)
    with db.engine.begin() as c:
        _cancel(c, user, rid)
    return listing(user)


def _cancel(c, user, rid):
    row = _lookup(c, user, rid)
    if row["state"] == "pending" and row["actor"] != user["name"]:
        raise HTTPException(403, "Reject this request instead.")
    if row["state"] not in ("pending", "approved") or not _move(
        c, row, row["state"], "cancelled", finished=now()
    ):
        raise HTTPException(409, GONE)
    _log(
        c,
        user["name"],
        "Approval request withdrawn",
        row["tenant"],
        row["site"],
        row["kind"],
        rid,
        requested_by=row["actor"],
    )


# ---------------------------------------------------------------- sending


def _reserved(c, device):
    return run(c, "SELECT 1 FROM reserved_devices WHERE device=:d", d=device).first()


def _push(c, row):
    """Queue an approved port or VLAN change. Waits while the switch is busy: a
    device takes one port request at a time, and advance() comes back to it."""
    import port_config

    t = now()

    def fail(why):
        _move(c, row, "approved", "failed", result=why[:300], finished=t)

    user = _requester(c, row)
    if not user:
        return fail(f"{row['actor']} no longer has administrator access here.")
    try:
        device = port_config._device(c, user, row["device"])
    except HTTPException:
        return fail("The device is no longer in Stratum.")
    if device["site"] != row["site"]:
        return fail("The device moved to another site after the request.")
    if port_config.busy(c, device["id"]) or _reserved(c, device["id"]):
        return None
    payload = _open(row)
    if row["kind"] == "client":
        import quarantine

        why = quarantine.refused(c, user, device, payload)
    elif row["kind"] == "firewall":
        import firewall_config

        why = firewall_config.blocked(c, user, device, True)
    elif row["kind"] == "wireless":
        import wireless_config

        why = wireless_config.refused(c, user, device)
    elif row["kind"] == "unifi":
        import unifi_settings

        why = unifi_settings.blocked(c, user, device, True)
    else:
        why = port_config._blocked(c, user, device, row["kind"] == "switch")
    if why:
        return fail(why)
    if not _move(c, row, "approved", "sent", finished=t):
        return None
    if row["kind"] == "client":
        ref = quarantine.send_approved(c, user, device, payload)
    else:
        ref = port_config.send_approved(c, user, device, payload)
    run(c, "UPDATE change_requests SET ref=:r WHERE id=:i", r=ref, i=row["id"])
    return None


def _schedule(c, row):
    """Schedule an approved rollout or software update as its requester. Every check
    of the day it was asked for runs again: the image, the switches and the start time
    must still be good, or the request fails with the reason and nothing is scheduled."""
    import firmware_rollouts
    import software_updates

    t = now()
    user = _requester(c, row)
    if not user:
        why = f"{row['actor']} no longer has administrator access here."
        _move(c, row, "approved", "failed", result=why, finished=t)
        return
    request = _open(row)["request"]
    try:
        if row["kind"] == "rollout":
            ref = firmware_rollouts.create_approved(c, user, request)
            done = "Scheduled. Follow it under Firmware."
        else:
            ref = software_updates.schedule_approved(c, user, row["device"], request)
            done = "Scheduled. Follow it on the switch's Schedule tab."
    except HTTPException as refused:
        # The checks come before anything is written, so nothing was scheduled.
        why = f"Not scheduled: {refused.detail}"[:300]
        _move(c, row, "approved", "failed", result=why, finished=t)
        return
    _move(c, row, "approved", "done", result=done, finished=t, ref=ref)


def advance(c, device=None):
    """Send approved port changes whose switch was busy, oldest approval first."""
    kinds = ",".join(f"'{k}'" for k in SENT_ON_APPROVAL)
    waiting = (
        run(
            c,
            f"""SELECT * FROM change_requests r WHERE state='approved'
            AND kind IN ({kinds})
            AND expires>:t AND (:d='' OR device=:d)
            AND NOT EXISTS (SELECT 1 FROM port_jobs j WHERE j.device=r.device
             AND j.state IN ('queued','sending'))
            AND NOT EXISTS (SELECT 1 FROM reserved_devices g WHERE g.device=r.device)
            ORDER BY decided,created,batch,position,id LIMIT 5""",
            t=now(),
            d=device or "",
        )
        .mappings()
        .all()
    )
    for row in waiting:
        _push(c, row)


def redeem(c, user, rid, kind, core):
    """Use an approval for the change about to be queued, inside its transaction."""
    row = _lookup(c, user, rid)
    if row["kind"] != kind or row["actor"] != user["name"]:
        raise HTTPException(403, "This approval belongs to another change.")
    if row["state"] != "approved" or row["expires"] <= now():
        raise HTTPException(409, "This change is not approved, or its approval ended.")
    if row["fingerprint"] != _digest(core):
        raise HTTPException(
            409,
            "The switches changed since the approval, so the change would differ from "
            "what was approved. Review it in Wizards and ask again.",
        )
    if not _move(c, row, "approved", "sent", finished=now()):
        raise HTTPException(409, GONE)


def used(c, rid, ref):
    run(c, "UPDATE change_requests SET ref=:r WHERE id=:i", r=ref, i=rid)


def start(user, rid):
    """The requester starts an approved deployment that has a confirmation timer."""
    require_admin(user)
    with db.engine.begin() as c:
        row = _lookup(c, user, rid)
        if row["actor"] != user["name"]:
            raise HTTPException(403, f"Only {row['actor']} can start this change.")
        if row["kind"] not in STARTED or row["state"] != "approved":
            raise HTTPException(409, "This request has nothing to start.")
        payload = _open(row)
    if row["kind"] == "guard":
        import changeguard
        import workflows

        intent = workflows.Intent(**payload["intent"])
        job = changeguard.enqueue(user, intent, approval=rid)
    else:
        import vpc

        job = vpc.stage(user, vpc.Stage(**payload["stage"]), approval=rid)
    return {"kind": row["kind"], "job": job}


def guard_core(plan):
    """What was approved in a ChangeGuard plan, without values every poll changes."""
    return {
        "intent": {k: v for k, v in plan["intent"].items() if k != "approve"},
        "devices": [
            {k: d.get(k) for k in ("id", "serial", "address", "lines", "ports")}
            for d in plan["devices"]
        ],
    }


def ask_guard(c, user, plan):
    site = plan["intent"]["site"]
    core = guard_core(plan)
    return ask(
        c,
        user,
        "guard",
        target=_digest(core),
        device={"id": None, "site": site},
        core=core,
        payload={
            "title": plan["intent"]["kind"].replace("_", " ").capitalize(),
            "intent": core["intent"],
            "devices": [
                {
                    "name": d["name"],
                    "lines": list(d["lines"]),
                }
                for d in plan["devices"]
            ],
            "warnings": [plan["risk"]],
        },
    )


# ---------------------------------------------------------------- console


def console_window(c, tenant, name, device):
    """When this person's approved configure-mode console on a switch ends, or None."""
    return run(
        c,
        """SELECT MAX(expires) FROM change_requests WHERE tenant=:t AND kind='console'
        AND state='approved' AND actor=:a AND device=:d AND expires>:now""",
        t=tenant,
        a=name,
        d=device,
        now=now(),
    ).scalar()


def console_ends(c, user, device, access):
    """How long a console may stay open: None without a limit, 0 when it needs
    approval first. Observe uses a login the switch keeps read-only."""
    if access != "configure" or not required(c, user["tenant"]):
        return None
    return console_window(c, user["tenant"], user["name"], device) or 0


def console_view(c, user, device):
    """What the terminal panel needs to know."""
    if not required(c, user["tenant"]):
        return None
    waiting = run(
        c,
        """SELECT 1 FROM change_requests WHERE tenant=:t AND kind='console' AND
        state='pending' AND target=:g AND expires>:now""",
        t=user["tenant"],
        g=f"{device} {user['name']}",
        now=now(),
    ).first()
    return {
        "until": console_window(c, user["tenant"], user["name"], device),
        "waiting": bool(waiting),
        "hours": HOURS,
    }


def ask_console(user, uid, data):
    require_admin(user)
    with db.engine.begin() as c:
        if not required(c, user["tenant"]):
            raise HTTPException(409, "This organization does not require approvals.")
        row = (
            run(
                c,
                """SELECT id,name,site FROM devices WHERE id=:i AND tenant=:tenant
                AND (:scope='' OR site=:scope)""",
                i=uid,
                **scope(user),
            )
            .mappings()
            .first()
        )
        if not row:
            raise HTTPException(404, "Device not found")
        lines = [x.rstrip() for x in data.lines.splitlines() if x.strip()]
        return ask(
            c,
            user,
            "console",
            target=f"{uid} {user['name']}",
            device=dict(row),
            reason=data.reason,
            payload={
                "title": f"Console for {data.hours} hour{'s' * (data.hours > 1)}",
                "hours": data.hours,
                "devices": [{"name": row["name"], "lines": lines}] if lines else [],
                "warnings": [
                    CONSOLE_WARNING,
                ],
            },
        )


# ---------------------------------------------------------------- the page


def _outcome(c, row, jobs):
    """What became of a change that was sent: (state, sentence, still running)."""
    if row["kind"] == "replace":
        import replacement

        return replacement.outcome(c, row["ref"])
    if row["kind"] in SENT_ON_APPROVAL:
        import port_config

        job = jobs.get(row["ref"])
        if not job:
            return "sent", "", False
        view = port_config._job("", job)
        state = {"done": "done", "failed": "failed"}.get(job["state"], "sent")
        return state, view["message"], state == "sent"
    table, column = (
        ("change_plans", "state")
        if row["kind"] == "guard"
        else ("vpc_changes", "status")
    )
    state = run(c, f"SELECT {column} FROM {table} WHERE id=:i", i=row["ref"]).scalar()
    if state == "confirmed":
        return "done", "Confirmed on the switches.", False
    if state in ("rolled_back", "rejected", "cancelled"):
        return "failed", state.replace("_", " ").capitalize() + ".", False
    return "sent", "Started. Confirm it before its timer ends.", state is not None


def _impact(row, payload):
    """What impact.py is asked about a waiting change, or None when it affects nothing.
    A rollout has one question for each wave, in "several"."""
    kind, uid = row["kind"], row["device"]
    whole = [{"device": uid}]
    if kind == "port" and uid:
        target = [{"device": uid, "port": payload.get("port")}]
        if payload.get("bounce"):
            return {"effect": "bounce", "targets": target}
        job = payload.get("job") or {}
        sides = {"before": job.get("before"), "after": job.get("after")}
        change = {"topic": "port", **sides}
        if not all(sides.values()):
            return None
        return {"effect": "change", "targets": target, "change": change}
    if kind == "switch" and uid and payload.get("switch"):
        item = {k: payload["switch"][k] for k in ("topic", "before", "after")}
        if item["topic"] in ("mirrors", "networks", "tenants"):
            return None  # Their own review says what they affect (fabric.py).
        return {"effect": "change", "targets": whole, "change": item}
    if kind == "firmware" and uid:
        return {"effect": "restart", "targets": whole}
    if kind == "console" and uid:
        return {"effect": "depends", "targets": whole}
    if kind == "rollout":
        waves = (payload.get("request") or {}).get("waves") or []
        return {
            "several": [
                {
                    "title": f"Wave {n}" if n > 1 else "Pilot",
                    "effect": "restart",
                    "targets": [{"device": i} for i in wave],
                }
                for n, wave in enumerate(waves, 1)
            ]
        }
    if kind == "guard":
        intent = payload.get("intent") or {}
        return _wizard(intent.get("kind"), intent.get("members") or {})
    if kind == "vpc":
        setup = (payload.get("stage") or {}).get("setup") or {}
        ends = (("primary", "first"), ("secondary", "second"))
        ports = [
            {"device": setup[d], "port": p}
            for d, own in ends
            if setup.get(d)
            for p in setup.get(own, ())
        ]
        return {"effect": "change", "targets": ports} if ports else None
    return None


def _wizard(kind, members):
    """As workflows.js: chosen ports change, and without any the whole device counts."""
    ports = [{"device": d, "port": p} for d, own in members.items() for p in own]
    if ports:
        effect = "bounce" if kind == "poe" else "change"
        return {"effect": effect, "targets": ports}
    if not members:
        return None
    effect = "restart" if kind in ("restart", "firmware") else "depends"
    return {"effect": effect, "targets": [{"device": d} for d in members]}


def _public(c, user, row, jobs):
    payload = _open(row)
    state, result, active = row["state"], row["result"], False
    if state == "sent":
        state, result, active = _outcome(c, row, jobs)
    elif state == "approved" and row["kind"] in SENT_ON_APPROVAL:
        result, active = "Waiting for an earlier change on this switch.", True
    mine = row["actor"] == user["name"]
    pending = row["state"] == "pending"
    return {
        **{
            k: row[k]
            for k in (
                "id",
                "kind",
                "site",
                "device",
                "device_name",
                "actor",
                "reason",
                "created",
                "expires",
                "decided_by",
                "decided",
                "note",
                "ref",
                "batch",
                "position",
            )
        },
        "label": KINDS[row["kind"]],
        "title": payload.get("title", ""),
        "changes": payload.get("changes", []),
        "devices": payload.get("devices", []),
        "warnings": payload.get("warnings", []),
        "impact": _impact(row, payload),
        "state": state,
        "result": result,
        "active": active,
        # The port after which the switch saves its configuration to startup.
        "saves": bool((payload.get("job") or {}).get("save")),
        "mine": mine,
        "can_approve": pending and not mine,
        "can_cancel": (pending and mine)
        or (row["state"] == "approved" and row["kind"] not in SENT_ON_APPROVAL),
        "can_start": mine and row["state"] == "approved" and row["kind"] in STARTED,
    }


def listing(user):
    require_admin(user)
    with db.engine.begin() as c:
        expire(c, user["tenant"])
        rows = (
            run(
                c,
                """SELECT r.*,d.name AS device_name FROM change_requests r
                LEFT JOIN devices d ON d.id=r.device WHERE r.tenant=:tenant
                AND (:scope='' OR r.site=:scope) ORDER BY
                CASE r.state WHEN 'pending' THEN 0 WHEN 'approved' THEN 1 ELSE 2 END,
                r.created DESC,r.batch,r.position,r.id LIMIT 600""",
                **scope(user),
            )
            .mappings()
            .all()
        )
        jobs = {
            j["id"]: j
            for j in run(
                c,
                """SELECT j.* FROM port_jobs j JOIN change_requests r ON r.ref=j.id
                WHERE r.tenant=:t""",
                t=user["tenant"],
            ).mappings()
        }
        return {
            "now": now(),
            "policy": _policy(c, user),
            "requests": [_public(c, user, r, jobs) for r in rows],
        }


def summary(user):
    """For the sidebar: how many requests wait for this person."""
    require_admin(user)
    with db.engine.connect() as c:
        counts = dict(
            run(
                c,
                """SELECT CASE WHEN actor=:me THEN 'mine' ELSE 'others' END,
                COUNT(DISTINCT COALESCE(batch,id))
                FROM change_requests WHERE tenant=:tenant AND (:scope='' OR site=:scope)
                AND expires>:t AND ((state='pending' AND actor<>:me) OR
                (state='approved' AND actor=:me AND kind IN ('guard','vpc')))
                GROUP BY 1""",
                me=user["name"],
                t=now(),
                **scope(user),
            ).all()
        )
        return {
            "required": required(c, user["tenant"]),
            "waiting": counts.get("others", 0),
            "ready": counts.get("mine", 0),
        }
