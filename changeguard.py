"""Durable, scoped transitions. Only a separate executor has device write credentials."""

import hashlib
import json
import os
import uuid

from fastapi import HTTPException
from sqlalchemy.exc import IntegrityError

import approvals
import db
import workflows
from db import now, run, vault
from tenancy import log, require_admin, scope

WINDOW = 60
ACTIVE = (
    "queued",
    "preflight",
    "applying",
    "pending",
    "confirming",
    "committing",
    "reverting",
    "verifying",
    "uncertain",
)
FINISHED = ("confirmed", "rolled_back", "rejected", "cancelled")
JOIN = """SELECT p.*,r.deadline,r.verify_after,r.digest,r.evidence,r.reason,r.connector,r.dispatch FROM change_plans p JOIN guard_runs r ON r.plan_id=p.id """


def enabled():
    return os.getenv("STRATUM_CHANGEGUARD") == "1"


def eligibility(c, user, plan):
    if not enabled():
        return "Device writes disabled on this installation."
    if user["role"] != "admin":
        return "Administrator access required."
    if any(not d.get("lines") for d in plan["devices"]):
        return "No supported timed rollback adapter for every target."
    if any(not d.get("serial") for d in plan["devices"]):
        return "A current, unambiguous chassis serial is required for every switch."
    if len(plan["devices"]) > 16:
        return "Limit each deployment to 16 switches."
    if run(
        c,
        "SELECT 1 FROM remote_sites WHERE tenant=:t AND site=:s",
        t=user["tenant"],
        s=plan["intent"]["site"],
    ).first():
        if os.getenv("STRATUM_REMOTE_CHANGEGUARD") != "1":
            return "Remote deployment is disabled. Enable ChangeGuard on the API and Stratum Sensor hub."
        if not (plan.get("delivery") or {}).get("id"):
            return "No active ChangeGuard Stratum Sensor covers all targets. Check site grants, trust files and Stratum Sensor version."
    elif plan.get("delivery"):
        return "Site assignment changed. Review again."
    return ""


def fetch(c, uid, user=None):
    params = scope(user) if user else {}
    clause = " AND tenant=:tenant AND (:scope='' OR site=:scope)" if user else ""
    row = run(c, JOIN + " WHERE p.id=:i" + clause, i=uid, **params).mappings().first()
    if not row:
        raise HTTPException(404, "Change not found")
    return dict(row)


def event(c, row, state, actor):
    log(
        c,
        actor,
        "ChangeGuard " + state,
        row["kind"] + " " + row["id"],
        row["tenant"],
        row["site"],
    )


def transition(
    c,
    row,
    state,
    *,
    deadline=None,
    evidence=None,
    reason="",
    actor="ChangeGuard",
    verify_after=None,
):
    if not run(
        c,
        "UPDATE change_plans SET state=:next WHERE id=:i AND state=:prev",
        i=row["id"],
        prev=row["state"],
        next=state,
    ).rowcount:
        return False
    run(
        c,
        """UPDATE guard_runs SET dispatch=NULL,deadline=COALESCE(:d,deadline),evidence=COALESCE(:e,evidence),
    verify_after=COALESCE(:v,verify_after),reason=:r WHERE plan_id=:i""",
        d=deadline,
        e=vault().encrypt(json.dumps(evidence).encode()).decode() if evidence else None,
        v=verify_after,
        r=reason,
        i=row["id"],
    )
    if state in FINISHED:
        run(
            c,
            "UPDATE devices SET due=0 WHERE id IN (SELECT device FROM guard_locks WHERE plan_id=:i)",
            i=row["id"],
        )
        run(c, "DELETE FROM guard_locks WHERE plan_id=:i", i=row["id"])
    event(c, row, state, actor)
    return True


# A running local worker claims a due rollback check within seconds, even
# behind one other deployment. Past this, no worker is checking: a crashed
# worker, or ChangeGuard turned off (failover pairs always run it off).
LOCAL_RECOVERY_GRACE = 300


def expire(c):
    t = now()
    for overdue in (
        run(
            c,
            JOIN
            + """ WHERE state='reverting' AND verify_after>0 AND (
            (r.connector IS NOT NULL AND verify_after<=:cut)
            OR (r.connector IS NULL AND verify_after<=:local))""",
            cut=t - 45,
            local=t - LOCAL_RECOVERY_GRACE,
        )
        .mappings()
        .all()
    ):
        transition(
            c,
            overdue,
            "uncertain",
            reason="No Stratum Sensor verified recovery. Restore site access and retry verification."
            if overdue["connector"]
            else "No ChangeGuard worker verified recovery. Check the switches, then retry verification.",
        )
    for row in (
        run(
            c,
            JOIN
            + """ WHERE deadline<=:n AND state IN ('queued','preflight','applying','pending','confirming','committing','verifying')""",
            n=t,
        )
        .mappings()
        .all()
    ):
        state = row["state"]
        if state in ("queued", "preflight"):
            transition(
                c,
                row,
                "cancelled",
                reason="Worker or preflight timed out before staging.",
            )
        elif state == "verifying":
            transition(
                c,
                row,
                "uncertain",
                reason="Verification interrupted. Check devices before retrying.",
            )
        else:
            transition(
                c,
                row,
                "reverting",
                reason="Confirmation expired. Waiting for device timers and baseline checks.",
            )


def public(row):
    return {
        **{
            k: row[k]
            for k in (
                "id",
                "state",
                "site",
                "kind",
                "stamp",
                "deadline",
                "reason",
                "actor",
            )
        },
        "server_time": now(),
        "remote": bool(row["connector"]),
        "active": row["state"] in ACTIVE,
    }


def enqueue(user, x, approval=None):
    """approval names the request a second administrator approved (approvals.py): the
    plan is built again and must still be what they approved."""
    require_admin(user)
    if not enabled():
        raise HTTPException(403, "ChangeGuard writes disabled.")
    uid = uuid.uuid4().hex
    try:
        with db.engine.begin() as c:
            if user["scope"] and x.site != user["scope"]:
                raise HTTPException(404, "Site not found")
            run(
                c,
                "UPDATE devices SET site=site WHERE tenant=:t AND site=:s",
                t=user["tenant"],
                s=x.site,
            )
            plan = workflows.preview(c, user, x)
            reason = eligibility(c, user, plan)
            if reason:
                raise HTTPException(409, reason)
            if approval:
                x = x.model_copy(update={"approve": plan["digest"]})
            if plan["digest"] != x.approve:
                raise HTTPException(409, "Plan changed. Validate again.")
            if approval:
                approvals.redeem(c, user, approval, "guard", approvals.guard_core(plan))
            elif approvals.required(c, user["tenant"]):
                return {"asked": approvals.ask_guard(c, user, plan)}
            if (
                plan.get("delivery")
                and run(
                    c,
                    JOIN
                    + """ WHERE p.tenant=:t AND p.site=:s
                AND r.connector IS NOT NULL AND p.state IN ('queued','preflight','applying','pending','confirming','committing','verifying')""",
                    t=user["tenant"],
                    s=x.site,
                ).first()
            ):
                raise HTTPException(
                    409, "Finish the current remote change at this site first."
                )
            run(
                c,
                "INSERT INTO change_plans VALUES(:i,:t,:s,:k,:a,:n,:p,'queued')",
                i=uid,
                t=user["tenant"],
                s=x.site,
                k=x.kind,
                a=user["name"],
                n=now(),
                p=vault().encrypt(json.dumps(plan).encode()).decode(),
            )
            run(
                c,
                "INSERT INTO guard_runs(plan_id,deadline,digest,connector) VALUES(:i,:d,:h,:owner)",
                i=uid,
                d=now() + 30,
                h=x.approve,
                owner=plan.get("delivery", {}).get("id"),
            )
            for device in plan["devices"]:
                if run(
                    c,
                    "SELECT device FROM reserved_devices WHERE device=:i UNION ALL SELECT device FROM console_sessions WHERE device=:i AND expires>:n",
                    i=device["id"],
                    n=now(),
                ).first():
                    raise HTTPException(
                        409, "A target is already reserved or has an open console."
                    )
                run(c, "INSERT INTO guard_locks VALUES(:d,:i)", d=device["id"], i=uid)
            if approval:
                approvals.used(c, approval, uid)
            row = fetch(c, uid)
            event(c, row, "queued", user["name"])
            return public(row)
    except IntegrityError as exc:
        raise HTTPException(
            409, "Duplicate approval or target already reserved. Refresh the poll."
        ) from exc


def status(user, uid, action=None):
    require_admin(user)
    with db.engine.begin() as c:
        if action:
            run(
                c,
                "UPDATE change_plans SET state=state WHERE id=:i AND tenant=:tenant AND (:scope='' OR site=:scope)",
                i=uid,
                **scope(user),
            )
        expire(c)
        row = fetch(c, uid, user)
        if action:
            state = row["state"]
            if (
                action == "confirm"
                and state == "pending"
                and now() + 5 < row["deadline"]
                and enabled()
            ):
                target = "confirming"
            elif action == "rollback" and state in (
                "queued",
                "preflight",
                "applying",
                "pending",
                "confirming",
            ):
                target = (
                    "cancelled" if state in ("queued", "preflight") else "reverting"
                )
            elif action == "verify" and state == "uncertain":
                target = "reverting"
            else:
                raise HTTPException(
                    409, "This action is no longer available. Refresh status."
                )
            if not transition(
                c,
                row,
                target,
                actor=user["name"],
                verify_after=now() if action == "verify" else None,
            ):
                raise HTTPException(409, "Change already advanced.")
            row = fetch(c, uid, user)
        return public(row)


def active(user):
    require_admin(user)
    with db.engine.begin() as c:
        expire(c)
        return [
            public(r)
            for r in run(
                c,
                JOIN
                + """ WHERE tenant=:tenant AND (:scope='' OR site=:scope)
        AND state NOT IN ('confirmed','rolled_back','rejected','cancelled') ORDER BY stamp DESC""",
                **scope(user),
            ).mappings()
        ]


def decode(row):
    plan = json.loads(vault().decrypt(row["plan"].encode()))
    body = {k: plan[k] for k in ("intent", "devices", "risk")}
    if "delivery" in plan:
        body["delivery"] = plan["delivery"]
    digest = hashlib.sha256(
        json.dumps([row["tenant"], row["actor"], body], sort_keys=True).encode()
    ).hexdigest()
    if (
        plan.get("delivery", {}).get("id") != row["connector"]
        or digest != row["digest"]
        or digest != plan["digest"]
        or plan["intent"]["site"] != row["site"]
        or plan["intent"]["kind"] != row["kind"]
    ):
        raise ValueError()
    return plan
