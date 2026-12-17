"""Hub-side ChangeGuard dispatch. No device credentials or interactive channels."""

import hashlib
import json
import os
import re
import secrets

import changeguard as guard
import connectors
import guard_worker
from db import run, vault
from drivers import permitted


def enabled():
    return guard.enabled() and os.getenv("STRATUM_REMOTE_CHANGEGUARD") == "1"


def delivery(c, tenant, site, devices):
    """Bind the approval digest to the selected connector. Never reassign writes."""
    mode = run(
        c,
        "SELECT failover FROM remote_sites WHERE tenant=:t AND site=:s",
        t=tenant,
        s=site,
    ).scalar()
    leader = (
        connectors.active(c, tenant, site, guard.now()) if mode == "standby" else None
    )
    for row in run(
        c,
        """SELECT id,name,guard_targets FROM site_connectors WHERE tenant=:t AND site=:s
        AND revoked IS NULL AND session_id IS NOT NULL AND last_seen>:cut AND guard_targets IS NOT NULL
        ORDER BY priority,expires,id""",
        t=tenant,
        s=site,
        cut=guard.now() - connectors.OFFLINE_SECONDS,
    ):
        if leader and row.id != leader:
            continue
        if {d["id"] for d in devices} <= set(json.loads(row.guard_targets)):
            return {"id": row.id, "name": row.name}
    return {"id": None, "name": None}


def heartbeat(c, remote, message, info):
    targets = message.get("guard_targets")
    if not (
        enabled()
        and info
        and info.mode != "trial"
        and "guard" in message
        and not message.get("hold")
    ):
        targets = None
    if targets is not None and not (
        isinstance(targets, list)
        and len(targets) <= 512
        and all(
            isinstance(i, str) and re.fullmatch("[a-zA-Z0-9_-]{1,64}", i)
            for i in targets
        )
    ):
        raise ValueError()
    recovery = message.get("guard_recovery", [])
    if (
        not isinstance(recovery, list)
        or len(recovery) > 512
        or not all(isinstance(i, str) and len(i) <= 64 for i in recovery)
    ):
        raise ValueError()
    encoded = json.dumps(targets) if targets else None
    if "guard_targets" not in remote or remote["guard_targets"] != encoded:
        run(
            c,
            "UPDATE site_connectors SET guard_targets=:t WHERE id=:i",
            i=remote["id"],
            t=encoded,
        )
    if not targets and "guard" not in message:
        return False
    guard.expire(c)
    return bool(
        run(
            c,
            """SELECT 1 FROM change_plans p JOIN guard_runs r ON p.id=r.plan_id
        WHERE p.tenant=:t AND p.site=:s AND r.connector IS NOT NULL
        AND state NOT IN ('confirmed','rolled_back','rejected','cancelled','uncertain')""",
            t=remote["tenant"],
            s=remote["site"],
        ).first()
    )


def evidence(row):
    return (
        json.loads(vault().decrypt(row["evidence"].encode())) if row["evidence"] else {}
    )


def ack(c, remote, report):
    token = report.get("id")
    if not isinstance(token, str) or not re.fullmatch("[a-f0-9]{64}", token):
        raise ValueError()
    row = (
        run(
            c,
            guard.JOIN
            + """ WHERE p.tenant=:t AND p.site=:s AND r.dispatch=:ticket
        AND r.deadline>:n AND p.state IN ('preflight','applying','committing','verifying')""",
            t=remote["tenant"],
            s=remote["site"],
            ticket=receipt(remote, token),
            n=guard.now(),
        )
        .mappings()
        .first()
    )
    if not row:
        return
    state = row["state"]
    if report.get("ok") is not True:
        target, reason = {
            "preflight": (
                "rejected",
                "Site preflight failed. Check time, grants, device trust and rollback support.",
            ),
            "applying": (
                "reverting",
                "Site could not verify staging. Waiting for rollback.",
            ),
            "committing": (
                "reverting",
                "Confirmation incomplete. Check every switch for partial changes.",
            ),
            "verifying": (
                "uncertain",
                "Site could not verify the baseline. Check recovery access.",
            ),
        }[state]
        guard.transition(c, row, target, reason=reason)
        return
    if state in ("committing", "verifying"):
        guard.transition(
            c, row, "confirmed" if state == "committing" else "rolled_back"
        )
        return
    hashes = report["hashes"]
    ids = {d["id"] for d in guard.decode(row)["devices"]}
    if (
        not isinstance(hashes, dict)
        or set(hashes) != ids
        or not all(
            isinstance(v, str) and re.fullmatch("[0-9a-f]{64}", v)
            for v in hashes.values()
        )
    ):
        raise ValueError()
    if state == "preflight":
        t = guard.now()
        guard.transition(
            c,
            row,
            "applying",
            deadline=t + guard.WINDOW,
            verify_after=t + 90,
            evidence={i: {"before": h} for i, h in hashes.items()},
        )
    else:
        saved = evidence(row)
        for i, h in hashes.items():
            if saved[i]["before"] == h:
                raise ValueError()
            saved[i]["after"] = h
        guard.transition(c, row, "pending", evidence=saved)


def receipt(remote, token):
    return hashlib.sha256(
        (remote["id"] + ":" + remote["session"] + ":" + token).encode()
    ).hexdigest()


def dispatch(c, remote, message, info):
    report = message.get("guard", "busy")
    if report == "busy":
        return None
    if report is not None:
        ack(c, remote, report)
    if (
        not info
        or info.mode == "trial"
        or not (message.get("guard_targets") or message.get("guard_recovery"))
        or message.get("hold")
        or remote["role"] == "standby"
    ):
        return None
    t = guard.now()
    rows = (
        run(
            c,
            guard.JOIN
            + """ WHERE p.tenant=:t AND p.site=:s AND r.connector IS NOT NULL
        AND r.dispatch IS NULL AND ((r.connector=:i AND state IN ('queued','applying','confirming') AND deadline>:n)
        OR (state='reverting' AND verify_after<=:n))
        ORDER BY CASE state WHEN 'confirming' THEN 0 WHEN 'applying' THEN 1 WHEN 'reverting' THEN 2 ELSE 3 END,stamp""",
            t=remote["tenant"],
            s=remote["site"],
            i=remote["id"],
            n=t,
        )
        .mappings()
        .all()
    )
    for item in rows:
        row = dict(item)
        plan = guard.decode(row)
        recovering = row["state"] == "reverting"
        if not recovering and not enabled():
            continue
        devices = plan["devices"]
        if not all(
            d["id"]
            in (
                message.get("guard_recovery", message.get("guard_targets", []))
                if recovering or row["state"] == "confirming"
                else message.get("guard_targets", [])
            )
            and all(
                permitted(d["address"], net)
                for net in (remote["networks"], remote["parent"])
            )
            and permitted(d["address"])
            for d in devices
        ):
            continue
        if row["state"] != "applying":
            state = {
                "queued": "preflight",
                "confirming": "committing",
                "reverting": "verifying",
            }[row["state"]]
            if not guard.transition(
                c,
                row,
                state,
                deadline=row["deadline"] if state == "committing" else t + 30,
            ):
                continue
            row = guard.fetch(c, row["id"])
        if not recovering:
            try:
                guard_worker.current(c, row, plan, remote)
                if row["deadline"] <= t + 5:
                    raise ValueError()
            except Exception:  # noqa: BLE001 - never send authorization details
                guard.transition(
                    c,
                    row,
                    "rejected" if row["state"] == "preflight" else "reverting",
                    reason="Remote authorization, deadline or current device state changed.",
                )
                continue
        ticket = secrets.token_hex(32)
        if not run(
            c,
            """UPDATE guard_runs SET dispatch=:ticket WHERE plan_id=:i AND dispatch IS NULL
                AND EXISTS (SELECT 1 FROM change_plans WHERE id=:i AND state=:s)""",
            i=row["id"],
            s=row["state"],
            ticket=receipt(remote, ticket),
        ).rowcount:
            continue
        return {
            "id": ticket,
            "issued": t,
            "run": {
                k: row[k]
                for k in (
                    "id",
                    "tenant",
                    "actor",
                    "site",
                    "state",
                    "kind",
                    "deadline",
                    "digest",
                )
            },
            "fields": plan["intent"]["fields"],
            "devices": [
                {
                    k: d[k]
                    for k in (
                        "id",
                        "name",
                        "serial",
                        "model",
                        "release",
                        "platform",
                        "address",
                        "ports",
                    )
                }
                for d in devices
            ],
            "compiled": hashlib.sha256(
                json.dumps([d["lines"] for d in devices]).encode()
            ).hexdigest(),
            "evidence": evidence(row),
        }
    return None


def renew(c, remote, message):
    ticket = message.get("guard_ticket")
    if not isinstance(ticket, str) or not enabled() or remote["role"] == "standby":
        return False
    return bool(
        run(
            c,
            guard.JOIN
            + """ WHERE r.dispatch=:d AND p.tenant=:t AND p.site=:s
        AND deadline>:n AND state IN ('preflight','applying','committing')""",
            d=receipt(remote, ticket),
            t=remote["tenant"],
            s=remote["site"],
            n=guard.now(),
        ).first()
    )
