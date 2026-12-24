"""Approved UniFi restart and PoE power-cycle plans, run through the console's API.

These plans run two actions: the Network API's documented ``RESTART`` device action and
``POWER_CYCLE`` port action. A controller read with a user name takes the same two through
its own API (unifi_config.action). Both are single calls that need no configuration
rollback. Ports, networks and Wi-Fi are changed with port_config.py and unifi_settings.py.

A run needs all of: device writes on for the installation (STRATUM_CHANGEGUARD=1,
the same switch as ChangeGuard), an administrator, an approved (rehearsed) plan
from the last 24 hours, and targets that are UniFi switches or gateways read
through a console. Each target becomes one queued action. The central worker
sends the ones whose console it polls; a site connector sends the ones at its
site, as a separate job kind that older connectors never claim. The console's
API key never leaves the vault except inside that job, as for polls.
"""

import asyncio
import json
import logging
import re
import secrets
import uuid

from fastapi import HTTPException

import changeguard
import db
from db import now, run, vault
from drivers import run_unifi_action
from tenancy import log, require_admin

KINDS = ("restart", "poe")
MAX_AGE = 24 * 3600
LEASE = 45
FINISHED = ("done", "failed")


def eligibility(user, plan):
    """None when the plan is not a UniFi action; "" when it can run; else why not."""
    intent = plan.get("intent") or {}
    devices = plan.get("devices") or []
    if intent.get("kind") not in KINDS or not devices:
        return None
    if any(d.get("platform") != "unifi-device" for d in devices):
        return None
    if not changeguard.enabled():
        return "Device writes are off on this installation (STRATUM_CHANGEGUARD=1 turns them on)."
    if user["role"] != "admin":
        return "Administrator access required."
    return ""


def start(user, plan_id):
    require_admin(user)
    if not changeguard.enabled():
        raise HTTPException(409, "Device writes disabled on this installation.")
    with db.engine.begin() as c:
        row = (
            run(
                c,
                """SELECT * FROM change_plans WHERE id=:id AND tenant=:t AND (:scope='' OR site=:scope)""",
                id=plan_id,
                t=user["tenant"],
                scope=user["scope"],
            )
            .mappings()
            .first()
        )
        if not row:
            raise HTTPException(404, "Unknown plan")
        if row["kind"] not in KINDS:
            raise HTTPException(
                409, "Only UniFi restart and PoE power-cycle plans run through the API."
            )
        if row["state"] != "rehearsed":
            raise HTTPException(409, "This plan already ran or was not approved.")
        if now() - row["stamp"] > MAX_AGE:
            raise HTTPException(409, "Approval expired. Review the plan again.")
        plan = json.loads(vault().decrypt(row["plan"].encode()))
        actions = []
        for target in plan["devices"]:
            device = (
                run(
                    c,
                    """SELECT d.id,d.name,d.member,d.parent,d.platform,p.platform AS console_platform
                    FROM devices d JOIN devices p ON p.id=d.parent
                    WHERE d.id=:id AND d.tenant=:t AND d.site=:s""",
                    id=target["id"],
                    t=user["tenant"],
                    s=row["site"],
                )
                .mappings()
                .first()
            )
            if (
                not device
                or device["platform"] != "unifi-device"
                or device["console_platform"] != "unifi"
                or not device["member"]
            ):
                raise HTTPException(
                    409, "Every target must be a UniFi device read through its console."
                )
            ports: list[int | None] = [None]
            if row["kind"] == "poe":
                ports = []
                for name in target.get("ports") or []:
                    found = re.fullmatch(r"Port (\d{1,3})", str(name))
                    if not found:
                        raise HTTPException(409, "Unknown UniFi port in the plan.")
                    ports.append(int(found.group(1)))
                if not ports:
                    raise HTTPException(409, "Choose PoE ports.")
            for port in ports:
                actions.append((device, port))
        if not actions or len(actions) > 48:
            raise HTTPException(409, "Limit each run to 48 UniFi actions.")
        updated = run(
            c,
            "UPDATE change_plans SET state='applying' WHERE id=:id AND state='rehearsed'",
            id=plan_id,
        ).rowcount
        if updated != 1:
            raise HTTPException(409, "This plan already ran.")
        for device, port in actions:
            run(
                c,
                """INSERT INTO unifi_actions(id,tenant,site,plan,console,device,name,kind,port,state,actor,stamp)
                VALUES(:id,:t,:s,:p,:console,:d,:n,:k,:port,'queued',:a,:now)""",
                id=uuid.uuid4().hex,
                t=user["tenant"],
                s=row["site"],
                p=plan_id,
                console=device["parent"],
                d=device["member"],
                n=device["name"],
                k=row["kind"],
                port=port,
                a=user["name"],
                now=now(),
            )
        log(
            c,
            user["name"],
            "UniFi " + row["kind"] + " started",
            plan_id,
            user["tenant"],
            row["site"],
        )
    return status(user, plan_id)


def status(user, plan_id):
    with db.engine.connect() as c:
        plan = (
            run(
                c,
                "SELECT id,kind,state,site FROM change_plans WHERE id=:id AND tenant=:t AND (:scope='' OR site=:scope)",
                id=plan_id,
                t=user["tenant"],
                scope=user["scope"],
            )
            .mappings()
            .first()
        )
        if not plan:
            raise HTTPException(404, "Unknown plan")
        rows = run(
            c,
            "SELECT name,kind,port,state,reason FROM unifi_actions WHERE plan=:p ORDER BY name,port",
            p=plan_id,
        ).mappings()
        return {
            **dict(plan),
            "actions": [
                {
                    "name": r["name"],
                    "kind": r["kind"],
                    "port": f"Port {r['port']}" if r["port"] else None,
                    "state": r["state"],
                    "reason": r["reason"],
                }
                for r in rows
            ],
        }


def _job(c, row):
    console = (
        run(c, "SELECT address,secret FROM devices WHERE id=:id", id=row["console"])
        .mappings()
        .first()
    )
    if not console:
        return None
    username, password = json.loads(vault().decrypt(console["secret"].encode()))
    return {
        "id": row["lease"],
        "address": console["address"],
        "username": username,
        "password": password,
        "device": row["device"],
        "kind": row["kind"],
        "port": row["port"],
    }


def _claim(c, extra, **params):
    lease = secrets.token_hex(24)
    row = (
        run(
            c,
            f"""UPDATE unifi_actions SET state='sending',lease=:lease,until_at=:until,remote_owner=:owner
            WHERE id=(SELECT a.id FROM unifi_actions a JOIN devices d ON d.id=a.console
                WHERE a.state='queued' AND a.until_at<=:now {extra} ORDER BY a.stamp,a.id LIMIT 1)
            AND state='queued'
            RETURNING id,console,device,kind,port,lease""",
            lease=lease,
            until=now() + LEASE,
            now=now(),
            **params,
        )
        .mappings()
        .first()
    )
    return _job(c, row) if row else None


def claim_local(c):
    """An action whose console the central worker polls (no site connector)."""
    return _claim(
        c,
        # A hosted controller is reached over the internet, wherever its site is.
        """AND (d.address LIKE '%/%' OR NOT EXISTS
        (SELECT 1 FROM remote_sites r WHERE r.tenant=a.tenant AND r.site=a.site))""",
        owner=None,
    )


def claim_remote(c, remote):
    """An action at the connector's site. Older connectors send no slot and get none."""
    return _claim(
        c,
        "AND a.tenant=:t AND a.site=:s AND d.collector=:pool AND d.address NOT LIKE '%/%'",
        owner=remote["id"],
        t=remote["tenant"],
        s=remote["site"],
        pool=remote["collector"],
    )


def finish(c, lease, ok, reason, owner=None):
    if not isinstance(lease, str) or len(lease) > 64:
        raise ValueError()
    row = (
        run(
            c,
            """UPDATE unifi_actions SET state=:state,reason=:reason,finished=:now,lease=NULL
            WHERE lease=:lease AND state='sending' AND (CAST(:owner AS TEXT) IS NULL OR remote_owner=:owner)
            RETURNING plan,tenant,site,actor,name,kind""",
            state="done" if ok else "failed",
            reason=None
            if ok
            else str(reason or "The console did not accept the action.")[:200],
            now=now(),
            lease=lease,
            owner=owner,
        )
        .mappings()
        .first()
    )
    if not row:
        return
    log(
        c,
        row["actor"],
        f"UniFi {row['kind']} {'done' if ok else 'failed'}",
        row["name"],
        row["tenant"],
        row["site"],
    )
    left = (
        run(
            c,
            "SELECT state FROM unifi_actions WHERE plan=:p",
            p=row["plan"],
        )
        .scalars()
        .all()
    )
    if all(s in FINISHED for s in left):
        run(
            c,
            "UPDATE change_plans SET state=:s WHERE id=:p AND state='applying'",
            s="confirmed" if all(s == "done" for s in left) else "failed",
            p=row["plan"],
        )


def accept_remote(c, remote, report):
    result = report.get("result") if isinstance(report, dict) else None
    if not isinstance(result, dict) or not isinstance(result.get("ok"), bool):
        raise ValueError()  # noqa: TRY004 - the hub treats ValueError as a rejected report
    reason = result.get("reason")
    if reason is not None and (not isinstance(reason, str) or len(reason) > 200):
        raise ValueError()
    finish(c, report.get("id"), result["ok"], reason, owner=remote["id"])


def expire(c):
    """A lease that lapsed without an answer is failed, never resent: a restart or
    power-cycle may already have happened."""
    for row in run(
        c,
        "SELECT lease FROM unifi_actions WHERE state='sending' AND until_at<:now",
        now=now() - 15,
    ).scalars():
        run(c, "UPDATE unifi_actions SET remote_owner=NULL WHERE lease=:l", l=row)
        finish(
            c,
            row,
            False,
            "No answer from the collector. Check the device before trying again.",
        )


async def perform(job, transport=None):
    return await run_unifi_action(job, transport)


async def once(transport=None):
    def claim():
        with db.engine.begin() as c:
            expire(c)
            return claim_local(c)

    job = await asyncio.to_thread(claim)
    if not job:
        return False
    result = await perform(job, transport)

    def done():
        with db.engine.begin() as c:
            finish(c, job["id"], result["ok"], result["reason"])

    await asyncio.to_thread(done)
    return True


async def worker():
    while True:
        try:
            if await once():
                continue
        except Exception:  # noqa: BLE001 - keep the worker alive
            logging.getLogger(__name__).error(
                "UniFi action worker unavailable.",
                extra={"event": "unifi.action.failed"},
            )
        await asyncio.sleep(2)
