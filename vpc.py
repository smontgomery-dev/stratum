"""Scoped vPC plans and durable ChangeGuard transitions. No switch credentials here."""

import asyncio
import hashlib
import json
import logging
import os
import re
import secrets
from contextlib import asynccontextmanager
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

import approvals
import changeguard
import db
from tenancy import audit, log, require_admin, scope

WINDOW = 60
FINISHED = ("confirmed", "rolled_back", "cancelled", "rejected")
PORT = re.compile(r"(?:Eth|Ethernet)([1-9][0-9]?/[1-9][0-9]{0,2})", re.IGNORECASE)


class Setup(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    primary: str = Field(min_length=1, max_length=80)
    secondary: str = Field(min_length=1, max_length=80)
    domain: int = Field(ge=1, le=1000)
    channel: int = Field(ge=1, le=4096)
    first: list[str] = Field(min_length=2, max_length=2)
    second: list[str] = Field(min_length=2, max_length=2)


class Stage(BaseModel):
    model_config = ConfigDict(extra="forbid")
    setup: Setup
    digest: str = Field(pattern="^[0-9a-f]{64}$")
    mode: Literal["rehearsal", "lab"]
    reviewed: Literal[True]


def fingerprint(data):
    return hashlib.sha256(
        json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def delta(peer, other, setup, priority):
    # A reviewed delta only. NX-OS configuration replace requires a FULL file.
    lines = [
        "feature lacp",
        "feature vpc",
        f"vpc domain {setup.domain}",
        f"  role priority {priority}",
        f"  peer-keepalive destination {other['address']} source {peer['address']} vrf management",
    ]
    for interface in peer["interfaces"]:
        lines.extend(
            [
                f"interface {interface}",
                "  switchport",
                "  switchport mode trunk",
                f"  channel-group {setup.channel} mode active",
                "  no shutdown",
            ]
        )
    lines.extend(
        [
            f"interface port-channel{setup.channel}",
            "  switchport",
            "  switchport mode trunk",
            "  spanning-tree port type network",
            "  vpc peer-link",
            "  no shutdown",
        ]
    )
    return lines


def validate(c, user, setup):
    require_admin(user)
    peers: list[dict] = []
    warnings = []
    speeds = set()
    if setup.primary == setup.secondary:
        raise HTTPException(422, "Choose two different peers.")
    for uid, names in [(setup.primary, setup.first), (setup.secondary, setup.second)]:
        row = (
            db.run(
                c,
                """SELECT id,name,address,site,platform,latest,due,collector
                FROM devices WHERE tenant=:tenant AND (:scope='' OR site=:scope) AND id=:uid
                AND NOT EXISTS(SELECT 1 FROM remote_sites r WHERE r.tenant=devices.tenant AND r.site=devices.site)""",
                uid=uid,
                **scope(user),
            )
            .mappings()
            .first()
        )
        if not row or row["platform"] != "nxos":
            raise HTTPException(404, "Nexus peer unavailable.")
        sample = json.loads(row["latest"] or "{}")
        if (
            sample.get("status") != "online"
            or not sample.get("stamp")
            or db.now()
            > min(
                row["due"] or sample["stamp"] + 120,
                sample["stamp"] + max(30, int(os.getenv("INTERVAL", "120"))),
            )
            + 60
        ):
            raise HTTPException(409, "Both peers need fresh, successful polls.")
        if not row["site"] or (peers and row["site"] != peers[0]["site"]):
            raise HTTPException(422, "Select peers in the same site.")
        ports = {p["port"]: p for p in sample.get("ports") or []}
        if any(
            re.fullmatch(rf"(?:Po|port-channel)0*{setup.channel}", name, re.IGNORECASE)
            for name in ports
        ):
            raise HTTPException(409, "The port-channel already exists on a peer.")
        links = []
        readings = []
        for name in names:
            match = PORT.fullmatch(name)
            if not match or name not in ports:
                raise HTTPException(
                    422, "Select two reported physical Ethernet ports on each peer."
                )
            interface = "Ethernet" + match[1]
            port = ports[name]
            if interface in links or str(port.get("state")).lower() not in (
                "notconnect",
                "down",
                "connected",
                "up",
                "disabled",
                "admin-down",
                "notconnected",
            ):
                raise HTTPException(
                    422, "Choose distinct links with known, non-faulted status."
                )
            links.append(interface)
            speed = str(port.get("speed") or "").upper()
            if speed not in ("", "AUTO", "--", "UNKNOWN"):
                speeds.add(speed)
            if (
                str(port["state"]).lower() in ("up", "connected")
                or port.get("description")
                or str(port.get("vlan")) not in ("1", "None", "")
            ):
                warnings.append(
                    f"{row['name']} {interface} may carry traffic. Verify cabling and ownership."
                )
            readings.append(
                [port.get(k) for k in ("state", "speed", "vlan", "description")]
            )
        peers.append(
            {
                **{k: row[k] for k in ("id", "name", "address", "site", "collector")},
                "model": sample.get("model"),
                "release": sample.get("release"),
                "serial": sample.get("serial"),
                "interfaces": links,
                "link_digest": fingerprint(readings),
            }
        )
    a, b = peers
    if a["address"] == b["address"] or (a["serial"] and a["serial"] == b["serial"]):
        raise HTTPException(422, "The peer identities must be distinct.")
    if not a["release"] or a["release"] != b["release"] or len(speeds) > 1:
        raise HTTPException(
            422, "Match the NX-OS release and member speeds on both peers."
        )
    a["lines"] = delta(a, b, setup, 1000)
    b["lines"] = delta(b, a, setup, 2000)
    plan = {
        "tenant": user["tenant"],
        "setup": setup.model_dump(),
        "peers": peers,
        "warnings": warnings,
    }
    digest = fingerprint(plan)
    lab = bool(
        user["platform_admin"]
        and not warnings
        and os.getenv("STRATUM_VPC_LAB_PLAN") == digest
        and all(
            p["serial"]
            and re.search(
                r"(?:N9K|Nexus\s*9|C93\d{3})", p["model"] or "", re.IGNORECASE
            )
            and re.match(r"^10\.3\(", p["release"])
            for p in peers
        )
    )
    return {**plan, "digest": digest, "lab": lab}


def transition(c, row, status, *, deadline=None, left=None, right=None, actor=None):
    """Compare-and-swap so expiry and confirmation never both win."""
    result = db.run(
        c,
        """UPDATE vpc_changes SET status=:s,deadline=:d,left_state=:a,right_state=:b
           WHERE id=:id AND status=:old AND deadline=:previous""",
        s=status,
        d=row["deadline"] if deadline is None else deadline,
        a=left or row["left_state"],
        b=right or row["right_state"],
        id=row["id"],
        old=row["status"],
        previous=row["deadline"],
    )
    if not result.rowcount:
        return False
    if status in FINISHED:
        db.run(c, "DELETE FROM vpc_locks WHERE change_id=:id", id=row["id"])
    log(
        c,
        actor or "ChangeGuard",
        f"vPC {row['mode']} {status}",
        row["id"],
        row["tenant"],
        row["site"],
    )
    return True


def expire(c):
    rows = (
        db.run(
            c,
            """SELECT * FROM vpc_changes WHERE deadline<=:t
        AND status IN ('queued','applying','pending','confirming','committing')""",
            t=db.now(),
        )
        .mappings()
        .all()
    )
    for row in rows:
        if row["mode"] == "rehearsal":
            transition(c, row, "rolled_back", left="Restored", right="Restored")
        elif row["status"] == "queued":
            transition(c, row, "cancelled", left="Unchanged", right="Unchanged")
        else:
            transition(c, row, "reverting", deadline=db.now() + 65)


def sweep():
    with db.engine.begin() as c:
        expire(c)
        changeguard.expire(c)


@asynccontextmanager
async def guard():
    async def loop():
        while True:
            try:
                await asyncio.to_thread(sweep)
            except SQLAlchemyError:
                logging.getLogger(__name__).error(
                    "Stratum ChangeGuard database unavailable. Retrying expiry."
                )
            await asyncio.sleep(1)

    task = asyncio.create_task(loop())
    try:
        yield
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


def public(row):
    return {**dict(row), "plan": json.loads(row["plan"]), "now": db.now()}


def lookup(c, user, uid):
    row = (
        db.run(
            c,
            """SELECT * FROM vpc_changes WHERE id=:uid AND tenant=:tenant
        AND (:scope='' OR site=:scope)""",
            uid=uid,
            **scope(user),
        )
        .mappings()
        .first()
    )
    if not row:
        raise HTTPException(404, "Change unavailable.")
    return row


def stage(user, request, approval=None):
    require_admin(user)
    uid = secrets.token_hex(12)
    try:
        with db.engine.begin() as c:
            # Serialize against relocation and competing reservations on either peer.
            for device in sorted([request.setup.primary, request.setup.secondary]):
                db.run(
                    c,
                    """UPDATE devices SET site=site WHERE id=:device AND tenant=:tenant
                    AND (:scope='' OR site=:scope)""",
                    device=device,
                    **scope(user),
                )
            expire(c)
            if db.run(
                c,
                """SELECT device FROM guard_locks WHERE device IN (:a,:b) UNION ALL SELECT device FROM console_sessions WHERE device IN (:a,:b)
                AND expires>:t""",
                a=request.setup.primary,
                b=request.setup.secondary,
                t=db.now(),
            ).first():
                raise HTTPException(
                    409, "A console or Stratum ChangeGuard deployment is active."
                )
            plan = validate(c, user, request.setup)
            if plan["digest"] != request.digest:
                raise HTTPException(409, "The plan changed. Review both peers again.")
            lab = request.mode == "lab"
            if lab and not plan["lab"]:
                raise HTTPException(403, "Device deployment is disabled for this plan.")
            site = plan["peers"][0]["site"]
            if lab and approval:
                approvals.redeem(c, user, approval, "vpc", plan["digest"])
            elif lab and approvals.required(c, user["tenant"]):
                return {
                    "asked": approvals.ask(
                        c,
                        user,
                        "vpc",
                        target=plan["digest"],
                        device={"id": None, "site": site},
                        core=plan["digest"],
                        payload={
                            "title": f"vPC domain {request.setup.domain}",
                            "stage": request.model_dump(mode="json"),
                            "devices": [
                                {"name": p["name"], "lines": p["lines"]}
                                for p in plan["peers"]
                            ],
                        },
                    )
                }
            t = db.now()
            db.run(
                c,
                """INSERT INTO vpc_changes VALUES
                (:id,:tenant,:site,:actor,:t,:deadline,:mode,:status,:plan,:digest,:domain,:a,:a)""",
                id=uid,
                tenant=user["tenant"],
                site=site,
                actor=user["name"],
                t=t,
                deadline=t + (30 if lab else WINDOW),
                mode=request.mode,
                status="queued" if lab else "pending",
                plan=json.dumps(plan),
                domain=request.setup.domain,
                digest=request.digest,
                a="Queued" if lab else "Simulated",
            )
            for peer in plan["peers"]:
                db.run(c, "INSERT INTO vpc_locks VALUES(:d,:id)", d=peer["id"], id=uid)
            if approval:
                approvals.used(c, approval, uid)
            audit(c, user, "vPC " + request.mode + " staged", uid, site)
            return public(lookup(c, user, uid))
    except IntegrityError:
        raise HTTPException(
            409, "A change already holds this domain or a selected peer."
        ) from None


def decide(user, uid, action):
    require_admin(user)
    with db.engine.begin() as c:
        # Lock before reading the clock. A stale client cannot extend the timer.
        db.run(
            c,
            """UPDATE vpc_changes SET status=status WHERE id=:uid AND tenant=:tenant
                 AND (:scope='' OR site=:scope)""",
            uid=uid,
            **scope(user),
        )
        expire(c)
        row = lookup(c, user, uid)
        if row["actor"] != user["name"] and not user["platform_admin"]:
            raise HTTPException(
                403, "Only the initiating admin or a platform admin can decide."
            )
        lab = row["mode"] == "lab"
        if lab:
            require_admin(user, platform=True)
        if action == "verify":
            if lab and row["status"] == "uncertain":
                transition(c, row, "reverting", deadline=db.now(), actor=user["name"])
            return public(lookup(c, user, uid))
        if row["status"] != "pending" or db.now() >= row["deadline"]:
            return public(row)
        if action == "confirm":
            plan = (
                validate(c, user, Setup(**json.loads(row["plan"])["setup"]))
                if not lab
                else None
            )
            if plan and plan["digest"] != row["digest"]:
                raise HTTPException(
                    409, "Peer data changed. Let this rehearsal expire."
                )
            if lab and (
                db.now() + 5 >= row["deadline"]
                or os.getenv("STRATUM_VPC_LAB_PLAN") != row["digest"]
            ):
                raise HTTPException(
                    409, "Confirmation window closed or lab approval withdrawn."
                )
            if db.now() >= row["deadline"]:
                return public(row)
            transition(
                c,
                row,
                "confirming" if lab else "confirmed",
                actor=user["name"],
                left=None if lab else "Rehearsed",
                right=None if lab else "Rehearsed",
            )
        elif lab:
            transition(c, row, "reverting", deadline=db.now() + 65, actor=user["name"])
        else:
            transition(
                c,
                row,
                "rolled_back",
                left="Restored",
                right="Restored",
                actor=user["name"],
            )
        return public(lookup(c, user, uid))
