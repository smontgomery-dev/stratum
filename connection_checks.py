"""Single-use, collector-scoped identity tests. No inventory rows or scheduled retries."""

import asyncio
import json
import logging
import os
import secrets
from contextlib import nullcontext

from fastapi import HTTPException

import cf_access
import db
import tenancy
from drivers import ConnectionMonitor

LIFETIME = 22
READ_TIMEOUT = 14
WAIT_FOR_WORKER = 7


def authorized_target(c, user, site, address):
    if not site:
        raise HTTPException(422, "Select a site before testing.")
    pool = tenancy.enrollment_target(c, user, site, address, create_site=False)
    if db.run(
        c,
        "SELECT 1 FROM devices WHERE collector=:pool AND address=:ip",
        pool=pool,
        ip=address,
    ).first():
        raise HTTPException(409, "Address already registered in this collector pool.")
    return pool


def schedule(user, session, data):
    tenancy.require_admin(user)
    address = str(data.address)
    site = data.site.strip()
    uid = secrets.token_hex(20)
    with db.engine.begin() as c:
        pool = authorized_target(c, user, site, address)
        t = db.now()
        db.run(c, "DELETE FROM connection_checks WHERE expires<=:t", t=t)
        if db.run(
            c, "SELECT 1 FROM connection_checks WHERE actor=:actor", actor=user["name"]
        ).first():
            raise HTTPException(
                409, "A connection test is already running for your account."
            )
        if (
            db.run(
                c,
                """SELECT COUNT(*) FROM audit WHERE action='test connection'
                   AND actor=:actor AND stamp>:cut""",
                actor=user["name"],
                cut=t - 60,
            ).scalar_one()
            >= 12
        ):
            raise HTTPException(
                429, "Too many connection tests. Wait a minute before retrying."
            )
        payload = {
            "tenant": user["tenant"],
            "site": site,
            "address": address,
            "platform": data.platform,
            "session": session,
            "username": data.username,
            "password": data.password.get_secret_value(),
        }
        sealed = db.vault().encrypt(json.dumps(payload).encode()).decode()
        db.run(
            c,
            """INSERT INTO connection_checks(id,actor,collector,expires,request_body,tenant,site)
            VALUES(:id,:a,:pool,:exp,:body,:tenant,:site)""",
            id=uid,
            a=user["name"],
            pool=pool,
            exp=t + LIFETIME,
            body=sealed,
            tenant=user["tenant"],
            site=site,
        )
        tenancy.audit(c, user, "test connection", address, site)
    return uid


def claim(connection=None, remote=None):
    pool = remote["collector"] if remote else os.getenv("COLLECTOR", "local")
    t = db.now()
    with nullcontext(connection) if connection is not None else db.engine.begin() as c:
        row = (
            db.run(
                c,
                """SELECT id,actor,expires,request_body FROM connection_checks
            WHERE collector=:pool AND request_body IS NOT NULL AND expires>:t
            AND tenant IS NOT NULL AND (
                (:local=1 AND NOT EXISTS(SELECT 1 FROM remote_sites r WHERE r.tenant=connection_checks.tenant
                     AND r.site=connection_checks.site)) OR
                (:local=0 AND tenant=:tenant AND site=:site))
            ORDER BY expires,id LIMIT 1""",
                local=int(remote is None),
                tenant=remote["tenant"] if remote else "",
                site=remote["site"] if remote else "",
                pool=pool,
                t=t,
            )
            .mappings()
            .first()
        )
        if not row:
            return None
        if not db.run(
            c,
            """UPDATE connection_checks SET request_body=NULL,remote_owner=:owner
                WHERE id=:id AND request_body IS NOT NULL AND expires>:t""",
            id=row["id"],
            owner=remote["id"] if remote else None,
            t=t,
        ).rowcount:
            return None
        return row


def check_scope(c, actor, session, tenant, site=None):
    account = (
        db.run(
            c,
            """SELECT name,role,access_app FROM sessions JOIN users ON owner=name
          WHERE token=:s AND owner=:a AND expires>:t AND disabled IS NULL""",
            s=session,
            a=actor,
            t=db.now(),
        )
        .mappings()
        .first()
    )
    if not account:
        raise HTTPException(401, "Sign in required")
    # A session from a customer's Cloudflare Access address keeps its limits.
    restricted = cf_access.restriction(c, account["access_app"])
    account = dict(account) | ({"app_tenant": restricted} if restricted else {})
    user = tenancy.context(c, account, tenant, site)
    tenancy.require_admin(user)
    return user


def unpack(row, connection=None, remote=None):
    data = json.loads(db.vault().decrypt(row["request_body"].encode(), ttl=LIFETIME))
    with nullcontext(connection) if connection is not None else db.engine.begin() as c:
        user = check_scope(
            c, row["actor"], data["session"], data["tenant"], data["site"]
        )
        pool = authorized_target(c, user, data["site"], data["address"])
        if (
            pool != (remote["collector"] if remote else os.getenv("COLLECTOR", "local"))
            or (
                remote
                and (
                    remote["tenant"] != data["tenant"] or remote["site"] != data["site"]
                )
            )
            or (
                not remote
                and db.run(
                    c,
                    "SELECT 1 FROM remote_sites WHERE tenant=:t AND site=:s",
                    t=data["tenant"],
                    s=data["site"],
                ).first()
            )
            or not db.run(
                c,
                "SELECT id FROM connection_checks WHERE id=:id AND expires>:now",
                id=row["id"],
                now=db.now(),
            ).first()
        ):
            raise PermissionError()
    return data


def complete(uid, result):
    with db.engine.begin() as c:
        db.run(
            c,
            """UPDATE connection_checks SET result=:r WHERE id=:id AND expires>:t""",
            id=uid,
            r=json.dumps(result),
            t=db.now(),
        )


async def once():
    row = await asyncio.to_thread(claim)
    if not row:
        return False
    try:
        data = await asyncio.to_thread(unpack, row)
        monitor = ConnectionMonitor(data["platform"])
        result = await asyncio.wait_for(
            monitor.collect(data["address"], data["username"], data["password"]),
            timeout=min(READ_TIMEOUT, row["expires"] - db.now()),
        )
    except (HTTPException, PermissionError):
        result = {
            "status": "error",
            "reason": "Access or collector scope changed. Review the site and address.",
        }
    except TimeoutError:
        result = {
            "status": "error",
            "reason": "Connection timed out. Check the management path.",
        }
    except Exception:  # noqa: BLE001 - isolate driver errors without disclosing their contents
        result = {
            "status": "error",
            "reason": "Unable to read the switch identity. Check the worker and platform.",
        }
    await asyncio.to_thread(complete, row["id"], result)
    return True


def discard(uid):
    with db.engine.begin() as c:
        db.run(
            c,
            "DELETE FROM connection_checks WHERE id=:id OR expires<=:t",
            id=uid,
            t=db.now(),
        )


async def worker():
    ticks = 0
    while True:
        try:
            if ticks % 60 == 0:
                await asyncio.to_thread(discard, "")
            ticks += 1
            if await once():
                continue
        except Exception:  # noqa: BLE001 - keep the worker alive after transient database failures
            logging.getLogger(__name__).error(
                "Connection test worker unavailable.", extra={"event": "check.failed"}
            )
        await asyncio.sleep(0.5)


def read_result(uid, user, session):
    with db.engine.connect() as c:
        row = (
            db.run(
                c,
                """SELECT request_body IS NULL AS started,result,expires FROM connection_checks
           WHERE id=:id AND actor=:actor""",
                id=uid,
                actor=user["name"],
            )
            .mappings()
            .first()
        )
        if not row or row["expires"] <= db.now():
            raise HTTPException(
                504, "Connection test expired. Check the polling worker."
            )
        if row["result"]:
            current = check_scope(
                c, user["name"], session, user["tenant"], user["scope"]
            )
            if current["scope"] != user["scope"]:
                raise HTTPException(403, "Site access changed.")
            return json.loads(row["result"])
        if (
            not row["started"]
            and db.now() >= row["expires"] - LIFETIME + WAIT_FOR_WORKER
        ):
            raise HTTPException(
                504,
                "No response from the assigned collector. Check that its polling worker is running.",
            )
        return None


async def run_check(user, session, data, request):
    uid = await asyncio.to_thread(schedule, user, session, data)
    try:
        while True:
            if await request.is_disconnected():
                raise HTTPException(408, "Connection test cancelled.")
            result = await asyncio.to_thread(read_result, uid, user, session)
            if result:
                return result
            await asyncio.sleep(0.25)
    finally:
        await asyncio.to_thread(discard, uid)
