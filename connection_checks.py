"""Single-use, collector-scoped identity tests. No inventory rows or scheduled retries.

A test runs where the polls of the site run: on its connector, or on this server. It is
for a device not added yet, or for an enrolled one with the sign-in stored for it."""

import asyncio
import json
import logging
import os
import secrets
from contextlib import nullcontext
from types import SimpleNamespace

from fastapi import HTTPException
from pydantic import SecretStr

import cf_access
import connectors
import db
import platforms
import tenancy
from drivers import ConnectionMonitor

LIFETIME = 22
READ_TIMEOUT = 14
SETUP_LIFETIME = 70  # of a job that also sets the device up (fortigate_setup.py)
WAIT_FOR_WORKER = 7


def lifetime(task):
    if task and task["op"].startswith(("watchguard-", "firewall-", "vpn-", "qnet-")):
        return SETUP_LIFETIME + 20  # several sessions (SECONDS of those modules)
    return SETUP_LIFETIME if task else LIFETIME


def enrolled(user, uid):
    """An enrolled device with its stored sign-in, in the shape of a new one."""
    tenancy.require_admin(user)
    with db.engine.connect() as c:
        row = (
            db.run(
                c,
                """SELECT address,site,platform,secret,parent FROM devices WHERE id=:i
                AND tenant=:tenant AND (:scope='' OR site=:scope)""",
                i=uid,
                tenant=user["tenant"],
                scope=user["scope"],
            )
            .mappings()
            .first()
        )
    if not row:
        raise HTTPException(404, "Device not found")
    # A cloud API or a hosted controller has no address at the site to test.
    if (
        row["parent"]
        or row["platform"] == "meraki"
        or "/" in row["address"]
        or not platforms.REGISTRY[row["platform"]].has(platforms.CHECK)
    ):
        raise HTTPException(409, "This device has no connection of its own to test.")
    username, password = json.loads(db.vault().decrypt(row["secret"].encode()))
    return SimpleNamespace(
        address=row["address"],
        site=row["site"],
        platform=row["platform"],
        username=username,
        password=SecretStr(password),
    )


def authorized_target(c, user, site, address, device=None):
    if not site:
        raise HTTPException(422, "Select a site before testing.")
    if device:
        # The device must still be what it was when the test was asked for.
        pool = db.run(
            c,
            """SELECT collector FROM devices WHERE id=:i AND tenant=:t AND site=:s
            AND address=:ip AND parent IS NULL""",
            i=device,
            t=user["tenant"],
            s=site,
            ip=address,
        ).scalar()
        if pool is None:
            raise HTTPException(409, "The device was changed. Test it again.")
        return pool
    pool = tenancy.enrollment_target(c, user, site, address, create_site=False)
    if db.run(
        c,
        "SELECT 1 FROM devices WHERE collector=:pool AND address=:ip",
        pool=pool,
        ip=address,
    ).first():
        raise HTTPException(409, "Address already registered in this collector pool.")
    return pool


def schedule(user, session, data, device=None, task=None):
    tenancy.require_admin(user)
    address = str(data.address)
    site = data.site.strip()
    uid = secrets.token_hex(20)
    with db.engine.begin() as c:
        pool = authorized_target(c, user, site, address, device)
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
            "device": device,
            "username": data.username,
            "password": data.password.get_secret_value(),
            # A firewall that is read or set up instead (fortigate_setup.run).
            "task": task,
        }
        sealed = db.vault().encrypt(json.dumps(payload).encode()).decode()
        db.run(
            c,
            """INSERT INTO connection_checks(id,actor,collector,expires,request_body,tenant,site)
            VALUES(:id,:a,:pool,:exp,:body,:tenant,:site)""",
            id=uid,
            a=user["name"],
            pool=pool,
            exp=t + lifetime(task),
            body=sealed,
            tenant=user["tenant"],
            site=site,
        )
        tenancy.audit(c, user, "test connection", address, site)
    return uid


OWN = "stratum:"  # the actor of a job nobody is signed in for; no account has a colon


def schedule_own(uid, tenant, site, address, username, password, task):
    """A job Stratum starts by itself for a device it has an account on
    (watchguard_setup.scheduled). Returns its id, or None while another one runs."""
    job = secrets.token_hex(20)
    user = {"name": "Stratum", "tenant": tenant, "scope": "", "role": "admin"}
    with db.engine.begin() as c:
        pool = authorized_target(c, user, site, address, uid)
        t = db.now()
        db.run(c, "DELETE FROM connection_checks WHERE expires<=:t", t=t)
        actor = OWN + uid
        if db.run(c, "SELECT 1 FROM connection_checks WHERE actor=:a", a=actor).first():
            return None
        payload = {
            "tenant": tenant,
            "site": site,
            "address": address,
            "platform": "watchguard",
            "own": True,
            "device": uid,
            "username": username,
            "password": password,
            "task": task,
        }
        db.run(
            c,
            """INSERT INTO connection_checks(id,actor,collector,expires,request_body,tenant,site)
            VALUES(:id,:a,:pool,:exp,:body,:tenant,:site)""",
            id=job,
            a=actor,
            pool=pool,
            exp=t + lifetime(task),
            body=db.vault().encrypt(json.dumps(payload).encode()).decode(),
            tenant=tenant,
            site=site,
        )
    return job


async def run_own(uid, tenant, target, sign_in, task):
    """(whether the job was handed out, its result or None)."""
    job = await asyncio.to_thread(
        schedule_own, uid, tenant, target.site, target.address, *sign_in, task
    )
    if not job:
        return False, None

    def look():
        with db.engine.begin() as c:
            row = db.run(
                c,
                """SELECT request_body IS NULL AS started,result,expires
                FROM connection_checks WHERE id=:i""",
                i=job,
            ).first()
            if not row or row.result or row.expires <= db.now():
                return (
                    bool(not row or row.started),
                    json.loads(row.result if row and row.result else "null"),
                    True,
                )
            # Taken back before anybody took it: then nothing can have changed.
            if (
                db.now() >= row.expires - lifetime(task) + WAIT_FOR_WORKER
                and db.run(
                    c,
                    "DELETE FROM connection_checks WHERE id=:i AND request_body IS NOT NULL",
                    i=job,
                ).rowcount
            ):
                return False, None, True
            return bool(row.started), None, False

    try:
        while True:
            started, result, over = await asyncio.to_thread(look)
            if over:
                return started, result
            await asyncio.sleep(0.5)
    finally:
        await asyncio.to_thread(discard, job)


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
        user = (
            # Sealed with the server's key, so only schedule_own can have written it.
            {"tenant": data["tenant"], "scope": "", "role": "admin", "name": "Stratum"}
            if data.get("own") is True and row["actor"] == OWN + data["device"]
            else check_scope(
                c, row["actor"], data["session"], data["tenant"], data["site"]
            )
        )
        pool = authorized_target(
            c, user, data["site"], data["address"], data.get("device")
        )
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
        if data.get("task"):
            import fortigate_setup

            result = await asyncio.wait_for(
                fortigate_setup.run(
                    data["address"], [data["username"], data["password"]], data["task"]
                ),
                timeout=min(
                    fortigate_setup.seconds(data["task"]), row["expires"] - db.now()
                ),
            )
        else:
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
    result = dict(result, polled_from={"connector": None, "address": None})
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


def read_result(uid, user, session, lasts=LIFETIME):
    with db.engine.connect() as c:
        row = (
            db.run(
                c,
                """SELECT request_body IS NULL AS started,result,expires,tenant,site FROM connection_checks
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
        if not row["started"] and db.now() >= row["expires"] - lasts + WAIT_FOR_WORKER:
            raise HTTPException(504, untaken(c, row["tenant"], row["site"]))
        return None


def untaken(c, tenant, site):
    """Why nobody took the test: the first step, before any device is asked."""
    found = (
        db.run(
            c,
            """SELECT name,last_seen FROM site_connectors WHERE tenant=:t AND site=:s
            AND revoked IS NULL AND certificate IS NOT NULL ORDER BY last_seen DESC""",
            t=tenant,
            s=site,
        )
        .mappings()
        .all()
    )
    if found:
        name, seen = found[0]["name"], found[0]["last_seen"] or 0
        if seen > db.now() - connectors.OFFLINE_SECONDS:
            return (
                f"The Stratum Relay {name} is connected but did not take the test. "
                "It may be busy or updating itself. Try again in a minute."
            )
        return (
            f"The Stratum Relay {name} is offline, so nothing at this site can be "
            "reached. Check that its computer is on and can reach Stratum."
        )
    if db.run(
        c, "SELECT 1 FROM remote_sites WHERE tenant=:t AND site=:s", t=tenant, s=site
    ).first():
        return "This site has no Stratum Relay paired with it yet. See Sites, Stratum Relays."
    return "The polling worker of Stratum Core did not take the test. Check that it is running."


async def run_check(user, session, data, request, device=None, task=None):
    uid = await asyncio.to_thread(schedule, user, session, data, device, task)
    try:
        while True:
            if await request.is_disconnected():
                raise HTTPException(408, "Connection test cancelled.")
            result = await asyncio.to_thread(
                read_result, uid, user, session, lifetime(task)
            )
            if result:
                return result
            await asyncio.sleep(0.25)
    finally:
        await asyncio.to_thread(discard, uid)
