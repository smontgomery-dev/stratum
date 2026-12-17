"""Interactive SSH gateway. No device addresses, passwords or host keys from browsers."""

import asyncio
import hashlib
import json
import os
import secrets
from pathlib import Path
from urllib.parse import urlsplit

import asyncssh
from fastapi import HTTPException, WebSocketDisconnect

import db
import security
import tenancy
from drivers import permitted, ssh_connect


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def device(c, user, uid):
    row = (
        db.run(
            c,
            """SELECT id,name,address,platform,site,collector,due,latest,
        EXISTS(SELECT 1 FROM remote_sites r WHERE r.tenant=devices.tenant AND r.site=devices.site) AS remote FROM devices
        WHERE id=:id AND tenant=:tenant AND (:scope='' OR site=:scope) AND platform NOT IN ('aos8','c9800','unifi')""",
            id=uid,
            **tenancy.scope(user),
        )
        .mappings()
        .first()
    )
    if not row:
        raise HTTPException(404, "Switch unavailable.")
    return row


def grant(user, row):
    path = os.getenv("STRATUM_CONSOLE_GRANTS")
    if (
        not path
        or row["remote"]
        or user["role"] != "admin"
        or row["collector"] != os.getenv("COLLECTOR", "local")
    ):
        return None
    try:
        if not permitted(row["address"]):
            return None
        entries = json.loads(Path(path).read_text(encoding="utf-8"))
        for item in entries:
            if (
                item["tenant"] == user["tenant"]
                and item["actor"] == user["name"]
                and item["device"] == row["id"]
                and item["address"] == row["address"]
                and item["site"] == row["site"]
                and isinstance(item["expires"], int)
                and item["expires"] > db.now()
                and item["access"] in ("observe", "configure")
                and item["username"]
                and item["password"]
                and Path(item["known_hosts"]).is_file()
            ):
                return item
    except (KeyError, TypeError, ValueError, OSError):
        return None
    return None


def issue(user, uid, cookie, purpose):
    tenancy.require_admin(user)
    key = secrets.token_urlsafe(32)
    with db.engine.begin() as c:
        db.run(
            c,
            """UPDATE devices SET site=site WHERE id=:id AND tenant=:tenant
                  AND (:scope='' OR site=:scope)""",
            id=uid,
            **tenancy.scope(user),
        )
        row = device(c, user, uid)
        entry = grant(user, row)
        if not entry or entry["access"] != purpose:
            raise HTTPException(
                403,
                "No matching console grant. Check the administrator's access policy.",
            )
        db.run(c, "DELETE FROM console_sessions WHERE expires<=:now", now=db.now())
        if db.run(
            c,
            """SELECT device FROM reserved_devices WHERE device=:id
                  UNION ALL SELECT device FROM console_sessions WHERE device=:id""",
            id=uid,
        ).first():
            raise HTTPException(409, "Switch reserved by an active change or console.")
        db.run(
            c,
            """INSERT INTO console_sessions
            (device,ticket,session_hash,tenant,site,actor,grant_hash,expires)
            VALUES(:d,:k,:s,:tenant,:site,:a,:g,:t)""",
            d=uid,
            k=digest(key),
            s=digest(cookie),
            tenant=user["tenant"],
            site=row["site"],
            a=user["name"],
            g=digest(json.dumps(entry, sort_keys=True)),
            t=db.now() + 30,
        )
        tenancy.audit(c, user, "console requested " + purpose, uid, row["site"])
    return {"ticket": key}


def authorize(uid, key, cookie, opening=False):
    with db.engine.begin() as c:
        t = db.now()
        row = (
            db.run(
                c,
                """SELECT g.*,u.role,u.name FROM console_sessions g
          JOIN sessions s ON s.token=g.session_hash AND s.owner=g.actor
          JOIN users u ON u.name=s.owner WHERE g.device=:id AND g.ticket=:k AND g.session_hash=:s
          AND s.expires>:t AND g.expires>:t AND g.connected=:active""",
                id=uid,
                k=key,
                s=digest(cookie),
                t=t,
                active=int(not opening),
            )
            .mappings()
            .first()
        )
        if not row:
            raise PermissionError()
        user = tenancy.context(c, row, row["tenant"])
        target = device(c, user, uid)
        entry = grant(user, target)
        if (
            not entry
            or target["site"] != row["site"]
            or digest(json.dumps(entry, sort_keys=True)) != row["grant_hash"]
            or db.run(
                c, "SELECT device FROM reserved_devices WHERE device=:id", id=uid
            ).first()
        ):
            raise PermissionError()
        if not db.run(
            c,
            """UPDATE console_sessions SET connected=1,expires=:new
            WHERE ticket=:k AND connected=:active AND expires>:now""",
            new=min(t + 35, entry["expires"]),
            k=key,
            active=int(not opening),
            now=t,
        ).rowcount:
            raise PermissionError()
        if opening:
            tenancy.audit(
                c, user, "console opened " + entry["access"], uid, row["site"]
            )
        return entry


def release(uid, key):
    with db.engine.begin() as c:
        row = (
            db.run(
                c,
                """DELETE FROM console_sessions WHERE device=:d AND ticket=:k AND connected=1
                  RETURNING actor,tenant,site""",
                d=uid,
                k=key,
            )
            .mappings()
            .first()
        )
        if row:
            tenancy.log(
                c, row["actor"], "console closed", uid, row["tenant"], row["site"]
            )


def trusted_origin(ws):
    origin = ws.headers.get("origin", "")
    expected = os.getenv("STRATUM_CONSOLE_ORIGIN", "") or security.public_origin()
    if expected:
        return expected.startswith("https://") and origin == expected
    host = ws.headers.get("host", "")
    secure = ws.url.scheme == "wss" or security.forwarded_https(ws)
    if secure and host and origin == "https://" + host:
        return True
    return (
        os.getenv("LOCAL_HTTP") == "1"
        and origin == "http://" + host
        and urlsplit(origin).hostname in ("127.0.0.1", "localhost", "::1")
    )


async def pump(ws, proc, uid, key, cookie):
    loop = asyncio.get_running_loop()
    last = loop.time()

    async def input_stream():
        nonlocal last
        while True:
            message = await ws.receive_json()
            if message.get("resize"):
                cols, rows = message["resize"]
                proc.change_terminal_size(
                    max(20, min(300, int(cols))), max(4, min(100, int(rows)))
                )
                continue
            data = message["data"]
            if not isinstance(data, str) or len(data) > 8192:
                raise ValueError()
            if loop.time() - last >= 300:
                raise PermissionError()
            await asyncio.to_thread(authorize, uid, key, cookie)
            proc.stdin.write(data)
            await proc.stdin.drain()
            last = loop.time()

    async def output_stream():
        while True:
            block = await proc.stdout.read(8192)
            if not block:
                return
            await ws.send_json({"data": block})

    async def watchdog():
        while True:
            await asyncio.sleep(5)
            if loop.time() - last >= 300:
                return
            await asyncio.to_thread(authorize, uid, key, cookie)

    tasks = [asyncio.create_task(f()) for f in (input_stream, output_stream, watchdog)]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED, timeout=1800)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def terminal(ws, uid):
    if not trusted_origin(ws) or not ws.cookies.get("session"):
        await ws.close(code=1008)
        return
    await ws.accept()
    cookie = ws.cookies["session"]
    claimed = False
    key = ""
    try:
        msg = await asyncio.wait_for(ws.receive_json(), 5)
        if not isinstance(msg["ticket"], str) or len(msg["ticket"]) != 43:
            raise PermissionError()
        key = digest(msg["ticket"])
        entry = await asyncio.to_thread(authorize, uid, key, cookie, True)
        claimed = True
        async with (
            ssh_connect(
                entry["address"],
                port=22,
                username=entry["username"],
                password=entry["password"],
                known_hosts=entry["known_hosts"],
                config=None,
                agent_path=None,
                client_keys=None,
                preferred_auth="password",
                connect_timeout=8,
                login_timeout=8,
            ) as session,
            session.create_process(
                term_type="xterm-256color",
                term_size=(100, 28),
                stderr=asyncssh.STDOUT,
                encoding="utf-8",
                errors="replace",
            ) as proc,
        ):
            await asyncio.to_thread(authorize, uid, key, cookie)
            await ws.send_json({"ready": True})
            await pump(ws, proc, uid, key, cookie)
    except (
        WebSocketDisconnect,
        PermissionError,
        HTTPException,
        asyncssh.Error,
        OSError,
        ValueError,
        KeyError,
        AttributeError,
        TypeError,
        RuntimeError,
    ):
        # Never include terminal contents, passwords or vendor exceptions.
        pass
    finally:
        if claimed:
            await asyncio.to_thread(release, uid, key)
        try:
            await ws.close()
        except (RuntimeError, WebSocketDisconnect, OSError):
            pass
