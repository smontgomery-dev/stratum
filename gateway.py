"""Interactive SSH gateway. No device addresses, passwords or host keys from browsers."""

import asyncio
import hashlib
import json
import os
import secrets
from pathlib import Path
from urllib.parse import urlsplit

import asyncssh
from cryptography.fernet import InvalidToken
from fastapi import HTTPException, WebSocketDisconnect

import config_save
import console_relay
import db
import drivers
import events
import security
import tenancy
from drivers import account, permitted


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


# Console access an administrator set up on the device page (migration 045) never
# expires on its own. Remove it on the device page or with STRATUM_CONSOLE=off.
FOREVER = 4102444800


def remote(row):
    """Polled by a site connector: the connector runs SSH (console_relay.py)."""
    return bool(row["remote"])


def unavailable(row):
    """Why the gateway cannot open this device, in fixed text, or None."""
    if os.getenv("STRATUM_CONSOLE", "on") == "off":
        return "The remote console is turned off on this server."
    if not remote(row) and row["collector"] != os.getenv("COLLECTOR", "local"):
        return "This switch is polled by another Stratum server."
    if not permitted(row["address"]):
        return "The switch address is outside this server's management networks."
    return None


def file_grant(user, row):
    """An operator grant from STRATUM_CONSOLE_GRANTS (docs/routing.md)."""
    path = os.getenv("STRATUM_CONSOLE_GRANTS")
    if not path or remote(row):
        return None
    try:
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


CONSOLE_OFF = (
    "Configure-mode console is off. A platform administrator can turn it on under "
    "Settings, Device writes, or set up Observe with a read-only SSH login."
)
OBSERVE_LOGIN = (
    "Observe needs its own read-only SSH login (for example privilege 1), "
    "not the monitoring login."
)


def blocked(c, access, own_login):
    """Why stored console access cannot be used now, or None.

    The console is an interactive shell: Stratum cannot stop typed commands, so
    what the login may do on the switch is what the console may do. Configure
    follows Settings, Device writes (like every other write); Observe must use a
    login the switch itself keeps read-only."""
    if access == "configure" and not config_save.enabled(c, "console"):
        return CONSOLE_OFF
    if access == "observe" and not own_login:
        return OBSERVE_LOGIN
    return None


def stored_grant(c, user, row):
    """Console access set up on the device page, for every administrator in scope."""
    found = (
        db.run(
            c,
            """SELECT a.host_key,a.secret,a.access,d.secret AS monitoring
            FROM console_access a JOIN devices d ON d.id=a.device WHERE a.device=:id""",
            id=row["id"],
        )
        .mappings()
        .first()
    )
    if not found or blocked(c, found["access"], bool(found["secret"])):
        return None
    try:
        username, password = json.loads(
            db.vault().decrypt((found["secret"] or found["monitoring"]).encode())
        )
    except (ValueError, TypeError, InvalidToken):
        return None
    return {
        "tenant": user["tenant"],
        "actor": user["name"],
        "device": row["id"],
        "address": row["address"],
        "site": row["site"],
        "expires": FOREVER,
        "access": found["access"],
        "username": account(username)[0],
        "password": password,
        "host_key": found["host_key"],
        "via": "connector" if remote(row) else "server",
    }


def grant(user, row, c=None):
    if user["role"] != "admin" or unavailable(row):
        return None
    entry = file_grant(user, row)
    if entry:
        return entry
    if c is None:
        with db.engine.connect() as own:
            return stored_grant(own, user, row)
    return stored_grant(c, user, row)


host_key = drivers.host_key
known_hosts_line = drivers.known_hosts_line


def known_hosts(entry):
    if entry.get("host_key"):
        return asyncssh.import_known_hosts(entry["host_key"] + "\n")
    return entry["known_hosts"]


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
        entry = grant(user, row, c)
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
          AND s.expires>:t AND g.expires>:t AND g.connected=:active
          AND (:active=1 OR s.seen IS NULL OR s.seen>:idle)""",
                id=uid,
                k=key,
                s=digest(cookie),
                t=t,
                active=int(not opening),
                # A console opens only from a session that is not idle-expired.
                idle=t - security.idle_seconds(),
            )
            .mappings()
            .first()
        )
        if not row:
            raise PermissionError()
        user = tenancy.context(c, row, row["tenant"])
        target = device(c, user, uid)
        entry = grant(user, target, c)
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
            # A heartbeat: the browser tells a quiet session from a lost one.
            await ws.send_json({"alive": True})

    tasks = [asyncio.create_task(f()) for f in (input_stream, output_stream, watchdog)]
    try:
        done, _ = await asyncio.wait(
            tasks, return_when=asyncio.FIRST_COMPLETED, timeout=1800
        )
        # Why it ended, so the browser does not reconnect a session that was
        # closed on purpose: by the switch, by the idle limit or by the time limit.
        shown = tasks[1]
        why = (
            "limit"
            if not done
            else "idle"
            if loop.time() - last >= 300
            else "closed"
            if shown in done and not shown.exception()
            else None
        )
        if why:
            try:
                await ws.send_json({"ended": why})
            except (RuntimeError, WebSocketDisconnect, OSError):
                pass
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def refuse(ws, code):
    """Tell the browser why no session opened: fixed text, never device output."""
    try:
        await ws.send_json({"error": drivers.SSH_FAILURES[code]})
    except (RuntimeError, WebSocketDisconnect, OSError):
        pass


async def ready(ws, uid, old, via):
    """Tell the browser the session is open, and when it runs on older SSH algorithms."""
    if old:
        events.emit("console.legacy", device=uid, via=via)
    await ws.send_json({"ready": True, **({"legacy": True} if old else {})})


async def console_key(address):
    """The host key to pin for a switch this server reaches itself."""
    return await drivers.console_key(address, drivers.console_legacy(), host_key)


async def relayed(ws, uid, key, cookie, entry):
    """A switch at a connector site: the site's connector runs SSH, this relays."""
    with db.engine.begin() as c:
        rid, _ = console_relay.request(
            c,
            entry["tenant"],
            entry["site"],
            "session",
            {
                "address": entry["address"],
                "username": entry["username"],
                "password": entry["password"],
                "host_key": entry["host_key"],
                "legacy": drivers.console_legacy(),
            },
        )
    future = console_relay.expect(rid)
    try:
        link, finished = await asyncio.wait_for(future, console_relay.LIFETIME)
    except TimeoutError:
        await refuse(ws, "site")
        return
    finally:
        console_relay.forget(rid)
    try:
        try:
            frame = json.loads(await asyncio.wait_for(link.recv(), 20))
        except TimeoutError:
            frame = {"error": "unreachable"}
        if not isinstance(frame, dict) or not frame.get("ready"):
            # The connector says why with a fixed code. Older ones only close.
            code = frame.get("error") if isinstance(frame, dict) else None
            code = code if code in drivers.SSH_FAILURES else "site"
            kind = frame.get("kind") if isinstance(frame, dict) else None
            events.emit(
                "console.refused",
                device=uid,
                reason=code,
                kind=kind if isinstance(kind, str) and kind.isidentifier() else "",
                via="connector",
            )
            await refuse(ws, code)
            return
        await asyncio.to_thread(authorize, uid, key, cookie)
        await ready(ws, uid, frame.get("legacy") is True, "connector")
        await pump(ws, console_relay.RemoteProcess(link), uid, key, cookie)
    except Exception:  # noqa: BLE001 - a closed site link ends the session quietly
        pass
    finally:
        finished.set()


async def terminal(ws, uid):
    if not trusted_origin(ws) or not ws.cookies.get("session"):
        await ws.close(code=1008)
        return
    await ws.accept()
    cookie = ws.cookies["session"]
    claimed = opened = False
    key = ""
    try:
        msg = await asyncio.wait_for(ws.receive_json(), 5)
        if not isinstance(msg["ticket"], str) or len(msg["ticket"]) != 43:
            raise PermissionError()
        key = digest(msg["ticket"])
        entry = await asyncio.to_thread(authorize, uid, key, cookie, True)
        claimed = True
        if entry.get("via") == "connector":
            await relayed(ws, uid, key, cookie, entry)
            return
        async with drivers.console_shell(
            entry["address"],
            entry["username"],
            entry["password"],
            known_hosts(entry),
            drivers.console_legacy(),
        ) as (proc, old):
            await asyncio.to_thread(authorize, uid, key, cookie)
            opened = True
            await ready(ws, uid, old, "server")
            await pump(ws, proc, uid, key, cookie)
    except PermissionError:
        pass  # no grant, an expired ticket or five idle minutes
    except (asyncssh.Error, OSError, ValueError) as exc:
        # Never include terminal contents, passwords or vendor exceptions.
        if claimed and not opened:
            code = drivers.ssh_failure(exc)
            events.emit(
                "console.refused",
                device=uid,
                reason=code,
                kind=drivers.failure_kind(exc),
                via="server",
            )
            await refuse(ws, code)
    except (
        WebSocketDisconnect,
        HTTPException,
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
