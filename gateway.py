"""Interactive SSH gateway. No device addresses, passwords or host keys from browsers."""

import asyncio
import contextlib
import hashlib
import json
import os
import secrets
from pathlib import Path
from urllib.parse import urlsplit

import asyncssh
from cryptography.fernet import InvalidToken
from fastapi import HTTPException, WebSocketDisconnect

import approvals
import cf_access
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
        EXISTS(SELECT 1 FROM remote_sites r WHERE r.tenant=devices.tenant AND r.site=devices.site) AS remote,
        (SELECT s.networks FROM sites s WHERE s.tenant=devices.tenant AND s.name=devices.site) AS site_networks,
        (SELECT o.networks FROM organizations o WHERE o.id=devices.tenant) AS org_networks FROM devices
        WHERE id=:id AND tenant=:tenant AND (:scope='' OR site=:scope) AND platform NOT IN ('aos8','c9800','unifi','fortiswitch','fortiap')""",
            id=uid,
            **tenancy.scope(user),
        )
        .mappings()
        .first()
    )
    if not row:
        raise HTTPException(404, "Switch unavailable.")
    return row


# Console access an administrator set up on the device page (migration 045) lasts
# GRANT_DAYS unless they choose otherwise (migration 070), at most MAX_GRANT_DAYS.
# Renew it on the device page; remove it there or with STRATUM_CONSOLE=off.
DAY = 86400
GRANT_DAYS = 30
MAX_GRANT_DAYS = 90


def remote(row):
    """Polled by a site connector: the connector runs SSH (console_relay.py)."""
    return bool(row["remote"])


NO_CLI = (
    "UniFi switches have no command line. Change them through their UniFi controller: "
    "Configure on a port, or VLANs on the switch."
)


def unavailable(row):
    """Why the gateway cannot open this device, in fixed text, or None."""
    if row["platform"] == "unifi-device":
        return NO_CLI
    if os.getenv("STRATUM_CONSOLE", "on") == "off":
        return "The remote console is turned off on this server."
    if not remote(row) and row["collector"] != os.getenv("COLLECTOR", "local"):
        return "This switch is polled by another Stratum Core."
    if not permitted(row["address"]) and not (
        remote(row)
        and permitted(
            row["address"],
            tenancy.relay_only(row["site_networks"], row["org_networks"]),
        )
    ):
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


def configure_help(c, account, user):
    """Why this person cannot turn on configure mode themselves, and what fixes it.

    Configure mode is a platform setting (Settings, Device writes). Global
    administrators see a button; everyone else gets the reason that applies to
    them, so the console never stops at a general note."""
    if user["platform_admin"]:
        return None
    if account.get("app_tenant") is not None:
        host = db.run(
            c,
            "SELECT hostname FROM access_apps WHERE id=:a",
            a=account.get("access_app") or "",
        ).scalar()
        return (
            f"You signed in through {host or 'an organization address'}, which is set "
            "up as an organization's address, so this session has no Global "
            "administrator rights. Sign in through the internal management address, "
            "or mark this address Internal management under Settings, Cloudflare "
            "Access, then turn on Settings, Device writes, Configure-mode console."
        )
    return (
        "Your account is an organization administrator. A Global administrator turns "
        "it on under Settings, Device writes, Configure-mode console, or makes your "
        "account a Global administrator under Administrators."
    )


def stored_grant(c, user, row):
    """Console access set up on the device page, for every administrator in scope."""
    found = (
        db.run(
            c,
            """SELECT a.host_key,a.secret,a.access,a.expires,d.secret AS monitoring
            FROM console_access a JOIN devices d ON d.id=a.device WHERE a.device=:id""",
            id=row["id"],
        )
        .mappings()
        .first()
    )
    if not found or blocked(c, found["access"], bool(found["secret"])):
        return None
    if not found["expires"] or found["expires"] <= db.now():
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
        "expires": int(found["expires"]),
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
        if approvals.console_ends(c, user, uid, purpose) == 0:
            raise HTTPException(409, approvals.CONSOLE_NEEDED)
        db.run(c, "DELETE FROM console_sessions WHERE expires<=:now", now=db.now())
        # A session this same sign-in left behind (a closed tab, a reload) gives way.
        for old in supersede(uid, cookie):
            if db.run(
                c,
                "DELETE FROM console_sessions WHERE device=:d AND ticket=:k RETURNING device",
                d=uid,
                k=old,
            ).first():
                tenancy.audit(c, user, "console closed", uid, row["site"])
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
                """SELECT g.*,u.role,u.name,s.access_app FROM console_sessions g
          JOIN sessions s ON s.token=g.session_hash AND s.owner=g.actor
          JOIN users u ON u.name=s.owner WHERE g.device=:id AND g.ticket=:k AND g.session_hash=:s
          AND u.disabled IS NULL AND s.expires>:t AND g.expires>:t AND g.connected=:active
          AND (:active=1 OR s.seen IS NULL OR s.seen>:idle)
          AND (s.kept=0 OR s.verified>:proved)""",
                id=uid,
                k=key,
                s=digest(cookie),
                t=t,
                active=int(not opening),
                # A console opens only from a session that is not idle-expired.
                idle=t - security.idle_seconds(),
                # One that is kept for days counts for as long as any other (signin.py).
                proved=t - security.SESSION_SECONDS,
            )
            .mappings()
            .first()
        )
        if not row:
            raise PermissionError()
        # A session from a customer's Cloudflare Access address keeps its limits.
        row = dict(row) | {"app_tenant": cf_access.restriction(c, row["access_app"])}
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
        # An approved configure-mode console closes when its approval ends.
        ends = approvals.console_ends(c, user, uid, entry["access"])
        if ends == 0:
            raise PermissionError()
        if not db.run(
            c,
            """UPDATE console_sessions SET connected=1,expires=:new
            WHERE ticket=:k AND connected=:active AND expires>:now""",
            new=min(t + 35, entry["expires"], ends or t + 35),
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
    only = os.getenv("STRATUM_CONSOLE_ORIGIN", "")
    if only:
        return only.startswith("https://") and origin == only
    host = ws.headers.get("host", "")
    if security.public_origin():
        # The same rule as other requests (security.cross_site): the public address,
        # or the address this page came from. One server can have several hostnames.
        return origin.startswith("https://") and security.allowed_origin(origin, host)
    secure = ws.url.scheme == "wss" or security.forwarded_https(ws)
    if secure and host and origin == "https://" + host:
        return True
    return (
        os.getenv("LOCAL_HTTP") == "1"
        and origin == "http://" + host
        and urlsplit(origin).hostname in ("127.0.0.1", "localhost", "::1")
    )


def _minutes(name, default, low, high):
    try:
        value = int(os.getenv(name, "") or default)
    except ValueError:
        value = default
    return max(low, min(high, value)) * 60


def idle_limit():
    """Seconds without input before a console closes (STRATUM_CONSOLE_IDLE_MINUTES)."""
    return _minutes("STRATUM_CONSOLE_IDLE_MINUTES", 15, 1, 120)


def time_limit():
    """The longest a console stays open (STRATUM_CONSOLE_LIMIT_MINUTES)."""
    return _minutes("STRATUM_CONSOLE_LIMIT_MINUTES", 240, 5, 720)


# A session whose browser connection dropped (Wi-Fi, a proxy reset, a sleeping
# laptop) stays open on the switch this long, so the browser can pick it up again
# in the same mode and with the output it missed.
GRACE = 90
# The most recent output kept for a browser that comes back.
REPLAY = 256 * 1024
# How often an open session checks that its grant and sign-in still hold.
CHECK = 5
# Live sessions in this process, by (device, ticket digest).
SESSIONS: dict = {}


class Refused(Exception):
    """No session opened. code is a key of drivers.SSH_FAILURES."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


class Live:
    """One SSH session on a switch, kept apart from the browser connection.

    The session owns the SSH process (or the relay to a site connector). A
    browser attaches to it, and may detach and attach again within GRACE without
    the switch noticing. Output is numbered so a returning browser gets exactly
    what it missed. Nothing here is stored or logged."""

    def __init__(self, uid, key, cookie):
        self.uid, self.key, self.cookie = uid, key, cookie
        self.loop = asyncio.get_running_loop()
        self.opened = self.loop.create_future()
        self.done = asyncio.Event()
        self.sending = asyncio.Lock()
        self.proc = None
        self.old = False
        self.ws = None
        self.left = None  # when the browser went away, or None while attached
        self.why = None
        self.blocks: list[str] = []
        self.kept = 0  # characters in blocks
        self.total = 0  # characters produced since the session opened
        self.started = self.last = self.checked = self.loop.time()
        self.task = None

    # ------------------------------------------------------------ lifetime

    async def own(self, shell):
        """Background task: hold the SSH session open until it ends."""
        try:
            async with shell as (proc, old):
                self.proc, self.old = proc, old
                self.started = self.last = self.checked = self.loop.time()
                if not self.opened.done():
                    self.opened.set_result(True)
                await self.serve()
        except asyncio.CancelledError:
            if not self.opened.done():
                self.opened.cancel()
            raise
        except Exception as exc:  # noqa: BLE001 - reported to the waiting browser by type
            if not self.opened.done():
                self.opened.set_exception(exc)
        finally:
            if not self.opened.done():
                self.opened.cancel()
            SESSIONS.pop((self.uid, self.key), None)
            await self.say({"ended": self.why} if self.why else None, final=True)
            await asyncio.to_thread(release, self.uid, self.key)
            self.done.set()

    async def serve(self):
        tasks = [asyncio.create_task(f()) for f in (self.output, self.watch)]
        try:
            done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                # A read error is a lost switch or site link, not an orderly end.
                if task.exception() is None and task.result():
                    self.why = self.why or task.result()
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    async def output(self):
        while True:
            block = await self.proc.stdout.read(8192)
            if not block:
                return "closed"
            async with self.sending:
                self.blocks.append(block)
                self.kept += len(block)
                self.total += len(block)
                while self.kept - len(self.blocks[0]) >= REPLAY:
                    self.kept -= len(self.blocks.pop(0))
                if self.ws is not None:
                    await self.push({"data": block, "at": self.total})

    async def watch(self):
        failures = 0
        while True:
            await asyncio.sleep(CHECK)
            now = self.loop.time()
            if now - self.last >= idle_limit():
                return "idle"
            if now - self.started >= time_limit():
                return "limit"
            if self.left is not None and now - self.left >= GRACE:
                return "gone"
            try:
                await asyncio.to_thread(authorize, self.uid, self.key, self.cookie)
                self.checked, failures = now, 0
            except PermissionError:
                return "revoked"
            except Exception:  # noqa: BLE001 - a database hiccup must not drop the session
                failures += 1
                if failures >= 4:
                    return "revoked"
            # A heartbeat: the browser tells a quiet session from a lost one.
            async with self.sending:
                if self.ws is not None:
                    await self.push({"alive": True})

    def end(self, why):
        """Close the session now. Safe from any thread."""

        def stop():
            self.why = self.why or why
            if self.task and not self.task.done():
                self.task.cancel()

        self.loop.call_soon_threadsafe(stop)

    async def finish(self, why):
        """End the session and wait until the browser was told why."""
        self.end(why)
        try:
            await asyncio.wait_for(self.done.wait(), 5)
        except TimeoutError:
            pass

    # ------------------------------------------------------------- browser

    async def push(self, frame):
        """Send to the attached browser; a browser that cannot take it is detached."""
        ws = self.ws
        try:
            await asyncio.wait_for(ws.send_json(frame), 15)
        except Exception:  # noqa: BLE001 - any failure means this browser is gone
            if self.ws is ws:
                self.detach()

    async def say(self, frame, final=False):
        async with self.sending:
            ws = self.ws
            if ws is None:
                return
            if frame:
                await self.push(frame)
            if final:
                self.ws = None
                try:
                    await ws.close()
                except Exception:  # noqa: BLE001, S110 - already closed
                    pass

    def detach(self):
        if self.ws is not None:
            self.ws = None
            self.left = self.loop.time()

    async def attach(self, ws, seen=None):
        """Serve one browser connection until it goes away or the session ends.

        seen: how much output the browser already has when it resumes."""
        async with self.sending:
            previous, self.ws, self.left = self.ws, ws, None
            if previous is not None and previous is not ws:
                try:
                    await previous.close()
                except Exception:  # noqa: BLE001, S110 - already closed
                    pass
            hello = {
                "ready": True,
                "idle": idle_limit(),
                "limit": time_limit(),
                "grace": GRACE,
                "at": self.total,
            }
            if self.old:
                hello["legacy"] = True
            if seen is not None:
                first = self.total - self.kept
                missed = "".join(self.blocks)
                if first <= seen <= self.total:
                    missed = missed[seen - first :]
                else:
                    # More was lost than is kept: start the screen again.
                    hello["reset"] = True
                hello["resumed"] = True
                await self.push(hello)
                for start in range(0, len(missed), 32768):
                    if self.ws is ws:
                        await self.push(
                            {"data": missed[start : start + 32768], "at": self.total}
                        )
            else:
                await self.push(hello)
        try:
            while self.ws is ws and not self.done.is_set():
                message = await ws.receive_json()
                if not isinstance(message, dict):
                    raise TypeError()
                if message.get("bye"):
                    # The administrator closed the terminal: end it on the switch too.
                    await self.finish("user")
                    return
                if message.get("resize"):
                    cols, rows = message["resize"]
                    self.proc.change_terminal_size(
                        max(20, min(300, int(cols))), max(4, min(100, int(rows)))
                    )
                    continue
                data = message.get("data")
                if not isinstance(data, str) or len(data) > 8192:
                    raise ValueError()
                now = self.loop.time()
                if now - self.last >= idle_limit():
                    await self.finish("idle")
                    return
                try:
                    # Every input is checked against the grant and the sign-in.
                    await asyncio.to_thread(authorize, self.uid, self.key, self.cookie)
                    self.checked = now
                except PermissionError:
                    raise
                except Exception:  # noqa: BLE001 - a database hiccup, not a refusal
                    if now - self.checked > 3 * CHECK:
                        raise PermissionError() from None
                self.proc.stdin.write(data)
                await self.proc.stdin.drain()
                self.last = self.loop.time()
        except PermissionError:
            await self.finish("revoked")
        except (ValueError, TypeError, KeyError):
            # Not something the terminal sends: end the session, not just the link.
            await self.finish("revoked")
        except (WebSocketDisconnect, RuntimeError, OSError):
            pass
        finally:
            if self.ws is ws:
                self.detach()


def supersede(uid, cookie):
    """End this same sign-in's earlier session on the device (a closed or reloaded
    tab, a second tab, a browser that went to sleep), so opening the console again
    never waits out GRACE or answers "reserved". Returns the tickets ended."""
    ended = []
    for (device_id, key), live in list(SESSIONS.items()):
        if device_id == uid and live.cookie == cookie:
            live.end("replaced")
            ended.append(key)
    return ended


async def refuse(ws, code):
    """Tell the browser why no session opened: fixed text, never device output."""
    try:
        await ws.send_json({"error": drivers.SSH_FAILURES[code]})
    except (RuntimeError, WebSocketDisconnect, OSError):
        pass


async def console_key(address):
    """The host key to pin for a switch this server reaches itself."""
    return await drivers.console_key(address, drivers.console_legacy(), host_key)


@contextlib.asynccontextmanager
async def relay_shell(uid, entry):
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
                "limit": time_limit(),
            },
        )
    future = console_relay.expect(rid)
    try:
        link, finished = await asyncio.wait_for(future, console_relay.LIFETIME)
    except TimeoutError:
        raise Refused("site") from None
    finally:
        console_relay.forget(rid)
    try:
        try:
            # Two SSH attempts (modern, then older algorithms) can take this long.
            frame = json.loads(await asyncio.wait_for(link.recv(), 45))
        except TimeoutError:
            frame = {"error": "unreachable"}
        except Exception:  # noqa: BLE001 - the site link closed before it answered
            frame = None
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
            raise Refused(code)
        yield console_relay.RemoteProcess(link), frame.get("legacy") is True
    finally:
        finished.set()


@contextlib.asynccontextmanager
async def server_shell(uid, entry):
    """A switch this server reaches itself."""
    try:
        async with drivers.console_shell(
            entry["address"],
            entry["username"],
            entry["password"],
            known_hosts(entry),
            drivers.console_legacy(),
        ) as (proc, old):
            yield proc, old
    except (asyncssh.Error, OSError, ValueError) as exc:
        # Never include terminal contents, passwords or vendor exceptions.
        code = drivers.ssh_failure(exc)
        events.emit(
            "console.refused",
            device=uid,
            reason=code,
            kind=drivers.failure_kind(exc),
            via="server",
        )
        raise Refused(code) from None


async def resume(ws, uid, key, cookie, seen):
    """Pick a kept session up again with the ticket that opened it."""
    live = SESSIONS.get((uid, key))
    if live is None or live.done.is_set() or live.cookie != cookie:
        # Ended, or kept by another server process: the browser opens a new one.
        await ws.send_json({"resume": False})
        return
    await asyncio.to_thread(authorize, uid, key, cookie)
    await live.attach(ws, max(0, int(seen)))


async def terminal(ws, uid):
    if not trusted_origin(ws) or not security.cookie(ws, "session"):
        await ws.close(code=1008)
        return
    await ws.accept()
    cookie = security.cookie(ws, "session")
    claimed = False
    live = None
    key = ""
    try:
        msg = await asyncio.wait_for(ws.receive_json(), 5)
        if not isinstance(msg["ticket"], str) or len(msg["ticket"]) != 43:
            raise PermissionError()
        key = digest(msg["ticket"])
        if "resume" in msg:
            await resume(ws, uid, key, cookie, msg["resume"])
            return
        entry = await asyncio.to_thread(authorize, uid, key, cookie, True)
        claimed = True
        via = "connector" if entry.get("via") == "connector" else "server"
        shell = (relay_shell if via == "connector" else server_shell)(uid, entry)
        live = Live(uid, key, cookie)
        live.task = asyncio.create_task(live.own(shell))
        try:
            await asyncio.shield(live.opened)
        except Refused as refused:
            await refuse(ws, refused.code)
            return
        except asyncio.CancelledError:
            if not live.task.done():
                # The browser left while the switch was still answering.
                live.task.cancel()
            raise
        except Exception:  # noqa: BLE001 - never device text: the general reason
            await refuse(ws, "site")
            return
        await asyncio.to_thread(authorize, uid, key, cookie)
        SESSIONS[(uid, key)] = live
        if live.old:
            events.emit("console.legacy", device=uid, via=via)
        await live.attach(ws)
    except PermissionError:
        if live is not None:
            live.end("revoked")  # no grant, an expired ticket or a closed sign-in
    except (
        WebSocketDisconnect,
        HTTPException,
        KeyError,
        AttributeError,
        TypeError,
        ValueError,
        RuntimeError,
        OSError,
    ):
        # Never include terminal contents, passwords or vendor exceptions.
        pass
    finally:
        if claimed and (live is None or live.task is None):
            await asyncio.to_thread(release, uid, key)
        elif live is not None and not live.opened.done():
            live.task.cancel()
        if live is None or live.ws is not ws:
            try:
                await ws.close()
            except (RuntimeError, WebSocketDisconnect, OSError):
                pass
