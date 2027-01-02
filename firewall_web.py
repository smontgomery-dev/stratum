"""Open a firewall's own web page through Stratum.

An administrator presses Open web page. Stratum reaches the firewall itself, or through
the site connector (firewall_tunnel.py), and passes its page on. The administrator signs
in on the firewall as usual: Stratum stores and adds no sign-in.

    browser ── https://firewalls.example.net ── this module ══ connector ── firewall

What keeps it safe:
- Off for every firewall until an administrator of the organization turns it on and names
  who may use it (firewall_access.py). Who is not named, has lost access, or has signed
  out of Stratum is stopped within RECHECK seconds.
- The page gets a web address of its own, set in the console by a platform administrator
  or on the server (STRATUM_FIREWALL_WEB_URL). A browser keeps the two apart, so nothing on a firewall's page can read or do anything in Stratum, and
  Stratum's own pages are never served there.
- A session goes to one address and port, the ones of that firewall, and starts with a
  ticket that works once. It ends after LIFE, or IDLE without a request.
- The firewall's certificate is confirmed once and compared on every connection.
- The audit log has who opened which firewall and when it ended. Pages, passwords and
  addresses visited are not logged. Requests pass through this process in memory.

Not carried: WebSockets, so a command line inside the firewall's page does not open.
"""

import asyncio
import contextlib
import hashlib
import os
import re
import secrets
import shutil
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

import httpcore
import httpx
from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

import connector_pki
import console_relay
import db
import drivers
import firewall_access
import firewall_tunnel
import security
import tenancy
from db import now, run

LIFE = 30 * 60
IDLE = 10 * 60
TICKET = 120  # Long enough for a sign-in at Cloudflare Access on the way.
RECHECK = 10
MOST = 20  # Sessions at once on this server.
BODY = 64 * 1024 * 1024
SESSIONS: dict[str, "Session"] = {}
TICKETS: dict[str, tuple["Session", float]] = {}
HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te",
    "trailer", "transfer-encoding", "upgrade", "proxy-connection", "host",
}  # fmt: skip
# Never passed to the firewall: what a proxy in front of Stratum adds.
PRIVATE = ("cf-", "x-forwarded-", "x-real-ip", "forwarded", "x-stratum", "cdn-loop", "true-client-ip")  # fmt: skip
# Never passed to the browser: they would outlive the session, or reach past the page.
DROPPED = {"strict-transport-security", "alt-svc", "clear-site-data", "public-key-pins", "service-worker-allowed", "report-to", "nel"}  # fmt: skip


# Stratum's own cookies, should a browser send them here. A firewall that uses one of
# these names has its cookie under ASIDE in the browser.
OURS = {p + n for n in ("session", "stratum_setup", "stratum_sso", "stratum_device") for p in ("", "__Host-")}  # fmt: skip
ASIDE = "fw--"
# Cloudflare's, for the way in: never for the firewall, and never cleared from here.
EDGE = ("cf_", "__cf", "cf-")
# The address set in the console, as last read: every request asks for it.
STORED = {"url": ""}
HELLO = "Stratum firewall pages"
NAME = re.compile(r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]")  # fmt: skip


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def fixed():
    """The address set on the server, which wins over the one in the console."""
    return os.getenv("STRATUM_FIREWALL_WEB_URL", "").strip()


def load():
    with db.engine.connect() as c:
        STORED["url"] = run(c, "SELECT url FROM firewall_web_address").scalar() or ""


def base():
    """(origin, host) of the firewall pages, or (None, None)."""
    text = (fixed() or STORED["url"]).rstrip("/")
    parts = urlsplit(text)
    try:
        host = parts.netloc.lower()
        if not parts.hostname or parts.path or parts.query or parts.username:
            return None, None
    except ValueError:
        return None, None
    if parts.scheme != "https" and os.getenv("LOCAL_HTTP") != "1":
        return None, None
    # A browser shares cookies between the ports of one name: it must be another name.
    own = urlsplit(os.getenv("STRATUM_PUBLIC_URL", "")).hostname
    if own and own.lower() == parts.hostname.lower():
        return None, None
    return f"{parts.scheme}://{host}", host


def cookie_name():
    origin, _ = base()
    return "__Host-stratum-fw" if (origin or "").startswith("https") else "stratum-fw"


def unready(row):
    """Why the page of this firewall cannot be opened through Stratum, or ""."""
    if row["platform"] == "meraki-mx":
        return "A Meraki firewall has no page of its own. Use the Meraki dashboard."
    if not base()[0]:
        return (
            "Firewall pages need a web address of their own, apart from Stratum's. "
            "A platform administrator sets it once, under Its web page on any firewall."
        )
    return ""


# ---------------------------------------------------------------- its web address


class Address(BaseModel):
    model_config = ConfigDict(extra="forbid")
    host: str = Field(max_length=260)  # Empty: take it away.


def address(user):
    """What the console shows about the address. Only who can set it sees how."""
    return {
        "url": base()[0],
        "fixed": bool(fixed()),
        "can_set": bool(user.get("platform_admin")) and not fixed(),
    }


def taken(c, asked):
    """The names Stratum itself answers at: a firewall's page there could act as Stratum,
    and Stratum would no longer open at that name."""
    names = {asked, connector_pki.host(), *connector_pki.aliases()}
    for key in ("STRATUM_PUBLIC_URL", "STRATUM_CONSOLE_ORIGIN"):
        names.add(urlsplit(os.getenv(key, "")).hostname or "")
    names |= set(run(c, "SELECT hostname FROM access_apps").scalars())
    return {n.lower() for n in names if n}


def set_address(user, asked, data: Address):
    tenancy.require_admin(user, platform=True)
    if fixed():
        raise HTTPException(409, "STRATUM_FIREWALL_WEB_URL on the server sets this address. Change it there.")  # fmt: skip
    host = data.host.strip().lower().removeprefix("https://").rstrip("/.")
    if host and not NAME.fullmatch(host):
        raise HTTPException(422, "Enter a name like firewalls.example.net, without a port or a path.")  # fmt: skip
    url = f"https://{host}" if host else ""
    with db.engine.begin() as c:
        if host in taken(c, asked):
            raise HTTPException(422, "Stratum itself uses this name. Firewall pages need another one.")  # fmt: skip
        old = run(c, "SELECT url FROM firewall_web_address").scalar() or ""
        run(
            c,
            """INSERT INTO firewall_web_address(id,url,actor,stamp) VALUES(1,:u,:a,:t)
            ON CONFLICT(id) DO UPDATE SET url=excluded.url,actor=excluded.actor,stamp=excluded.stamp""",
            u=url,
            a=user["name"],
            t=now(),
        )
        if old != url:
            tenancy.log(c, user["name"], "Firewall page address changed", "Settings", detail={"address": {"before": old, "after": url}})  # fmt: skip
    STORED["url"] = url
    return address(user)


async def check_address(user, transport=None):
    """{"state", "text"}: whether the address leads here, asked as a browser would."""
    tenancy.require_admin(user, platform=True)
    origin, host = base()
    if not origin:
        raise HTTPException(409, "Set the address first.")
    try:
        async with (
            httpx.AsyncClient(timeout=8, transport=transport) as web,
            web.stream("GET", origin + "/__stratum/hello") as r,
        ):
            seen = b""
            async for block in r.aiter_bytes():
                seen += block
                if len(seen) > 200:
                    break
            status, to = r.status_code, r.headers.get("location", "")
    except httpx.ConnectError as exc:
        text = str(exc).lower()
        if "certificate" in text or "ssl" in text or "tls" in text:
            return _found("wrong", f"{host} answers without a valid certificate. At Cloudflare a name directly under your domain gets one by itself.")  # fmt: skip
        return _found("waiting", f"{host} cannot be reached yet. A new name can take a few minutes.")  # fmt: skip
    except httpx.HTTPError:
        return _found("waiting", f"{host} did not answer.")
    if status == 200 and seen == HELLO.encode():
        return _found("ready", f"{host} leads to Stratum.")
    aim = urlsplit(to)
    if (aim.hostname or "").endswith(".cloudflareaccess.com") or aim.path.startswith("/cdn-cgi/access/"):  # fmt: skip
        return _found("ready", f"{host} is behind Cloudflare Access, as it should be. You sign in there when you open a page.")  # fmt: skip
    if status == 403:
        return _found("unsure", f"{host} turned this server's check away (403). It can still work in your browser: open a page to find out.")  # fmt: skip
    if status >= 500:
        return _found("wrong", f"{host} is there, but what is behind it does not reach Stratum ({status}). Check the service address.")  # fmt: skip
    return _found("wrong", f"{host} leads somewhere else. Give it the same service as Stratum's own name, and leave the HTTP Host header as it is.")  # fmt: skip


def _found(state, text):
    return {"state": state, "text": text}


# ---------------------------------------------------------------- one session


class Session:
    def __init__(self, uid, user, stratum, target):
        self.uid, self.user, self.stratum, self.target = uid, user, stratum, target
        self.key = ""
        self.began = self.used = self.checked = time.monotonic()
        self.folder = None
        self.server = self.http = self.finished = self.task = self.mux = None
        self.closed = False

    @property
    def origin(self):
        address, port = self.target["address"], self.target["port"]
        return f"https://{address}" + ("" if port == 443 else f":{port}")

    async def start(self):
        """Reach the firewall. Its connections go through a socket file only this
        process can use, so TLS and its certificate check run here, not at the site."""
        if self.target["remote"]:
            await self.dial_site()
        self.folder = tempfile.mkdtemp(prefix="stratum-fw-")
        path = str(Path(self.folder) / "s")
        self.server = await asyncio.start_unix_server(self.connect, path)
        self.http = pinned(path, self.target["pin"])

    async def dial_site(self):
        with db.engine.begin() as c:
            rid, _ = console_relay.request(
                c,
                self.target["tenant"],
                self.target["site"],
                "session",
                {
                    "web": True,
                    "address": self.target["address"],
                    "port": self.target["port"],
                    "limit": LIFE,
                },
            )
        future = console_relay.expect(rid)
        try:
            link, self.finished = await asyncio.wait_for(future, console_relay.LIFETIME)
        except TimeoutError:
            raise HTTPException(
                504,
                "The Stratum Relay did not answer. Check that it is connected and up to date.",
            ) from None
        finally:
            console_relay.forget(rid)
        self.mux = firewall_tunnel.Mux(link)
        self.task = asyncio.create_task(self.follow())

    async def follow(self):
        with contextlib.suppress(Exception):
            await self.mux.run()

    async def connect(self, reader, writer):
        try:
            if self.mux:
                stream = await self.mux.open()
                await firewall_tunnel.pump(stream, reader, writer)
                return
            async with asyncio.timeout(firewall_tunnel.DIAL):
                far, near = await asyncio.open_connection(
                    self.target["address"], self.target["port"]
                )
            await join(reader, writer, far, near)
        except (OSError, TimeoutError, firewall_tunnel.Closed):
            pass
        finally:
            writer.close()

    async def end(self):
        if self.closed:
            return
        self.closed = True
        SESSIONS.pop(self.key, None)
        if self.http:
            with contextlib.suppress(Exception):
                await self.http.aclose()
        if self.server:
            self.server.close()
        if self.finished:
            self.finished.set()
        if self.task:
            self.task.cancel()
        if self.folder:
            shutil.rmtree(self.folder, ignore_errors=True)


async def join(a_in, a_out, b_in, b_out):
    async def one(source, sink):
        while data := await source.read(firewall_tunnel.BLOCK):
            sink.write(data)
            await sink.drain()

    tasks = [asyncio.create_task(one(a_in, b_out)), asyncio.create_task(one(b_in, a_out))]  # fmt: skip
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        b_out.close()


class _Backend(httpcore.AsyncNetworkBackend):
    """Every connection goes to the session's socket file and must show the pin."""

    def __init__(self, path, pin):
        self.inner, self.path, self.pin = httpcore.AnyIOBackend(), path, pin

    async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):  # fmt: skip
        stream = await self.inner.connect_unix_socket(self.path, timeout)
        return drivers._PinnedStream(stream, self.pin)

    async def sleep(self, seconds):
        await self.inner.sleep(seconds)


def pinned(path, pin):
    return httpcore.AsyncConnectionPool(
        ssl_context=drivers.pin_context(),
        network_backend=_Backend(path, pin or "0" * 64),
        max_connections=16,
        keepalive_expiry=20,
    )


async def fingerprint(session):
    """The certificate the firewall presents, read over the session's own path."""
    _, writer = await asyncio.wait_for(
        asyncio.open_unix_connection(
            str(Path(session.folder) / "s"),
            ssl=drivers.pin_context(),
            server_hostname="",
        ),
        12,
    )
    try:
        der = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
    finally:
        writer.close()
    return hashlib.sha256(der).hexdigest()


# ---------------------------------------------------------------- who may


def _target(c, user, uid):
    """Where this person may go, or an HTTP error."""
    row = firewall_access.firewall(c, user, uid)
    tenancy.require_admin(user)
    allowed = firewall_access.of(c, uid)
    if why := unready(row):
        raise HTTPException(409, why)
    if not allowed["web"] or user["name"] not in allowed["web_users"]:
        raise HTTPException(403, "You may not open this firewall's web page.")
    more = run(
        c,
        """SELECT d.address,a.web_port,a.web_pin,EXISTS(SELECT 1 FROM remote_sites r
        WHERE r.tenant=d.tenant AND r.site=d.site) AS remote
        FROM devices d JOIN firewall_access a ON a.device=d.id WHERE d.id=:i""",
        i=uid,
    ).mappings().one()  # fmt: skip
    if not more["remote"] and not drivers.permitted(more["address"]):
        raise HTTPException(409, "The firewall is outside the permitted management networks.")  # fmt: skip
    return {
        "address": more["address"],
        "port": more["web_port"],
        "pin": more["web_pin"],
        "remote": bool(more["remote"]),
        "tenant": row["tenant"],
        "site": row["site"],
        "name": row["name"],
        "platform": row["platform"],
    }


def _still(session):
    """Whether everything that let this session open is still so."""
    t = now()
    with db.engine.connect() as c:
        account = run(
            c,
            """SELECT name,role,seen FROM sessions JOIN users ON owner=name
            WHERE token=:k AND expires>:t AND disabled IS NULL
            AND (kept=0 OR verified>:proved)""",
            k=session.stratum,
            t=t,
            proved=t - security.SESSION_SECONDS,
        ).mappings().first()  # fmt: skip
        if not account or (account["seen"] and account["seen"] < t - security.idle_seconds()):  # fmt: skip
            return False
        try:
            user = tenancy.context(
                c,
                {k: account[k] for k in ("name", "role")},
                session.target["tenant"],
                session.user["scope"] or None,
            )
            return (
                account["name"] == session.user["name"]
                and _target(c, user, session.uid) == session.target
            )
        except HTTPException:
            return False


def _log(session, action):
    with db.engine.begin() as c:
        tenancy.log(c, session.user["name"], action, session.uid, session.target["tenant"], session.target["site"])  # fmt: skip


async def close(session, action="Firewall web page closed"):
    if not session.closed:
        await session.end()
        await asyncio.to_thread(_log, session, action)


async def alive(session):
    t = time.monotonic()
    if session.closed:
        return False
    if t - session.began > LIFE or t - session.used > IDLE:
        await close(session)
        return False
    if t - session.checked > RECHECK:
        session.checked = t
        if not await asyncio.to_thread(_still, session):
            await close(session, "Firewall web page stopped")
            return False
    return True


def recheck(uid):
    """The firewall's settings changed: look again at the next request."""
    for session in list(SESSIONS.values()):
        if session.uid == uid:
            session.checked = float("-inf")


async def sweep():
    """End sessions nobody uses, so no connection to a firewall stays open."""
    for key, (session, until) in list(TICKETS.items()):
        if until < time.monotonic():
            TICKETS.pop(key, None)
            await close(session)
    for session in list(SESSIONS.values()):
        await alive(session)


async def keep():
    while True:
        await asyncio.sleep(RECHECK)
        with contextlib.suppress(Exception):
            await asyncio.to_thread(load)  # Another server process may have set it.
        with contextlib.suppress(Exception):
            await sweep()


async def stop():
    """The server stops: leave no connection to a firewall open."""
    for session, _ in list(TICKETS.values()):
        await session.end()
    TICKETS.clear()
    for session in list(SESSIONS.values()):
        await session.end()


# ---------------------------------------------------------------- opening one


class Open(BaseModel):
    model_config = ConfigDict(extra="forbid")
    # The certificate the administrator compared and confirms.
    trust: str | None = Field(None, max_length=120)
    port: int | None = Field(None, ge=1, le=65535)


async def open_page(user, uid, stratum, data: Open):
    """{"url"} of the page, or {"fingerprint"} to confirm first."""

    def begin():
        with db.engine.begin() as c:
            target = _target(c, user, uid)
            if data.port and data.port != target["port"]:
                run(c, "UPDATE firewall_access SET web_port=:p,web_pin=NULL WHERE device=:i", p=data.port, i=uid)  # fmt: skip
                target = _target(c, user, uid)
            return target

    target = await asyncio.to_thread(begin)
    if len(SESSIONS) + len(TICKETS) >= MOST:
        raise HTTPException(503, "Too many firewall pages are open. Close one first.")
    session = Session(uid, user, digest(stratum), target)
    try:
        await session.start()
        try:
            found = await fingerprint(session)
        except (OSError, TimeoutError, ValueError, AttributeError):
            raise HTTPException(
                502,
                f"No secure web page answered at {target['address']} on port "
                f"{target['port']}. {firewall_access.HINTS.get(target['platform'], 'Check the port and that HTTPS is on.')}",
            ) from None
        if found != target["pin"]:
            if drivers.pin_normalize(data.trust) != found:
                return await refuse(session, found)

            def trust():
                with db.engine.begin() as c:
                    run(c, "UPDATE firewall_access SET web_pin=:p WHERE device=:i", p=found, i=uid)  # fmt: skip
                    tenancy.log(c, user["name"], "trust firewall web certificate", uid, target["tenant"], target["site"])  # fmt: skip

            await asyncio.to_thread(trust)
            target["pin"] = found
            await session.http.aclose()
            session.http = pinned(str(Path(session.folder) / "s"), found)
        ticket = secrets.token_urlsafe(32)
        TICKETS[digest(ticket)] = (session, time.monotonic() + TICKET)
        await asyncio.to_thread(_log, session, "Firewall web page opened")
        return {"url": f"{base()[0]}/__stratum/open?ticket={ticket}", "minutes": LIFE // 60}  # fmt: skip
    except BaseException:
        await session.end()
        raise


async def refuse(session, found):
    held = session.target["pin"]
    port = session.target["port"]
    await session.end()
    return {"fingerprint": drivers.pin_display(found), "changed": bool(held), "port": port}  # fmt: skip


# ---------------------------------------------------------------- the web address


PAGE = """<!doctype html><meta charset="utf-8"><title>{title}</title>{head}
<style>body{{font:16px/1.5 system-ui,sans-serif;background:#16181c;color:#e8e8e8;display:grid;place-items:center;min-height:90vh;margin:0}}main{{max-width:34rem;padding:2rem}}h1{{font-size:1.25rem}}</style>
<main><h1>{title}</h1><p>{text}</p></main>"""


async def say(send, status, title, text, headers=(), head=""):
    body = PAGE.format(title=title, text=text, head=head).encode()
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"text/html; charset=utf-8"),
                (b"content-length", str(len(body)).encode()),
                (b"cache-control", b"no-store"),
                (b"referrer-policy", b"no-referrer"),
                (b"x-frame-options", b"DENY"),
                (
                    b"content-security-policy",
                    b"default-src 'none'; style-src 'unsafe-inline'",
                ),
                *headers,
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})


def cookies(headers):
    """[(name, "name=value")] of the request, as the browser sent them."""
    out = []
    for name, value in headers:
        if name == b"cookie":
            for part in value.decode("latin-1").split(";"):
                if part.strip():
                    out.append((part.split("=", 1)[0].strip(), part.strip()))
    return out


class Gate:
    """In front of the whole app: the firewall address is served here and only here."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] not in ("http", "websocket"):
            return await self.app(scope, receive, send)
        host = next((v for k, v in scope["headers"] if k == b"host"), b"")
        mine = base()[1]
        if not mine or host.decode("latin-1").lower() != mine:
            return await self.app(scope, receive, send)
        if scope["type"] == "websocket":
            await receive()
            return await send({"type": "websocket.close", "code": 1008})
        return await page(scope, receive, send)


async def page(scope, receive, send):
    path = scope["path"]
    if path == "/__stratum/hello":
        return await hello(send)
    sent = cookies(scope["headers"])
    if path == "/__stratum/open":
        return await enter(scope, send, sent)
    key = next((v.split("=", 1)[1] for n, v in sent if n == cookie_name() and "=" in v), "")  # fmt: skip
    session = SESSIONS.get(digest(key)) if key else None
    if session is None or not await alive(session):
        return await say(send, 401, "This firewall page is closed", "Open it again from the firewall's page in Stratum.")  # fmt: skip
    if path == "/__stratum/close":
        await close(session)
        return await say(send, 200, "Closed", "You can close this tab.")
    session.used = time.monotonic()
    return await carry(session, scope, receive, send, sent)


async def hello(send):
    """For check_address: says only that this address is served here."""
    headers = [(b"content-type", b"text/plain"), (b"content-length", str(len(HELLO)).encode()), (b"cache-control", b"no-store")]  # fmt: skip
    await send({"type": "http.response.start", "status": 200, "headers": headers})
    await send({"type": "http.response.body", "body": HELLO.encode()})


def private(name):
    """A cookie that is not the firewall's."""
    return name == cookie_name() or name in OURS or name.lower().startswith(EDGE)


async def enter(scope, send, sent):
    query = scope["query_string"].decode("latin-1")
    ticket = query.removeprefix("ticket=")
    session, until = TICKETS.pop(digest(ticket), (None, 0))
    if scope["method"] != "GET" or session is None or until < time.monotonic() or session.closed:  # fmt: skip
        if session:
            await close(session)
        return await say(send, 401, "This link was already used", "Open the firewall again from Stratum.")  # fmt: skip
    # One firewall at a time in a browser: its address is the same for all of them.
    for name, value in sent:
        if name == cookie_name() and (old := SESSIONS.get(digest(value.split("=", 1)[1]))):  # fmt: skip
            await close(old)
    key = secrets.token_urlsafe(32)
    session.key = digest(key)
    session.used = time.monotonic()
    SESSIONS[session.key] = session
    secure = "; Secure" if cookie_name().startswith("__Host-") else ""
    headers = [
        (b"set-cookie", f"{cookie_name()}={key}; Path=/; HttpOnly; SameSite=Strict{secure}".encode()),
        # What an earlier firewall left behind. "cookies" would also clear Stratum's.
        (b"clear-site-data", b'"cache", "storage"'),
        *((b"set-cookie", f"{n}=; Path=/; Max-Age=0".encode("latin-1")) for n, _ in sent if not private(n)),
    ]  # fmt: skip
    return await say(send, 200, "Opening the firewall", "One moment.", headers, '<meta http-equiv="refresh" content="0;url=/">')  # fmt: skip


def outgoing(session, headers, sent):
    ours = base()[0]
    out = [(b"Host", session.origin.removeprefix("https://").encode())]
    for name, value in headers:
        low = name.decode("latin-1").lower()
        if low in HOP or low == "cookie" or low.startswith(PRIVATE):
            continue
        if low in ("origin", "referer"):
            text = value.decode("latin-1")
            if text != ours and not text.startswith(ours + "/"):
                continue
            value = (session.origin + text[len(ours) :]).encode("latin-1")
        out.append((name, value))
    # Stratum's own cookie never reaches the firewall, whatever domain it was set for.
    kept = [v.removeprefix(ASIDE) for n, v in sent if not private(n)]
    if kept:
        out.append((b"Cookie", "; ".join(kept).encode("latin-1")))
    return out


def incoming(session, headers):
    out = []
    for name, value in headers:
        low = name.decode("latin-1").lower()
        if low in HOP or low in DROPPED:
            continue
        if low == "location":
            text = value.decode("latin-1")
            if text == session.origin or text.startswith(session.origin + "/"):
                value = (text[len(session.origin) :] or "/").encode("latin-1")
        elif low == "set-cookie":
            parts = [p.strip() for p in value.decode("latin-1").split(";")]
            if private(parts[0].split("=", 1)[0].strip()):
                parts[0] = ASIDE + parts[0]
            # Only for this address, never for the domain Stratum is in too.
            parts = [p for p in parts if not p.lower().startswith("domain")]
            value = "; ".join(parts).encode("latin-1")
        out.append((name.lower(), value))
    out.append((b"referrer-policy", b"same-origin"))
    return out


async def carry(session, scope, receive, send, sent):
    size = 0

    async def body():
        nonlocal size
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                raise ConnectionError()
            size += len(message.get("body", b""))
            if size > BODY:
                raise ConnectionError()
            if message.get("body"):
                yield message["body"]
            if not message.get("more_body"):
                return

    has = {n for n, _ in scope["headers"]}
    chunked = b"content-length" not in has and b"transfer-encoding" in has
    headers = outgoing(session, scope["headers"], sent)
    if chunked:
        headers.append((b"Transfer-Encoding", b"chunked"))
    target = scope.get("raw_path") or scope["path"].encode()
    if scope["query_string"]:
        target += b"?" + scope["query_string"]
    request = httpcore.Request(
        scope["method"],
        httpcore.URL(
            scheme=b"https",
            host=session.target["address"].encode(),
            port=session.target["port"],
            target=target,
        ),
        headers=headers,
        content=body() if chunked or b"content-length" in has else None,
        extensions={"timeout": {"connect": 12, "read": 120, "write": 60, "pool": 30}},
    )
    began = False
    try:
        response = await session.http.handle_async_request(request)
        try:
            began = True
            await send({"type": "http.response.start", "status": response.status, "headers": incoming(session, response.headers)})  # fmt: skip
            async for block in response.aiter_stream():
                await send({"type": "http.response.body", "body": block, "more_body": True})  # fmt: skip
            await send({"type": "http.response.body", "body": b""})
        finally:
            await response.aclose()
    except drivers.PinMismatch:
        await close(session, "Firewall web page stopped")
        if not began:
            await say(send, 502, "The firewall's certificate changed", "Open it again from Stratum and compare the new fingerprint.")  # fmt: skip
    except (httpcore.NetworkError, httpcore.TimeoutException, httpcore.ProtocolError, OSError):  # fmt: skip
        if not began:
            await say(send, 502, "The firewall did not answer", "Reload the page. If it stays away, open it again from Stratum.")  # fmt: skip
        else:
            raise
