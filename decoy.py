"""Decoys: fake services on a connector's computer that nobody has a reason to touch.

A file share (TCP 445), a sign-in page (TCP 80) and Telnet (TCP 23) that lead nowhere.
Whoever connects is looking around in the network, and Stratum says so (decoys.py on the
server). The connector's computer also holds logs and traffic, so a decoy must be no way
into it. Three programs share the work, and each can do little:

``python decoy.py door``
    The only one on the network. It opens the ports on this computer's private addresses,
    looks at who connects, and carries bytes to the next one without reading them. It may
    open low ports and nothing else, and never connects to anything.
``python decoy.py play``
    Answers like the real services. It has no network at all, no secrets, no files of the
    connector and no rights: it gets one connection's bytes from the door over a Unix
    socket. Taking it over gives an attacker an empty room.
``Link``, inside the connector
    Tells the door which decoys to open, and takes what it noticed to Stratum.

Somebody may type a real password into a decoy. It is never kept, logged or sent on: the
sign-in page's password field is not submitted by a browser, what a request carries
besides its first line is dropped unread, Telnet input is only watched for the Enter key,
and of a Windows sign-in only the names of the account and the computer and the version of
Windows are read, not the proof of its password. What is kept of a visit is when it was,
how long it took, that a sign-in was tried, and words from the fixed lists DID and TOOLS:
never what somebody typed or asked for. Nothing here writes to the disk.
"""

import asyncio
import errno
import json
import logging
import os
import re
import secrets
import socket
import struct
import sys
import threading
import time
from collections import Counter
from contextlib import suppress
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

# What the connector and the door say to each other. A door from another release that
# does not know it answers "old".
FORMAT = 1
SERVICES = {"share": 445, "web": 80, "telnet": 23}
CONTROL = "/run/stratum-decoy/control/door.sock"
STAGE = "/run/stratum-decoy/stage/play.sock"
NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,13}[A-Za-z0-9])?")
ACCOUNT = re.compile(r"[^\x00-\x1f\x7f-\x9f]{1,64}")
PRIVATE = tuple(
    IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)

AT_ONCE = 32  # connections at a time
EACH = 4  # of these, from one address
SECONDS = 60  # a connection lasts at most this long
AMOUNT = 64 * 1024  # and carries at most this many bytes each way
HITS = 200  # different sources and services that wait for the connector
ACCOUNTS = 5  # account names kept per source
FORGOTTEN = 600  # without a word from the connector for this long, the ports are closed
MESSAGE = 256 * 1024
EVERY = 2.0  # how often the connector asks the door

VISITS = 20  # visits described per source and service, the others are only counted
DESCRIBED = 400  # and in one report

# What a visit can be said to have done. The player picks from these; the door lets
# nothing else through, so a request itself never leaves the decoy.
DID = (
    "page",  # opened the sign-in page
    "secrets",  # asked for files that hold passwords or a whole configuration
    "apps",  # asked for the pages of well-known programs
    "devices",  # asked for the pages of routers and cameras with known holes
    "other",  # asked for another page that does not exist
    "old-share",  # speaks only the old, unsafe file sharing (SMB 1)
    "anonymous",  # asked for the file share without an account
    "fast",  # signed in faster than a person types
)
# Programs that say who they are, by a word in what a browser calls itself. In this
# order: many scanners also call themselves a browser.
TOOLS = {
    "nmap": "nmap",
    "masscan": "masscan",
    "zgrab": "zgrab",
    "nikto": "nikto",
    "sqlmap": "sqlmap",
    "nuclei": "nuclei",
    "gobuster": "gobuster",
    "feroxbuster": "feroxbuster",
    "fuzz faster": "ffuf",
    "hydra": "hydra",
    "nessus": "nessus",
    "openvas": "openvas",
    "greenbone": "openvas",
    "qualys": "qualys",
    "powershell": "powershell",
    "python": "python",
    "go-http-client": "go",
    "curl": "curl",
    "wget": "wget",
    "mozilla/": "browser",
}
ASKED_FOR = (
    ("secrets", re.compile(rb"\.env|\.git|\.ssh|id_rsa|passwd|\.\./|%2e%2e|\.(?:bak|sql|old|zip|tar|gz|conf|cfg|ini|ya?ml)$|wp-config|web\.config|backup")),
    ("devices", re.compile(rb"cgi-bin|/hnap1|boaform|gponform|setup\.cgi|/sdk|onvif|/remote/|/dana|webadmin|luci|\.cgi")),
    ("apps", re.compile(rb"wp-|wordpress|phpmyadmin|/pma|/manager|jenkins|/solr|/owa|autodiscover|/api|actuator|/admin|grafana|\.(?:php|jsp|aspx?)$")),
)  # fmt: skip
COMPUTER = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9_-]{0,14})")
SYSTEM = re.compile(r"\d{1,2}\.\d{1,2}\.\d{1,5}")

LOG = logging.getLogger("stratum.decoy")


# ------------------------------------------------------------------ settings


def settings(value):
    """What the server asks for, checked: None, or {services, networks, name}."""
    if value is None:
        return None
    if not isinstance(value, dict):
        raise TypeError("decoys")
    services = value.get("services")
    if not isinstance(services, list) or not set(services) <= set(SERVICES):
        raise ValueError("services")
    networks = value.get("networks")
    if not isinstance(networks, str) or len(networks) > 8192:
        raise ValueError("networks")
    listed = [IPv4Network(n.strip()) for n in networks.split(",") if n.strip()]
    if any(n.prefixlen < 8 for n in listed):
        raise ValueError("networks")
    name = value.get("name")
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise ValueError("name")
    if not services:
        return None
    return {
        "services": [s for s in SERVICES if s in services],
        "networks": ",".join(map(str, listed)),
        "name": name,
    }


def private(address):
    ip = IPv4Address(address)
    return any(ip in n for n in PRIVATE)


def _inside(address, networks):
    ip = IPv4Address(address)
    return any(ip in IPv4Network(n) for n in networks.split(",") if n)


def routed(networks):
    """The private IPv4 addresses this computer has towards the site's networks. A UDP
    socket is only aimed, never used: nothing leaves this computer."""
    found = []
    for item in networks.split(","):
        if not item:
            continue
        network = IPv4Network(item)
        first = network.network_address + (1 if network.num_addresses > 2 else 0)
        with suppress(OSError), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((str(first), 9))
            found.append(s.getsockname()[0])
    return list(dict.fromkeys(a for a in found if private(a)))


def mine(address):
    """Whether this computer has the address, whichever card it is on: only then can a
    socket be bound to it. Nothing is sent."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.bind((address, 0))
        except OSError:
            return False
    return True


def places(networks):
    """Where the decoys listen: this computer's addresses inside the site's networks,
    else the private one it reaches them from. Never a public address."""
    own = routed(networks)
    return [a for a in own if _inside(a, networks)] or own[:1]


# ------------------------------------------------------------------ the door


class Noticed:
    """Who touched which decoy. Added up in memory until the connector has it."""

    def __init__(self):
        self.open: dict[tuple, dict] = {}
        self.batch: dict | None = None
        self.outside = {"count": 0, "last": None}
        self.lost = 0

    def add(self, source, service, port, listed):
        """The entry for this connection, for sign() to go on with."""
        t = int(time.time())
        key = (source, service)
        hit = self.open.get(key)
        if hit is None:
            if len(self.open) >= HITS:
                self.lost += 1
                return {"signins": 0, "accounts": []}
            hit = self.open[key] = {
                "source": source,
                "service": service,
                "port": port,
                "listed": listed,
                "count": 0,
                "signins": 0,
                "accounts": [],
                "first": t,
                "last": t,
            }
        hit["count"] += 1
        hit["last"] = t
        return hit

    def visit(self, source, service, port, listed, seen):
        """A visit ended: what it did. The connection was counted when it began."""
        described = sum(len(h.get("visits", ())) for h in self.open.values())
        hit = self.open.get((source, service))
        if described >= DESCRIBED or len((hit or {}).get("visits", ())) >= VISITS:
            return
        if hit is None:
            hit = self.add(source, service, port, listed)
            hit["count"] = 0
        hit.setdefault("visits", []).append(seen)

    def refused(self):
        self.outside = {"count": self.outside["count"] + 1, "last": int(time.time())}

    def sign(self, source, service, port, listed, account):
        """A sign-in was tried. The connection was counted before, and may be on its
        way to the server already: then this is a new entry with no connection."""
        hit = self.open.get((source, service))
        if hit is None:
            hit = self.add(source, service, port, listed)
            hit["count"] = 0
        hit["signins"] += 1
        hit["last"] = int(time.time())
        if (
            account
            and account not in hit["accounts"]
            and len(hit["accounts"]) < ACCOUNTS
        ):
            hit["accounts"].append(account)

    def give(self, got):
        """The entries to report. The same ones again until the connector has them."""
        if self.batch and got == self.batch["id"]:
            self.batch = None
        if self.batch is None and self.open:
            self.batch = {"id": secrets.token_hex(8), "hits": list(self.open.values())}
            self.open = {}
        return self.batch


def note_of(raw):
    """What the player says about a connection, or None. It may have been taken over,
    so nothing but these two facts gets through."""
    try:
        said = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(said, dict) or said.get("signin") is not True:
        return None
    account = said.get("account")
    if not isinstance(account, str) or not ACCOUNT.fullmatch(account):
        account = None
    return {"account": account}


def fact_of(raw):
    """What the player says a visitor did or is, or None: words from the fixed lists, a
    computer's name and a version, each in its own strict form."""
    try:
        said = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(said, dict):
        return None
    fact = {}
    for key, fits in (
        ("did", lambda v: v in DID),
        ("tool", lambda v: v in TOOLS.values()),
        ("computer", COMPUTER.fullmatch),
        ("system", SYSTEM.fullmatch),
    ):
        value = said.get(key)
        if isinstance(value, str) and fits(value):
            fact[key] = value
    return fact or None


class Door:
    def __init__(self, control=CONTROL, stage=STAGE, ports=None, uid=None):
        self.control, self.stage, self.uid = control, stage, uid
        self.ports = dict(SERVICES if ports is None else ports)
        self.wanted: dict | None = None
        self.own: set[str] = set()
        self.listeners: dict[tuple, asyncio.Server] = {}
        self.failed: dict[str, str] = {}
        self.players: asyncio.Queue = asyncio.Queue(maxsize=16)
        self.active: Counter = Counter()
        self.noticed = Noticed()
        self.heard = time.monotonic()
        self.servers: list = []

    # .......................................................... the connector

    async def answer(self, reader, writer):
        try:
            if self.uid is not None:
                raw = writer.get_extra_info("socket").getsockopt(
                    socket.SOL_SOCKET, socket.SO_PEERCRED, 12
                )
                if struct.unpack("3i", raw)[1] not in (0, self.uid):
                    return
            request = json.loads(await asyncio.wait_for(reader.readline(), 5))
            if not isinstance(request, dict) or request.get("format") != FORMAT:
                reply = {"format": FORMAT, "error": "old"}
            else:
                self.heard = time.monotonic()
                self.own = {a for a in request.get("own") or [] if isinstance(a, str)}
                await self.arrange(settings(request.get("decoys")))
                reply = {"format": FORMAT, **self.status(request.get("got"))}
            writer.write(json.dumps(reply).encode() + b"\n")
            await writer.drain()
        except (OSError, ValueError, TypeError, TimeoutError):
            pass
        finally:
            writer.close()

    def status(self, got):
        listening: dict[str, list] = {}
        for service, address in self.listeners:
            listening.setdefault(service, []).append(address)
        return {
            "listening": listening,
            "failed": self.failed,
            "player": bool(self._waiting() or self.active),
            "outside": self.noticed.outside,
            "lost": self.noticed.lost,
            # From this version on, single visits are described and not only counted.
            "visits": True,
            "batch": self.noticed.give(got),
        }

    async def arrange(self, wanted):
        """Open what is asked for and close the rest. What failed is tried again each
        time the connector asks."""
        self.wanted = wanted
        want = set()
        if wanted:
            addresses = places(wanted["networks"])
            want = {(s, a) for s in wanted["services"] for a in addresses}
        for key in set(self.listeners) - want:
            self.listeners.pop(key).close()
        self.failed = (
            {}
            if not wanted or want
            else dict.fromkeys(wanted["services"], "no-address")
        )
        for service, address in sorted(want - set(self.listeners)):
            try:
                self.listeners[service, address] = await asyncio.start_server(
                    self._visitor(service), address, self.ports[service], backlog=16
                )
            except OSError as problem:
                self.failed[service] = {
                    errno.EADDRINUSE: "in-use",
                    errno.EACCES: "not-allowed",
                    errno.EPERM: "not-allowed",
                }.get(problem.errno or 0, "failed")

    async def forget(self):
        """Nobody takes the news any more: a removed connector leaves no open port."""
        while True:
            await asyncio.sleep(30)
            if self.listeners and time.monotonic() - self.heard > FORGOTTEN:
                await self.arrange(None)

    # ............................................................ the visitors

    def _visitor(self, service):
        async def visit(reader, writer):
            try:
                await self.visit(service, reader, writer)
            except (OSError, ValueError, TimeoutError, asyncio.IncompleteReadError):
                pass
            finally:
                writer.close()

        return visit

    async def visit(self, service, reader, writer):
        source = writer.get_extra_info("peername")[0]
        port = writer.get_extra_info("sockname")[1]
        if source in self.own or mine(source):
            return  # this computer itself: Stratum's own scan of the network
        if not private(source):
            # From the internet, through a port forward or a public address. It gets
            # no answer, and is no sign of somebody inside.
            self.noticed.refused()
            return
        wanted = self.wanted
        if wanted is None:
            return
        listed = _inside(source, wanted["networks"])
        self.noticed.add(source, service, port, listed)
        began, seen = time.monotonic(), self._seen()
        try:
            await self._received(service, port, source, listed, reader, writer, seen)
        finally:
            seen["seconds"] = round(time.monotonic() - began)
            self.noticed.visit(source, service, port, listed, seen)

    def _seen(self):
        return {
            "at": int(time.time()),
            "seconds": 0,
            "answered": False,
            "silent": True,  # connected and said nothing: somebody checks which ports are open
            "signins": 0,
            "did": [],
        }

    async def _received(self, service, port, source, listed, reader, writer, seen):
        if (
            not listed  # noticed, and not played for: only the site's own networks are
            or self.active[source] >= EACH
            or self.active.total() >= AT_ONCE
        ):
            return
        self.active[source] += 1
        try:
            async with asyncio.timeout(SECONDS):
                await self.play(service, port, source, listed, reader, writer, seen)
        finally:
            self.active[source] -= 1
            self.active += Counter()  # drops the zeros

    async def play(self, service, port, source, listed, reader, writer, seen):
        """Carry bytes between the visitor and the player. They are not looked at."""
        stage = await self._player()
        if stage is None:
            return
        said, out = stage
        seen["answered"] = True
        try:
            assert self.wanted is not None
            hello = {"service": service, "name": self.wanted["name"]}
            out.write(json.dumps(hello).encode() + b"\n")

            async def inwards():
                left = AMOUNT
                while left > 0 and (data := await reader.read(min(4096, left))):
                    left -= len(data)
                    # A Telnet program answers the greeting by itself: that is no word.
                    seen["silent"] &= service == "telnet" and data[:1] == b"\xff"
                    out.write(data)
                    await out.drain()
                if left > 0 and out.can_write_eof():
                    out.write_eof()

            async def outwards():
                left, notes = AMOUNT, 20
                while left > 0:
                    kind, size = struct.unpack(">cH", await said.readexactly(3))
                    data = await said.readexactly(size)
                    if kind == b"D":
                        left -= size
                        writer.write(data)
                        await writer.drain()
                    elif kind == b"N" and notes > 0:
                        notes -= 1
                        if note := note_of(data):
                            seen["signins"] += 1
                            seen["account"] = note["account"] or seen.get("account")
                            self.noticed.sign(source, service, port, listed, **note)
                        elif fact := fact_of(data):
                            did = fact.pop("did", None)
                            if did and did not in seen["did"]:
                                seen["did"].append(did)
                            seen.update(fact)

            going = asyncio.create_task(inwards())
            try:
                await outwards()
            finally:
                going.cancel()
                await asyncio.gather(going, return_exceptions=True)
        finally:
            out.close()

    async def _player(self):
        while True:
            try:
                reader, writer = await asyncio.wait_for(self.players.get(), 2)
            except TimeoutError:
                return None
            if not reader.at_eof() and not writer.is_closing():
                return reader, writer
            writer.close()

    def _waiting(self):
        """How many players wait. Those of a player that ended are let go."""
        for _ in range(self.players.qsize()):
            reader, writer = self.players.get_nowait()
            if reader.at_eof() or writer.is_closing():
                writer.close()
            else:
                self.players.put_nowait((reader, writer))
        return self.players.qsize()

    async def ready(self, reader, writer):
        """The player offers itself for the next visitor."""
        self._waiting()
        try:
            self.players.put_nowait((reader, writer))
        except asyncio.QueueFull:
            writer.close()

    async def start(self):
        for path, handler in ((self.control, self.answer), (self.stage, self.ready)):
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            Path(path).unlink(missing_ok=True)
            self.servers.append(
                await asyncio.start_unix_server(handler, path, limit=MESSAGE)
            )
            # Who gets here is decided by who has the folder, and by the uid above.
            os.chmod(path, 0o666)
        self.servers.append(asyncio.create_task(self.forget()))

    async def stop(self):
        await self.arrange(None)
        for server in self.servers:
            server.cancel() if isinstance(server, asyncio.Task) else server.close()
        while not self.players.empty():
            self.players.get_nowait()[1].close()


# ------------------------------------------------------------------ the player


class Room:
    """One visitor, as the player sees it: bytes, and two facts to tell."""

    def __init__(self, reader, writer):
        self.reader, self.writer = reader, writer

    async def say(self, data):
        for i in range(0, len(data), 32768):
            part = data[i : i + 32768]
            self.writer.write(struct.pack(">cH", b"D", len(part)) + part)
        await self.writer.drain()

    async def signed(self, account=None):
        await self._note({"signin": True, "account": account})

    async def fact(self, **said):
        """did, tool, computer or system: see fact_of."""
        if said := {k: v for k, v in said.items() if v}:
            await self._note(said)

    async def _note(self, said):
        note = json.dumps(said).encode()
        self.writer.write(struct.pack(">cH", b"N", len(note)) + note)
        await self.writer.drain()

    async def drop(self):
        """Take what still comes, so that the visitor gets the answer. Not looked at."""
        with suppress(TimeoutError):
            async with asyncio.timeout(1):
                while await self.reader.read(4096):
                    pass


# The password field has no name, so a browser does not send what is typed there.
PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{name}</title>
<style>body{{font:14px sans-serif;background:#e8ecf0;margin:0}}main{{width:300px;margin:12vh auto;
background:#fff;border:1px solid #c3ccd5;padding:24px}}h1{{font-size:18px;margin:0 0 16px}}
label{{display:block;margin:0 0 12px}}input{{display:block;width:100%;box-sizing:border-box;
padding:6px;margin-top:4px}}p{{color:#a02020}}</style></head><body><main><h1>{name}</h1>{note}
<form method="post" action="/login" autocomplete="off"><label>User name<input autocomplete="off"></label>
<label>Password<input type="password" autocomplete="off"></label><button>Sign in</button></form>
</main></body></html>"""


def asked_for(target):
    """The kind of page that was asked for. The address itself goes no further."""
    path = target.partition(b"?")[0].lower()
    if path in (b"/", b"", b"/login", b"/favicon.ico", b"/robots.txt"):
        return "page"
    return next((kind for kind, rule in ASKED_FOR if rule.search(path)), "other")


def tool_of(head):
    """The program in a request's User-Agent, when it is one of TOOLS."""
    found = re.search(rb"\nuser-agent:([^\r\n]{0,300})", head.lower())
    line = found[1].decode("latin-1") if found else ""
    return next((tool for word, tool in TOOLS.items() if word in line), None)


async def web(room, name):
    head = b""
    while b"\r\n\r\n" not in head and len(head) < 8192:
        data = await room.reader.read(1024)
        if not data:
            break
        head += data
    first, _, rest = head.partition(b"\r\n")
    method = first.split(b" ", 1)[0]
    # A sign-in is a form that was sent, or a header with credentials. That it is there
    # is all that is looked at.
    tried = method == b"POST" or b"\nauthorization:" in b"\n" + rest.lower()
    did = asked_for((first.split(b" ") + [b""])[1])
    tool = tool_of(b"\n" + rest)
    del head, first, rest
    if not re.fullmatch(rb"[A-Z]{3,10}", method):
        return
    await room.fact(did=did, tool=tool)
    if tried:
        await room.signed()
        await asyncio.sleep(1)
    note = "<p>The user name or password is not correct.</p>" if tried else ""
    page = PAGE.format(name=name, note=note).encode()
    await room.say(
        b"HTTP/1.1 200 OK\r\nServer: httpd\r\nContent-Type: text/html; charset=utf-8\r\n"
        b"Cache-Control: no-store\r\nConnection: close\r\nContent-Length: "
        + str(len(page)).encode()
        + b"\r\n\r\n"
        + (b"" if method == b"HEAD" else page)
    )
    await room.drop()


async def _enter(room):
    """Wait for the Enter key. What was typed is not kept. False: the visitor left."""
    for _ in range(512):
        data = await room.reader.read(256)
        if not data:
            return False
        if b"\r" in data or b"\n" in data:
            return True
    return False


FAST = 1.2  # seconds for a name and a password: less than anybody needs to type them


async def telnet(room, name):
    # The server echoes and suppresses go-ahead, like the real one.
    await room.say(b"\xff\xfb\x01\xff\xfb\x03\r\n" + name.encode() + b"\r\n")
    for _ in range(3):
        await room.say(b"\r\nlogin: ")
        began = time.monotonic()
        if not await _enter(room):
            return
        await room.say(b"\r\nPassword: ")
        if not await _enter(room):
            return
        await room.signed()
        if time.monotonic() - began < FAST:
            await room.fact(did="fast")
        await asyncio.sleep(2)
        await room.say(b"\r\nLogin incorrect\r\n")


# SMB 2 as in [MS-SMB2], up to a refused sign-in. Nothing after it exists.
MORE, REFUSED = 0xC0000016, 0xC000006D
NTLM = b"NTLMSSP\0"
DIALECTS = (0x0302, 0x0300, 0x0210, 0x0202)


def der(tag, *parts):
    body = b"".join(parts)
    size = len(body)
    if size < 128:
        return bytes([tag, size]) + body
    length = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(length)]) + length + body


NTLM_OID = der(0x06, bytes.fromhex("2b06010401823702020a"))
SPNEGO_OID = der(0x06, bytes.fromhex("2b0601050502"))


def offer():
    """The one way to sign in: NTLM."""
    kinds = der(0xA0, der(0x30, NTLM_OID))
    return der(0x60, SPNEGO_OID, der(0xA0, der(0x30, kinds)))


def challenge(name, bare=False):
    """An NTLM challenge. The answer to it is never read, so it proves nothing.
    bare: for a client that leaves out the wrapping."""
    wide = name.upper().encode("utf-16-le")
    info = b"".join(
        struct.pack("<HH", kind, len(wide)) + wide for kind in (2, 1, 4, 3)
    ) + struct.pack("<HH", 0, 0)
    flags = 0x628A8205  # Unicode, NTLM, target is a server, extended security, version
    start = 56
    message = (
        NTLM
        + struct.pack("<I", 2)
        + struct.pack("<HHI", len(wide), len(wide), start)
        + struct.pack("<I", flags)
        + secrets.token_bytes(8)
        + bytes(8)
        + struct.pack("<HHI", len(info), len(info), start + len(wide))
        + bytes([10, 0, 0x63, 0x45, 0, 0, 0, 15])
        + wide
        + info
    )
    if bare:
        return message
    return der(
        0xA1,
        der(
            0x30,
            der(0xA0, der(0x0A, b"\x01")),
            der(0xA1, NTLM_OID),
            der(0xA2, der(0x04, message)),
        ),
    )


def account_of(token):
    """DOMAIN\\name from the last message of an NTLM sign-in, "" when it is anonymous.
    The message also holds the proof of the password. That part is not touched."""

    def field(at):
        size, _, start = struct.unpack_from("<HHI", token, at)
        if size > 512 or start + size > len(token):
            raise ValueError("ntlm")
        return token[start : start + size].decode("utf-16-le", "replace")

    domain, user = field(28), field(36)
    if not user:
        return ""
    shown = f"{domain}\\{user}" if domain else user
    return re.sub(r"[\x00-\x1f\x7f-\x9f]", "", shown)[:64]


def caller_of(token):
    """The computer's name and version of Windows that an NTLM message mentions, as
    {computer, system}. It is what the program says about itself, so it can be untrue."""
    kind = struct.unpack_from("<I", token, 8)[0]
    # (flags, version, computer's name) in a hello and in a sign-in.
    flags, version, name = (12, 32, None) if kind == 1 else (60, 64, 44)
    out = {}
    with suppress(struct.error):
        if struct.unpack_from("<I", token, flags)[0] & 0x02000000:
            major, minor, build = struct.unpack_from("<BBH", token, version)
            if major:
                out["system"] = f"{major}.{minor}.{build}"
    with suppress(struct.error):
        if name:
            size, _, start = struct.unpack_from("<HHI", token, name)
            if 0 < size <= 30 and start + size <= len(token):
                said = token[start : start + size].decode("utf-16-le", "replace")
                if COMPUTER.fullmatch(said):
                    out["computer"] = said
    return out


def smb(command, request, status, body, session=0):
    """A response. request: the start of the message it answers, None for an old hello."""
    number, process = (
        (struct.unpack_from("<Q", request, 24)[0], request[32:36])
        if request
        else (0, bytes(4))
    )
    head = (
        b"\xfeSMB"
        + struct.pack("<HHIHHII", 64, 0, status, command, 1, 1, 0)
        + struct.pack("<Q", number)
        + process
        + bytes(4)
        + struct.pack("<Q", session)
        + bytes(16)
    )
    return struct.pack(">I", 64 + len(body)) + head + body


def filetime():
    return int((time.time() + 11644473600) * 10_000_000)


def agree(request, dialect, guid):
    blob = offer()
    body = (
        struct.pack("<HHHH", 65, 1, dialect, 0)
        + guid
        + struct.pack("<IIII", 0, 65536, 65536, 65536)
        + struct.pack("<QQ", filetime(), 0)
        + struct.pack("<HHI", 64 + 64, len(blob), 0)
        + blob
    )
    return smb(0, request, 0, body)


async def share(room, name):
    guid, session = secrets.token_bytes(16), int.from_bytes(secrets.token_bytes(4))
    for _ in range(12):
        size = int.from_bytes(await room.reader.readexactly(4))
        if not 32 <= size <= 16384:
            return
        frame = await room.reader.readexactly(size)
        if frame[:4] == b"\xffSMB":
            # An old hello that also offers SMB 2: go on with that, or not at all.
            if frame[4] != 0x72 or b"SMB 2." not in frame:
                await room.fact(did="old-share")
                return
            wild = b"SMB 2.???" in frame
            await room.say(agree(None, 0x02FF if wild else 0x0202, guid))
            continue
        if frame[:4] != b"\xfeSMB" or size < 72:
            return
        command = struct.unpack_from("<H", frame, 12)[0]
        if command == 0:
            count = struct.unpack_from("<H", frame, 66)[0]
            if count > 64 or size < 100 + 2 * count:
                return
            offered = struct.unpack_from(f"<{count}H", frame, 100)
            dialect = next((d for d in DIALECTS if d in offered), None)
            if dialect is None:
                return
            await room.say(agree(frame, dialect, guid))
        elif command == 1:
            at = frame.find(NTLM, 64)
            kind = (
                struct.unpack_from("<I", frame, at + 8)[0]
                if at > 0 and at + 12 <= size
                else 0
            )
            if kind == 1:
                await room.fact(**caller_of(frame[at:]))
                blob = challenge(name, struct.unpack_from("<H", frame, 76)[0] == at)
                body = struct.pack("<HHHH", 9, 0, 72, len(blob)) + blob
                await room.say(smb(1, frame, MORE, body, session))
                continue
            if kind == 3:
                account = account_of(frame[at:])
                await room.fact(**caller_of(frame[at:]))
                if account:
                    await room.signed(account)
                else:
                    await room.fact(did="anonymous")
            request = frame[:64]
            del frame
            body = struct.pack("<HBBI", 9, 0, 0, 0) + b"\0"
            await room.say(smb(1, request, REFUSED, body, session))
            await room.drop()
            return
        else:
            return


PLAYS = {"share": share, "web": web, "telnet": telnet}


async def perform(path, seat):
    """Wait at the door for one visitor and play for it."""
    reader, writer = await asyncio.open_unix_connection(path, limit=MESSAGE)
    try:
        hello = await reader.readline()
        if not hello:
            await asyncio.sleep(0.5)  # the door went away
            return
        seat.release()  # somebody else waits from here on
        said = json.loads(hello)
        async with asyncio.timeout(SECONDS):
            await PLAYS[said["service"]](Room(reader, writer), said["name"])
    except (
        OSError,
        ValueError,
        KeyError,
        TimeoutError,
        struct.error,
        asyncio.IncompleteReadError,
    ):
        pass
    finally:
        writer.close()


class Seat:
    """One place in the row of waiting players: given back once, whatever happens."""

    def __init__(self, waiting):
        self.waiting, self.taken = waiting, True

    def release(self):
        if self.taken:
            self.taken = False
            self.waiting.release()


async def _sit(path, seat):
    try:
        await perform(path, seat)
    except OSError:
        await asyncio.sleep(1)  # the door is not there yet
    finally:
        seat.release()


async def play(path=STAGE, idle=4):
    waiting = asyncio.Semaphore(idle)
    tasks: set[asyncio.Task] = set()
    while True:
        await waiting.acquire()
        task = asyncio.create_task(_sit(path, Seat(waiting)))
        tasks.add(task)
        task.add_done_callback(tasks.discard)


# ------------------------------------------------------------------ the connector


def ask(path, request, timeout=5):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect(path)
        s.sendall(json.dumps(request).encode() + b"\n")
        data = b""
        while not data.endswith(b"\n"):
            part = s.recv(65536)
            if not part or len(data) > MESSAGE:
                raise ValueError("answer")
            data += part
    answer = json.loads(data)
    if not isinstance(answer, dict):
        raise TypeError("answer")
    return answer


class Link:
    """The connector's side: a thread asks the door every two seconds. What the door
    noticed stays here, in memory, until the server has it."""

    AGAIN = 60  # seconds between reports when nothing changed

    def __init__(self, path=None):
        self.path = path or os.getenv("CONNECTOR_DECOY_SOCKET", CONTROL)
        self.lock = threading.Lock()
        self.wake = threading.Event()
        self.wanted: dict | None = None
        self.status: dict | None = None
        self.batch: dict | None = None
        self.got = None
        self.told: dict | None = None
        self.at = 0.0
        self.thread: threading.Thread | None = None
        self.closed = False

    def configure(self, wanted):
        """The checked settings, or None for no decoys."""
        with self.lock:
            if wanted == self.wanted and self.thread is not None:
                return
            self.wanted = wanted
            self.told = None
        if self.thread is None and (wanted or os.path.exists(self.path)):
            self.thread = threading.Thread(target=self._run, daemon=True)
            self.thread.start()
        self.wake.set()

    def _run(self):
        while not self.closed:
            self.look()
            self.wake.wait(EVERY)
            self.wake.clear()

    def look(self):
        """One question to the door."""
        with self.lock:
            wanted, got = self.wanted, self.got
        try:
            own = routed(wanted["networks"]) if wanted else []
            said = ask(
                self.path, {"format": FORMAT, "decoys": wanted, "got": got, "own": own}
            )
            if said.get("error") or said.get("format") != FORMAT:
                status, batch = {"state": "old"}, None
            else:
                status = {
                    "state": "ready" if said.get("player") else "no-player",
                    **{k: said.get(k) for k in ("listening", "failed", "outside", "lost")},
                    "visits": bool(said.get("visits")),
                }  # fmt: skip
                batch = said.get("batch")
        except FileNotFoundError:
            status, batch = {"state": "absent"}, None
        except (OSError, ValueError, TypeError):
            status, batch = {"state": "failed"}, None
        with self.lock:
            if wanted == self.wanted:
                self.status = status
            if batch and batch.get("id") != self.got:
                self.batch = batch

    def message(self):
        """What to tell the server now, or None."""
        with self.lock:
            if self.status is None or (self.wanted is None and self.batch is None):
                return None
            t = time.monotonic()
            if not self.batch and self.status == self.told and t - self.at < self.AGAIN:
                return None
            return {**self.status, "now": int(time.time()), "batch": self.batch}

    def delivered(self, sent):
        with self.lock:
            self.told = {k: v for k, v in sent.items() if k not in ("now", "batch")}
            self.at = time.monotonic()
            if sent["batch"]:
                self.got = sent["batch"]["id"]
                if self.batch and self.batch["id"] == self.got:
                    self.batch = None

    def close(self):
        self.closed = True
        self.wake.set()


async def door():
    uid = os.getenv("DECOY_CONNECTOR_UID", "")
    it = Door(uid=int(uid) if uid.isdecimal() else None)
    await it.start()
    await asyncio.Event().wait()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    # Never a traceback: it could show what a visitor sent.
    logging.getLogger("asyncio").disabled = True
    if sys.argv[1:] == ["door"]:
        asyncio.run(door())
    elif sys.argv[1:] == ["play"]:
        asyncio.run(play())
    else:
        sys.exit("Usage: python decoy.py door | play")
