"""DNS for a site, answered beside its connector, without the names on the threat lists.

``python dns_block.py`` is a small program of its own, not part of the connector. A site
that uses it depends on it for every connection, so it goes on without the connector and
without the server: the settings and the last list are on its own disk, and it reads them
before it opens the port. The connector (``Link`` below) hands it new settings and lists
over a Unix socket and takes back what was blocked.

What happens to a question, in this order:

1. A name in one of the site's own domains goes to the DNS server the site has for that
   domain and nowhere else, listed or not. If that server is away the answer is an error,
   never a question to the internet.
2. A name on the list, or under a listed name, does not exist (NXDOMAIN). The same goes
   for a name whose answer leads to a listed one (CNAME).
3. Addresses and endings that only mean something inside go to the site's own servers, or
   do not exist.
4. Everything else goes to the site's forwarders and is remembered as long as it says.

Without a list nothing is blocked and everything is answered: losing the list must not
take the site's internet along. Only private addresses get an answer, and it listens only
on this computer's private addresses, so it can never serve the internet.

It keeps the names it blocked and who asked for them until the connector has them. Of
every other question it keeps a number. Nothing about a question is written to disk.

Standard library only: on a Linux service it runs with "python -I" from the install.
"""

import array
import asyncio
import bisect
import errno
import functools
import hashlib
import heapq
import ipaddress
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
import zlib
from collections import Counter, OrderedDict
from contextlib import suppress
from pathlib import Path

# What the connector and this program say to each other. A program from another release
# that does not know it answers "old".
FORMAT = 1
PORT = 53
CONTROL = "/run/stratum-dns/control.sock"
STATE = "/var/lib/stratum-dns"
PRIVATE = tuple(
    ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)
NAME = re.compile(
    r"(?=.{1,253}$)[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
    r"(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)*"
)
_SHA = re.compile(r"[0-9a-f]{64}")
# Always blocked, so that somebody can see the whole way work without a bad name.
TEST = "stratum-dns-test.example"
# Firefox asks for this name. While it does not exist, Firefox leaves DNS to the network
# instead of asking a server on the internet itself.
CANARY = "use-application-dns.net"
# Endings nobody on the internet can answer (RFC 6761, 6762, 8375 and ICANN's .internal).
INSIDE = (
    "local",
    "localhost",
    "localdomain",
    "internal",
    "lan",
    "home.arpa",
    "intranet",
)

SERVERS = 4  # forwarders, and DNS servers per own domain
ZONES = 100
MAX_PACKED = 48 * 1024 * 1024
MAX_PLAIN = 128 * 1024 * 1024
MESSAGE = 1024 * 1024
UDP_SIZE = 1232  # what gets through every network in one piece
TRIES = (1.0, 2.0)  # seconds a server has, in the first and the second round
PATIENCE = 4.5  # seconds for one question; Windows waits 5 for a forwarder
RESTS = 30  # a server that did not answer twice is asked last for this long
LOOK = 60  # seconds without a question to a server before it is tried
CACHED = 8000  # answers remembered
CACHED_SIZE = 2048
CACHED_FOR = 3600
BLOCKED_FOR = 60  # seconds a client remembers that a name is blocked
AT_ONCE = 1500  # questions under way
EACH = 300  # of these, from one address: a DNS server asks for all its clients
CONNECTIONS = 200
HITS = 2000  # pairs of client and name that wait for the connector
CLIENTS = 5000
REPORT = 20  # seconds between two reports of blocked names
EVERY = 5.0  # how often the connector asks

A_CNAME, A_SOA, A_OPT = 5, 6, 41
NOERROR, FORMERR, SERVFAIL, NXDOMAIN, NOTIMP, REFUSED = range(6)

LOG = logging.getLogger("stratum.dns")


# ------------------------------------------------------------------ settings


def tidy(name):
    """A domain name the way it is compared, or ValueError."""
    if not isinstance(name, str):
        raise TypeError("name")
    name = name.strip().rstrip(".").lower()
    if not NAME.fullmatch(name):
        raise ValueError("name")
    return name


def _servers(value):
    if not isinstance(value, list) or not 0 < len(value) <= SERVERS:
        raise ValueError("servers")
    out = []
    for item in value:
        ip = ipaddress.IPv4Address(item)
        if ip.is_multicast or ip.is_unspecified or ip.is_loopback or ip.is_reserved:
            raise ValueError("servers")
        out.append(str(ip))
    return list(dict.fromkeys(out))


def settings(value):
    """What the server asks for, checked: None (off), or {forward, zones, networks, list}."""
    if value is None:
        return None
    if not isinstance(value, dict):
        raise TypeError("dns")
    zones = value.get("zones")
    if not isinstance(zones, dict) or len(zones) > ZONES:
        raise ValueError("zones")
    networks = value.get("networks")
    if not isinstance(networks, str) or len(networks) > 8192:
        raise ValueError("networks")
    listed = [
        ipaddress.IPv4Network(n.strip()) for n in networks.split(",") if n.strip()
    ]
    item = value.get("list")
    if item is not None:
        if not isinstance(item, dict):
            raise TypeError("list")
        sha, size, items = item.get("sha256"), item.get("size"), item.get("items")
        if not isinstance(sha, str) or not _SHA.fullmatch(sha):
            raise ValueError("list")
        if type(size) is not int or not 0 < size <= MAX_PACKED:
            raise ValueError("list")
        if type(items) is not int or items < 0:
            raise ValueError("list")
        item = {"sha256": sha, "size": size, "items": items}
    return {
        "forward": _servers(value.get("forward")),
        "zones": {tidy(k): _servers(v) for k, v in zones.items()},
        "networks": ",".join(map(str, listed)),
        "list": item,
    }


@functools.lru_cache(maxsize=8192)
def private(address):
    try:
        ip = ipaddress.IPv4Address(address)
    except ValueError:
        return False
    return any(ip in n for n in PRIVATE)


def places(networks):
    """Where to listen: this computer's private addresses inside the site's networks,
    else the one it reaches them from. A UDP socket is only aimed: nothing is sent."""
    listed = [ipaddress.IPv4Network(n) for n in networks.split(",") if n]
    found = []
    for network in listed:
        first = network.network_address + (1 if network.num_addresses > 2 else 0)
        with suppress(OSError), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((str(first), 9))
            found.append(s.getsockname()[0])
    own = [a for a in dict.fromkeys(found) if private(a)]
    inside = [a for a in own if any(ipaddress.IPv4Address(a) in n for n in listed)]
    return inside or own[:1]


# ------------------------------------------------------------------ the list


def _mark(name):
    return int.from_bytes(hashlib.blake2b(name.encode(), digest_size=8).digest(), "big")


def parents(name):
    """The name and every name above it."""
    parts = name.split(".")
    return (".".join(parts[i:]) for i in range(len(parts)))


class Names:
    """A list of names in 8 bytes each: a million of them take 8 MB instead of 100."""

    def __init__(self, marks=()):
        self.marks = array.array("Q", marks)

    def __len__(self):
        return len(self.marks)

    def _has(self, name):
        mark = _mark(name)
        at = bisect.bisect_left(self.marks, mark)
        return at < len(self.marks) and self.marks[at] == mark

    def find(self, name):
        """The listed name that covers this one, or None."""
        return next((n for n in parents(name) if self._has(n)), None)


def unpack(data, sha, size):
    """The names in a packed list whose checksum is right. Runs beside the answers, so
    nothing here holds the interpreter for long: sorted in parts, then merged."""
    if len(data) != size or hashlib.sha256(data).hexdigest() != sha:
        raise ValueError("checksum")
    engine, rest, total = zlib.decompressobj(31), b"", 0
    parts: list[array.array] = []
    marks: list[int] = []
    left = data
    try:
        while not engine.eof:
            block = engine.decompress(left, 256 * 1024)
            left = engine.unconsumed_tail
            if not block and not left and not engine.eof:
                raise ValueError("incomplete")
            total += len(block)
            if total > MAX_PLAIN:
                raise ValueError("too large")
            *lines, rest = (rest + block).split(b"\n")
            marks += [_mark(n.decode("ascii")) for n in lines if n]
            if len(marks) >= 50_000:
                parts.append(array.array("Q", sorted(marks)))
                marks = []
    except zlib.error:
        raise ValueError("damaged") from None
    if rest:
        marks.append(_mark(rest.decode("ascii")))
    parts.append(array.array("Q", sorted(marks)))
    return Names(heapq.merge(*parts))


# ------------------------------------------------------------------ messages


class Bad(ValueError):
    """Bytes that are no DNS message."""


def read_name(data, at):
    """(name in lower case, where the next field starts)."""
    parts, end, jumps = [], None, 0
    while True:
        if at >= len(data):
            raise Bad
        size = data[at]
        if size >= 0xC0:
            if at + 1 >= len(data) or jumps > 40:
                raise Bad
            end = at + 2 if end is None else end
            at, jumps = (size & 0x3F) << 8 | data[at + 1], jumps + 1
        elif size > 63:
            raise Bad
        elif size == 0:
            name = b".".join(parts).lower().decode("latin-1")
            if len(name) > 253:
                raise Bad
            return name, at + 1 if end is None else end
        else:
            label = data[at + 1 : at + 1 + size]
            if len(label) != size or len(parts) > 127:
                raise Bad
            # A dot inside a label is not the dot between two labels.
            parts.append(label.replace(b".", b"\x00"))
            at += 1 + size


def records(data, at, counts):
    """(section, start, type, class, where the TTL is, where the content is, end)."""
    for section, count in enumerate(counts):
        for _ in range(count):
            start = at
            _, at = read_name(data, at)
            if at + 10 > len(data):
                raise Bad
            kind, group, _, size = struct.unpack_from(">HHIH", data, at)
            if at + 10 + size > len(data):
                raise Bad
            yield section, start, kind, group, at + 4, at + 10, at + 10 + size
            at += 10 + size


class Question:
    """What a client asked. ``wrong`` is the error to answer instead, or None."""

    def __init__(self, raw):
        if len(raw) < 12:
            raise Bad
        self.id, flags, questions, *counts = struct.unpack_from(">6H", raw)
        if flags & 0x8000:
            raise Bad  # an answer: two servers must not answer each other forever
        self.flags = flags & 0x0110  # RD and CD go back as they came
        self.checking = bool(flags & 0x0010)
        self.edns, self.size, self.dnssec, self.section = False, 512, False, b""
        self.name, self.kind, self.wrong = "", 0, None
        if flags & 0x7800:
            self.wrong = NOTIMP
            return
        try:
            if questions != 1:
                raise Bad
            self.name, at = read_name(raw, 12)
            if at + 4 > len(raw) or at != 13 + len(self.name) + bool(self.name):
                raise Bad  # cut off, or a name that points somewhere
            self.kind, group = struct.unpack_from(">HH", raw, at)
            self.section = bytes(raw[12 : at + 4])
            for _, _, kind, size, ttl, _, _ in records(raw, at + 4, counts):
                if kind == A_OPT:
                    self.edns = True
                    self.size = max(512, min(size, UDP_SIZE))
                    self.dnssec = bool(raw[ttl + 2] & 0x80)
        except Bad:
            self.wrong, self.section = FORMERR, b""
            return
        if group != 1 or self.kind in (
            251,
            252,
        ):  # not the internet, or a zone transfer
            self.wrong = REFUSED

    def options(self, reason=None):
        """The EDNS record of an answer, with why it was refused (RFC 8914)."""
        if not self.edns:
            return b""
        option = b"" if reason is None else struct.pack(">HHH", 15, 2, reason)
        flags = 0x8000 if self.dnssec else 0
        return (
            struct.pack(">BHHHHH", 0, A_OPT, UDP_SIZE, 0, flags, len(option)) + option
        )

    def error(self, code, reason=None, authority=b""):
        extra = self.options(reason)
        return (
            struct.pack(
                ">6H",
                self.id,
                0x8080 | self.flags | code,
                bool(self.section),
                0,
                bool(authority),
                bool(extra),
            )
            + self.section
            + authority
            + extra
        )

    def missing(self, reason=None):
        """The name does not exist, to be remembered for a minute."""
        source = b"\x07stratum\x07invalid\x00\x00"
        source += struct.pack(">5I", 1, 3600, 600, 86400, BLOCKED_FOR)
        record = b"\xc0\x0c" + struct.pack(">HHIH", A_SOA, 1, BLOCKED_FOR, len(source))
        return self.error(NXDOMAIN, reason, record + source)

    def ask(self, number, edns=True):
        """The question for a forwarder: this one, without anything else a client sent."""
        head = struct.pack(
            ">6H", number, 0x0100 | (0x0010 if self.checking else 0), 1, 0, 0, int(edns)
        )
        if not edns:
            return head + self.section
        flags = 0x8000 if self.dnssec else 0
        return (
            head
            + self.section
            + struct.pack(">BHHHHH", 0, A_OPT, UDP_SIZE, 0, flags, 0)
        )


def probe(name, kind):
    """A question of our own, to see whether a server answers."""
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".") if name)
    return Question(
        struct.pack(">6H", 0, 0x0100, 1, 0, 0, 0)
        + labels
        + b"\0"
        + struct.pack(">HH", kind, 1)
    )


class Answer:
    """A forwarder's answer, taken apart far enough to be passed on and remembered."""

    def __init__(self, raw, question, now):
        if len(raw) < 12:
            raise Bad
        _, self.flags, asked, *counts = struct.unpack_from(">6H", raw)
        if not self.flags & 0x8000:
            raise Bad
        self.code = self.flags & 15
        self.at, self.short = now, bool(self.flags & 0x0200)
        self.aliases: list[str] = []
        self.ttls: list[int] = []
        self.options = False
        name, at = read_name(raw, 12) if asked == 1 else ("", 12)
        if (
            asked != 1
            or name != question.name
            or raw[at : at + 4] != question.section[-4:]
            or at + 4 != 12 + len(question.section)
        ):
            # A server that cannot read a question may leave it out of its answer.
            if asked == 0 and self.code in (FORMERR, SERVFAIL, NOTIMP, REFUSED):
                self.data, self.keep = b"", 0
                return
            raise Bad
        lives, negative = [], None
        cut = None
        for section, start, kind, _, ttl, content, end in records(raw, at + 4, counts):
            if kind == A_OPT:
                if raw[ttl]:  # the upper half of an error code
                    raise Bad
                cut, self.options = (start, end), True
                continue
            self.ttls.append(ttl)
            life = struct.unpack_from(">I", raw, ttl)[0]
            if section == 0:
                lives.append(life)
                if kind == A_CNAME:
                    self.aliases.append(read_name(raw, content)[0])
            elif section == 1 and kind == A_SOA and end - content >= 22:
                negative = min(life, struct.unpack_from(">I", raw, end - 4)[0])
        if cut and cut[1] == len(raw):
            # Between two neighbours only: every client gets an EDNS record of its own.
            raw = raw[: cut[0]]
            raw = raw[:10] + struct.pack(">H", counts[2] - 1) + raw[12:]
            self.options = False
        self.data = bytes(raw)
        if self.code == NXDOMAIN or not lives:
            lives.append(negative or 0)
        usable = self.code in (NOERROR, NXDOMAIN) and not self.short
        self.keep = min(CACHED_FOR, *lives) if usable else 0

    def to(self, question, now, udp):
        """The bytes for one client."""
        if not self.data:
            return question.error(self.code)
        out = bytearray(self.data)
        struct.pack_into(
            ">HH", out, 0, question.id, (self.flags & ~0x0110) | question.flags | 0x0080
        )
        # The client's own spelling of the name: some check that it comes back.
        out[12 : 12 + len(question.section)] = question.section
        if age := int(now - self.at):
            for at in self.ttls:
                left = max(0, struct.unpack_from(">I", out, at)[0] - age)
                struct.pack_into(">I", out, at, left)
        if question.edns and not self.options:
            struct.pack_into(">H", out, 10, struct.unpack_from(">H", out, 10)[0] + 1)
            out += question.options()
        if udp and len(out) > question.size:
            extra = question.options()  # too long: the client asks again over TCP
            head = struct.unpack_from(">H", out, 2)[0] | 0x0200
            return (
                struct.pack(">6H", question.id, head, 1, 0, 0, bool(extra))
                + question.section
                + extra
            )
        return bytes(out)


# ------------------------------------------------------------------ the forwarders


class _One(asyncio.DatagramProtocol):
    def __init__(self, done, number):
        self.done, self.number = done, struct.pack(">H", number)

    def datagram_received(self, data, addr):
        # The socket is connected, so only the server's own address gets here.
        if data[:2] == self.number and not self.done.done():
            self.done.set_result(data)

    def error_received(self, exc):
        if not self.done.done():
            self.done.set_exception(exc)


async def over_udp(server, port, question, number, wait, edns):
    loop = asyncio.get_running_loop()
    done = loop.create_future()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: _One(done, number), remote_addr=(server, port)
    )
    try:
        transport.sendto(question.ask(number, edns))
        return await asyncio.wait_for(done, wait)
    finally:
        transport.close()


async def over_tcp(server, port, question, number, wait, edns):
    async with asyncio.timeout(wait):
        reader, writer = await asyncio.open_connection(server, port)
        try:
            data = question.ask(number, edns)
            writer.write(struct.pack(">H", len(data)) + data)
            await writer.drain()
            size = struct.unpack(">H", await reader.readexactly(2))[0]
            data = await reader.readexactly(size)
            if data[:2] != struct.pack(">H", number):
                raise Bad
            return data
        finally:
            writer.close()


# ------------------------------------------------------------------ the resolver


class Noticed:
    """What was blocked and for whom, in memory until the connector has it."""

    def __init__(self):
        self.open: dict[tuple, dict] = {}
        self.counts: Counter = Counter()
        self.batch: dict | None = None
        self.given = 0.0

    def add(self, client, name, listed, via):
        t = int(time.time())
        # Per hour, as they are stored.
        key = (t // 3600, client, name)
        hit = self.open.get(key)
        if hit is None:
            if len(self.open) >= HITS:
                self.counts["lost"] += 1
                return
            hit = self.open[key] = {
                "client": client,
                "name": name,
                "listed": listed,
                "via": via,
                "count": 0,
                "first": t,
                "last": t,
            }
        hit["count"] += 1
        hit["last"] = t

    def give(self, got):
        """The same report again until the connector has it."""
        if self.batch and got == self.batch["id"]:
            self.batch = None
        moment = time.monotonic()
        if self.batch is None and self.counts and moment - self.given >= REPORT:
            self.given = moment
            self.batch = {
                "id": secrets.token_hex(8),
                "counts": dict(self.counts),
                "hits": list(self.open.values()),
            }
            self.open, self.counts = {}, Counter()
        return self.batch


class Resolver:
    def __init__(self, port=PORT, tries=TRIES):
        self.port, self.tries = port, tries
        self.forward: list[str] = []
        self.zones: dict[str, list[str]] = {}
        self.inside: list[str] = []
        self.own: set[str] = set()  # this computer's addresses
        self.names = Names()
        self.cache: OrderedDict[tuple, Answer] = OrderedDict()
        self.asking: dict[tuple, asyncio.Task] = {}
        self.health: dict[str, dict] = {}
        self.lacks: dict[tuple[str, str], bool] = {}  # (domain, its server)
        self.compared = 0.0
        self.noticed = Noticed()
        self.clients: OrderedDict[str, float] = OrderedDict()

    def configure(self, wanted):
        self.forward = wanted["forward"]
        self.zones = wanted["zones"]
        self.inside = list(dict.fromkeys(s for z in self.zones.values() for s in z))
        known = {*self.forward, *self.inside}
        self.health = {s: h for s, h in self.health.items() if s in known}
        self.lacks, self.compared = {}, 0.0
        self.cache.clear()

    def use(self, names):
        self.names = names
        self.cache.clear()  # their aliases were compared with the list before

    def zone(self, name):
        """The site's own domain this name is in, or None."""
        return next((n for n in parents(name) if n in self.zones), None)

    def blocked(self, name):
        if name == TEST:
            return TEST
        found = self.names.find(name)
        # An alias may lead back into one of the site's own domains.
        return found if found and self.zone(name) is None else None

    def seen(self, client):
        self.clients[client] = time.monotonic()
        self.clients.move_to_end(client)
        if len(self.clients) > CLIENTS:
            self.clients.popitem(last=False)

    async def answer(self, raw, client, udp):
        """The bytes to send back, or None when there is nothing to say."""
        try:
            q = Question(raw)
        except (Bad, struct.error):
            return None
        if q.wrong is not None:
            return q.error(q.wrong)
        count = self.noticed.counts
        count["queries"] += 1
        self.seen(client)
        zone = self.zone(q.name)
        if zone is None:
            if q.name == CANARY:
                return q.missing()
            if listed := self.blocked(q.name):
                return self.block(q, client, listed, "")
        if zone is not None:
            servers = self.zones[zone]
        elif _only_inside(q.name):
            servers = self.inside
            if not servers:
                return q.missing()
        else:
            servers = self.forward
        # A server that gets its answers here must not be asked for them: the question
        # would go round between the two.
        servers = [s for s in servers if s not in self.own]
        if client in servers and zone is None and _only_inside(q.name):
            return q.missing()  # it does not know the name itself, so nobody does
        if client in servers or not servers:
            count["failed"] += 1
            return q.error(SERVFAIL)
        found = await self.fetch(q, servers)
        if found is None:
            self.noticed.counts["failed"] += 1
            return q.error(SERVFAIL, 22)  # no server could be reached
        if zone is None:
            for alias in found.aliases:
                if listed := self.blocked(alias):
                    return self.block(q, client, listed, alias)
        return found.to(q, time.monotonic(), udp)

    def block(self, q, client, listed, via):
        self.noticed.counts["blocked"] += 1
        self.noticed.add(client, q.name if NAME.fullmatch(q.name) else listed, listed, via if NAME.fullmatch(via) else "")  # fmt: skip
        return q.missing(15)  # "blocked"

    async def fetch(self, q, servers):
        key = (q.name, q.kind, q.dnssec, q.checking, tuple(servers))
        held = self.cache.get(key)
        if held is not None:
            if time.monotonic() - held.at < held.keep:
                self.cache.move_to_end(key)
                return held
            del self.cache[key]
        task = self.asking.get(key)
        if task is None:
            task = self.asking[key] = asyncio.create_task(self._fetch(key, q, servers))
            task.add_done_callback(lambda _: self.asking.pop(key, None))
        # Shared by everybody who asks the same now.
        return await asyncio.shield(task)

    async def _fetch(self, key, q, servers):
        names = self.names
        found = await self.ask(q, servers)
        if (
            found is not None
            and found.keep
            and len(found.data) <= CACHED_SIZE
            and names is self.names
        ):
            self.cache[key] = found
            if len(self.cache) > CACHED:
                self.cache.popitem(last=False)
        return found

    def _order(self, servers):
        moment = time.monotonic()

        def late(server):
            h = self.health.get(server)
            return bool(h and h["bad"] >= 2 and moment - h["tried"] < RESTS)

        return sorted(servers, key=late)

    async def ask(self, q, servers):
        """The first good answer of these servers. An error only when none has better."""
        worse = None
        try:
            async with asyncio.timeout(PATIENCE):
                for wait in self.tries:
                    for server in self._order(servers):
                        found = await self.one(server, q, wait)
                        if found is None:
                            continue
                        if found.code in (NOERROR, NXDOMAIN):
                            return found
                        worse = worse or found
                    if worse:
                        return worse
        except TimeoutError:
            pass
        return worse

    async def one(self, server, q, wait):
        """One server's answer, or None. Remembers how the server does."""
        state, found = "silent", None
        try:
            for edns in (True, False):
                number = secrets.randbelow(65536)
                raw = await over_udp(server, self.port, q, number, wait, edns)
                found = Answer(raw, q, time.monotonic())
                if found.short:
                    raw = await over_tcp(server, self.port, q, number, wait * 2, edns)
                    found = Answer(raw, q, time.monotonic())
                if found.code not in (FORMERR, NOTIMP):
                    break  # else a server from before EDNS: once more without
            assert found is not None
            state = "ok" if found.code in (NOERROR, NXDOMAIN) else "refused"
        except (OSError, TimeoutError, ValueError, struct.error, asyncio.IncompleteReadError):  # fmt: skip
            found = None
        health = self.health.setdefault(server, {"bad": 0, "tried": 0.0, "state": ""})
        health["bad"] = health["bad"] + 1 if state == "silent" else 0
        health["tried"], health["state"] = time.monotonic(), state
        return found

    async def look(self):
        """Ask servers that nobody asked lately, and whether each one really knows the
        site's domain it was given for, so that the console can tell."""
        moment = time.monotonic()
        quiet = [
            s
            for s in self.forward
            if s not in self.own
            and moment - self.health.get(s, {}).get("tried", -LOOK) >= LOOK
        ]
        waits = [self.one(s, probe("", 2), 3) for s in quiet]
        if self.zones and moment - self.compared >= 5 * LOOK or not self.compared:
            self.compared = moment
            waits += [
                self._knows(zone, server)
                for zone, servers in self.zones.items()
                for server in servers
                if server not in self.own
            ]
        await asyncio.gather(*waits)

    async def _knows(self, zone, server):
        found = await self.one(server, probe(zone, A_SOA), 3)
        if found is not None and found.code in (NOERROR, NXDOMAIN):
            self.lacks[zone, server] = found.code == NXDOMAIN

    def state(self, server):
        """How a server does, for the console."""
        if any(lacks and s == server for (_, s), lacks in self.lacks.items()):
            return "lacks"
        return self.health.get(server, {}).get("state") or "waiting"


def _only_inside(name):
    """Names that mean nothing on the internet: private endings, and the names of
    private addresses."""
    if any(name == e or name.endswith("." + e) for e in INSIDE):
        return True
    if name.endswith(".in-addr.arpa"):
        parts = name.split(".")[:-2][::-1][:4]
        with suppress(ValueError):
            numbers = [int(p) for p in parts]
            if numbers[0] in (10, 127) or numbers[:2] in ([192, 168], [169, 254]):
                return True
            return numbers[0] == 172 and len(numbers) > 1 and 16 <= numbers[1] < 32
    if name.endswith(".ip6.arpa"):
        start = name.split(".")[:-2][::-1]
        return start[:1] == ["f"] and (
            start[1:2] in (["c"], ["d"])
            or (start[1:2] == ["e"] and "".join(start[2:3]) in "89ab")
        )
    return False


# ------------------------------------------------------------------ the program


class _Door(asyncio.DatagramProtocol):
    def __init__(self, server):
        self.server, self.transport = server, None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.server.question(data, addr, self.transport)

    def error_received(self, exc):
        pass  # a client that is gone


class Server:
    def __init__(self, control=CONTROL, state=STATE, port=PORT, uid=None, find=places, ask_port=PORT):  # fmt: skip
        self.control, self.folder, self.port, self.uid = control, Path(state), port, uid
        self.find = find
        self.resolver = Resolver(ask_port)
        self.wanted: dict | None = None
        self.held: dict | None = None  # {"sha256", "items", "at"}
        self.open: dict[str, list] = {}
        self.failed: str | None = None
        self.active: Counter = Counter()
        self.streams: Counter = Counter()
        self.tasks: set[asyncio.Task] = set()
        self.outside = 0
        self.arranging = asyncio.Lock()
        self.busy: list = []

    # .......................................................... settings and list

    def _write(self, name, data):
        temporary = self.folder / ("." + name)
        temporary.write_bytes(data)
        os.replace(temporary, self.folder / name)

    async def remember(self):
        """Go on where it stopped, before the first question."""
        with suppress(OSError, ValueError, TypeError, KeyError):
            saved = json.loads((self.folder / "settings.json").read_text("utf-8"))
            self.wanted = settings(saved["dns"])
        with suppress(OSError, ValueError, TypeError, KeyError):
            about = json.loads((self.folder / "list.json").read_text("utf-8"))
            packed = (self.folder / "list.gz").read_bytes()
            names = await asyncio.to_thread(
                unpack, packed, about["sha256"], len(packed)
            )
            self.held = {
                "sha256": about["sha256"], "items": len(names), "at": int(about["at"]),
            }  # fmt: skip
            self.resolver.use(names)

    async def configure(self, wanted):
        if wanted != self.wanted:
            self.wanted = wanted
            try:
                self._write("settings.json", json.dumps({"dns": wanted}).encode())
            except OSError as problem:
                LOG.warning(
                    "The settings could not be kept (%s).", type(problem).__name__
                )
            if wanted:
                self.resolver.configure(wanted)
        await self.arrange()

    async def store(self, about, data):
        """A new list. The one from before stays in use until this one is ready."""
        names = await asyncio.to_thread(unpack, data, about["sha256"], about["size"])
        self.held = {
            "sha256": about["sha256"], "items": len(names), "at": int(time.time()),
        }  # fmt: skip
        self.resolver.use(names)
        try:
            # The list first: with the old checksum beside it, it is not used.
            await asyncio.to_thread(self._write, "list.gz", data)
            self._write("list.json", json.dumps(self.held).encode())
        except OSError as problem:
            LOG.warning("The list could not be kept (%s).", type(problem).__name__)

    # .......................................................... the port

    async def arrange(self):
        """Listen where the settings say, also after this computer got another address."""
        async with self.arranging:
            want = self.find(self.wanted["networks"]) if self.wanted else []
            self.failed = "no-address" if self.wanted and not want else None
            for address in set(self.open) - set(want):
                for held in self.open.pop(address):
                    held.close()
            for address in want:
                if address not in self.open:
                    await self._listen(address)
            self.resolver.own = {*want, *self.open}

    async def _listen(self, address):
        loop, held = asyncio.get_running_loop(), []
        try:
            transport, _ = await loop.create_datagram_endpoint(
                lambda: _Door(self), local_addr=(address, self.port)
            )
            held.append(transport)
            with suppress(OSError):
                transport.get_extra_info("socket").setsockopt(
                    socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20
                )
            port = transport.get_extra_info("sockname")[1]
            held.append(
                await asyncio.start_server(self.stream, address, port, backlog=64)
            )
            self.open[address] = held
        except OSError as problem:
            for item in held:
                item.close()
            self.failed = {
                errno.EADDRINUSE: "in-use",
                errno.EACCES: "not-allowed",
                errno.EPERM: "not-allowed",
                errno.EADDRNOTAVAIL: "no-address",
            }.get(problem.errno or 0, "failed")

    def question(self, data, addr, transport):
        client = addr[0]
        if not private(client):
            self.outside += 1
            return
        if self.active[client] >= EACH or self.active.total() >= AT_ONCE:
            self.resolver.noticed.counts["dropped"] += 1
            return
        self.active[client] += 1
        task = asyncio.create_task(self._reply(data, addr, transport))
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    async def _reply(self, data, addr, transport):
        try:
            out = await self.resolver.answer(data, addr[0], True)
            if out and not transport.is_closing():
                transport.sendto(out, addr)
        finally:
            self._done(addr[0])

    def _done(self, client):
        self.active[client] -= 1
        if self.active[client] <= 0:
            del self.active[client]

    async def stream(self, reader, writer):
        """TCP: one question after the other, until the client stops asking."""
        client = writer.get_extra_info("peername")[0]
        counted = False
        try:
            if not private(client):
                self.outside += 1
                return
            if self.streams[client] >= 20 or self.streams.total() >= CONNECTIONS:
                return
            self.streams[client] += 1
            counted = True
            while True:
                async with asyncio.timeout(10):
                    size = struct.unpack(">H", await reader.readexactly(2))[0]
                    data = await reader.readexactly(size)
                out = await self.resolver.answer(data, client, False)
                if out is None:
                    return
                writer.write(struct.pack(">H", len(out)) + out)
                async with asyncio.timeout(10):
                    await writer.drain()
        except (OSError, TimeoutError, asyncio.IncompleteReadError):
            pass
        finally:
            if counted:
                self.streams[client] -= 1
                if self.streams[client] <= 0:
                    del self.streams[client]
            writer.close()

    # .......................................................... the connector

    def status(self, got):
        r, moment = self.resolver, time.monotonic()
        wanted = self.wanted or {"forward": [], "zones": {}}
        return {
            "listening": sorted(self.open),
            "failed": self.failed,
            "list": self.held,
            "servers": {
                s: r.state(s)
                for s in dict.fromkeys([*wanted["forward"], *r.inside])
            } if self.wanted else {},
            "clients": sum(moment - t < 3600 for t in r.clients.values()),
            "outside": self.outside,
            "batch": r.noticed.give(got),
        }  # fmt: skip

    async def talk(self, reader, writer):
        """One request of the connector: settings, or a list that follows the line."""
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
                if "list" in request:
                    about = settings_list(request["list"])
                    data = await asyncio.wait_for(reader.readexactly(about["size"]), 60)
                    await self.store(about, data)
                elif "dns" in request:
                    await self.configure(settings(request["dns"]))
                reply = {"format": FORMAT, **self.status(request.get("got"))}
            writer.write(json.dumps(reply).encode() + b"\n")
            await writer.drain()
        except (OSError, ValueError, TypeError, KeyError, TimeoutError, asyncio.IncompleteReadError):  # fmt: skip
            pass
        finally:
            writer.close()

    async def keep(self, every=10):
        while True:
            await asyncio.sleep(every)
            if self.wanted:
                try:
                    await self.arrange()
                    await self.resolver.look()
                except Exception as problem:  # noqa: BLE001 - it must go on, whatever it was
                    LOG.warning(
                        "Looking after the port failed (%s).", type(problem).__name__
                    )

    async def start(self, every=10):
        self.folder.mkdir(parents=True, exist_ok=True)
        await self.remember()
        if self.wanted:
            self.resolver.configure(self.wanted)
            await self.arrange()
        path = Path(self.control)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.unlink(missing_ok=True)
        self.busy.append(
            await asyncio.start_unix_server(self.talk, self.control, limit=MESSAGE)
        )
        # Who gets here is decided by who has the folder, and by the uid above.
        os.chmod(self.control, 0o666)
        self.busy.append(asyncio.create_task(self.keep(every)))

    async def stop(self):
        for held in self.busy:
            held.cancel() if isinstance(held, asyncio.Task) else held.close()
        self.wanted = None
        await self.arrange()


def settings_list(value):
    checked = settings(
        {"forward": ["192.0.2.1"], "zones": {}, "networks": "", "list": value}
    )
    if checked["list"] is None:
        raise ValueError("list")
    return checked["list"]


# ------------------------------------------------------------------ the connector


def talk(path, request, data=b"", timeout=5):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect(path)
        s.sendall(json.dumps(request).encode() + b"\n" + data)
        got = b""
        while not got.endswith(b"\n"):
            part = s.recv(65536)
            if not part or len(got) > 4 * MESSAGE:
                raise ValueError("answer")
            got += part
    answer = json.loads(got)
    if not isinstance(answer, dict):
        raise TypeError("answer")
    return answer


class Link:
    """The connector's side: a thread asks every few seconds. The list is downloaded by
    connector.lists_fetch, which asks for ``missing`` and hands it to ``store``."""

    AGAIN = 60  # seconds between reports when nothing changed

    def __init__(self, path=None):
        self.path = path or os.getenv("CONNECTOR_DNS_SOCKET", CONTROL)
        self.lock = threading.Lock()
        self.wake = threading.Event()
        self.wanted: dict | None = None
        self.status: dict | None = None
        self.batch: dict | None = None
        self.got = None
        self.told: dict | None = None
        self.trouble: str | None = None
        self.at = 0.0
        self.thread: threading.Thread | None = None
        self.closed = False

    def configure(self, wanted):
        """The checked settings, or None for off."""
        with self.lock:
            if wanted == self.wanted and self.thread is not None:
                return
            self.wanted, self.told = wanted, None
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
        with self.lock:
            wanted, got = self.wanted, self.got
        batch = None
        try:
            said = talk(self.path, {"format": FORMAT, "dns": wanted, "got": got})
            if said.get("error") or said.get("format") != FORMAT:
                status = {"state": "old"}
            else:
                batch = said.pop("batch", None)
                status = {"state": "ready", **{k: said.get(k) for k in ("listening", "failed", "list", "servers", "clients", "outside")}}  # fmt: skip
        except FileNotFoundError:
            status = {"state": "absent"}
        except (OSError, ValueError, TypeError):
            status = {"state": "failed"}
        with self.lock:
            if wanted == self.wanted:
                self.status = status
            if batch and batch.get("id") != self.got:
                self.batch = batch

    def missing(self):
        """The list to download, as (its kind, what the server said), or None."""
        with self.lock:
            item = self.wanted and self.wanted["list"]
            if not item or not self.status or self.status["state"] != "ready":
                return None
            held = self.status.get("list") or {}
            return None if held.get("sha256") == item["sha256"] else ("domains", item)

    def store(self, name, item, data):
        """In a thread: hand the list on. The program checks its checksum."""
        said = talk(self.path, {"format": FORMAT, "list": item}, data, timeout=120)
        held = said.get("list")
        if not isinstance(held, dict) or held.get("sha256") != item["sha256"]:
            raise ValueError("The list was not taken")
        return held

    def use(self, name, item, held):
        with self.lock:
            self.trouble = None
            if self.status:
                self.status = {**self.status, "list": held}

    def failed(self, why):
        self.trouble = why

    def message(self):
        """What to tell the server now, or None."""
        with self.lock:
            if self.status is None or (self.wanted is None and self.batch is None):
                return None
            t = time.monotonic()
            status = {**self.status, "trouble": self.trouble}
            news = {k: v for k, v in status.items() if k not in ("clients", "outside")}
            if not self.batch and news == self.told and t - self.at < self.AGAIN:
                return None
            return {**status, "now": int(time.time()), "batch": self.batch}

    def delivered(self, sent):
        with self.lock:
            self.told = {k: v for k, v in sent.items() if k not in ("now", "batch", "clients", "outside")}  # fmt: skip
            self.at = time.monotonic()
            if sent["batch"]:
                self.got = sent["batch"]["id"]
                if self.batch and self.batch["id"] == self.got:
                    self.batch = None

    def off(self):
        """This connector was removed from Stratum: close the port, now."""
        with self.lock:
            self.wanted = None
        if os.path.exists(self.path):
            self.look()

    def close(self):
        """The connector stops. The program goes on answering."""
        self.closed = True
        self.wake.set()


async def main():
    uid = os.getenv("DNS_CONNECTOR_UID", "")
    server = Server(
        state=os.getenv("DNS_STATE", STATE), uid=int(uid) if uid.isdecimal() else None
    )
    await server.start()
    await asyncio.Event().wait()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stderr)
    # Never a traceback: it could show what somebody asked for.
    logging.getLogger("asyncio").disabled = True
    asyncio.run(main())
