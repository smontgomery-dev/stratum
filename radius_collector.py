"""RADIUS at a site: accounting comes in through the connector, the server reads it
and asks the site's RADIUS servers whether they answer.

Accounting. A RADIUS server (Cisco ISE, Aruba ClearPass, Microsoft NPS, FreeRADIUS)
forwards a copy of its accounting to the connector, or switches, controllers and
access points name the connector as a second accounting server. The connector
(Collector) does not have the site's shared secret, so it cannot tell a good packet
from a bad one and cannot answer. It passes each packet on twice, as it came:

- at once over the relay (connector_link.Edge.hear). The server checks the Request
  Authenticator against the shared secret (RFC 2866) and signs the answer, and the
  connector sends that back, so the sender stops repeating (response()).
- with the next exchange, from a queue that outlasts a lost link. The server checks it
  again and makes one short record of it: who, which device, which address, which
  switch port or wireless network, for how long, and how much data (opened()).
  radius_auth.py turns the records into sessions.

While the server cannot be reached nothing is answered. Senders then repeat and may
turn to their next accounting server; what the connector heard is not lost.

Checks. For each RADIUS server the site names, the server can ask once a minute, over
the relay, whether it answers and how fast (Checker): a Status-Server request (RFC
5997), or a sign-in with a name that does not exist, which a working server rejects.
Once in a while it also starts a PEAP or EAP-TLS conversation, far enough to read the
certificate the server shows to clients, and stops there.

Nothing listens and nothing is sent until it is turned on for the site. Only senders
inside MANAGEMENT_CIDRS are heard, passwords are not part of accounting and are never
read, and everything held in memory is bounded.
"""

from __future__ import annotations

import asyncio
import base64
import collections
import contextlib
import hashlib
import hmac
import ipaddress
import itertools
import logging
import os
import secrets
import socket
import ssl
import struct
import sys
import time

try:
    import events
except ImportError:  # pragma: no cover - older installs
    events = None  # type: ignore[assignment]
try:
    import site_receiver
except ImportError:  # pragma: no cover
    site_receiver = None  # type: ignore[assignment]

LOG = logging.getLogger("stratum.radius")
PORT = 1813  # accounting
AUTH_PORT = 1812
KIND = "radius-acct"  # the name of this listener for the connector's activity view
# Ports other parts of the connector use.
RESERVED = (514, 162, 5514, 5162, 6514, 6516, 2055, 6343)
QUEUE = 20_000  # packets kept while the hub is away
SEND = 400  # packets per exchange
SEND_BYTES = 1_000_000
RATE, BURST = 2000, 10_000  # packets per second over all senders
SENDERS = 512
REPEATS = 4096
REPEAT_SECONDS = 60
RETRY = 60
STATUS_EVERY = 30
SERVERS = 16
CHECK_EVERY = 60
CHECK_WAIT = 3.0
CHECK_TRIES = 2
CERTIFICATE_EVERY = 12 * 3600
MODES = ("off", "status", "login")
NAME = b"stratum-connector"  # NAS-Identifier of a check
CHECK_USER = "stratum-health-check"

# Packet codes (RFC 2865, 2866, 5997).
ACCESS_REQUEST, ACCESS_ACCEPT, ACCESS_REJECT = 1, 2, 3
ACCOUNTING_REQUEST, ACCOUNTING_RESPONSE = 4, 5
ACCESS_CHALLENGE, STATUS_SERVER = 11, 12
# Attributes read from accounting. User-Password (2) is not among them.
USER, PASSWORD, NAS_IP, NAS_PORT, SERVICE = 1, 2, 4, 5, 6
FRAMED_IP, FILTER, STATE, VENDOR = 8, 11, 24, 26
CALLED, CALLING, NAS_ID, PROXY_STATE = 30, 31, 32, 33
STATUS, DELAY, IN_OCTETS, OUT_OCTETS, SESSION = 40, 41, 42, 43, 44
SESSION_TIME, CAUSE, MULTI = 46, 49, 50
IN_GIGA, OUT_GIGA, EVENT_TIME = 52, 53, 55
PORT_TYPE, CONNECT_INFO, EAP_MESSAGE, AUTHENTICATOR = 61, 77, 79, 80
TUNNEL_GROUP, NAS_PORT_ID, NAS_IP6, FRAMED_IP6 = 81, 87, 95, 168
KINDS = {1: "start", 2: "stop", 3: "update", 7: "on", 8: "off"}
CISCO, ARUBA = 9, 14823
# cisco-avpair names worth keeping, and what the record calls them.
CISCO_PAIRS = {
    "audit-session-id": "audit",
    "method": "method",
    "vlan-id": "vlan",
    "cisco-wlan-ssid": "ssid",
    "wlan-profile-name": "ssid",
    "dc-profile-name": "profile",
    "dc-device-name": "profile",
}
ARUBA_TEXT = {1: "role", 5: "ssid", 6: "ap_name", 12: "profile"}
EAP_TLS, EAP_TTLS, EAP_PEAP = 13, 21, 25


def note(name, message, level=logging.INFO, **fields):
    if events is not None and name in getattr(events, "CATALOG", {}):
        events.emit(name, message, **fields)
    else:
        LOG.log(level, "%s %s", message, fields)


def activity():
    """The connector's count of what each listener receives, where it has one."""
    return getattr(site_receiver, "ACTIVITY", None)


def md5(*parts: bytes) -> bytes:
    # RADIUS is built on MD5. It protects nothing here beyond what the protocol does.
    return hashlib.md5(b"".join(parts), usedforsecurity=False).digest()


def hmac_md5(key: bytes, data: bytes) -> bytes:
    """HMAC-MD5 (RFC 2104), for Message-Authenticator. Written out because the hmac
    module refuses MD5 where the system only allows approved algorithms."""
    if len(key) > 64:
        key = md5(key)
    key = key.ljust(64, b"\x00")
    inner = md5(bytes(b ^ 0x36 for b in key), data)
    return md5(bytes(b ^ 0x5C for b in key), inner)


def settings(value) -> dict | None:
    """The hub's settings, checked: {"port", "digest"}. None means off. ValueError for
    anything this connector cannot use. A secret, if one came, is not kept."""
    if not isinstance(value, dict):
        raise ValueError("radius")  # noqa: TRY004 - one error for a bad setting
    digest = value.get("digest")
    if not isinstance(digest, str) or len(digest) > 64:
        raise ValueError("radius")
    if "port" not in value:
        return None
    port = value["port"]
    if type(port) is not int or not 0 < port < 65536 or port in RESERVED:
        raise ValueError("radius")
    return {"port": port, "digest": digest}


# ---------------------------------------------------------------- packets


def decode(data: bytes):
    """(code, identifier, authenticator, [(attribute, value)]). ValueError when the
    packet is not RADIUS."""
    if len(data) < 20:
        raise ValueError("short")
    code, ident, length = struct.unpack_from(">BBH", data)
    if not 20 <= length <= min(len(data), 4096):
        raise ValueError("length")
    attributes, at = [], 20
    while at < length:
        if at + 2 > length:
            raise ValueError("attribute")
        kind, size = data[at], data[at + 1]
        if size < 2 or at + size > length:
            raise ValueError("attribute")
        attributes.append((kind, data[at + 2 : at + size]))
        at += size
    return code, ident, data[4:20], attributes


def encode(code, ident, authenticator, attributes) -> bytes:
    body = b"".join(bytes((kind, len(value) + 2)) + value for kind, value in attributes)
    return struct.pack(">BBH", code, ident, 20 + len(body)) + authenticator + body


def request(code, ident, attributes, secret: bytes) -> tuple[bytes, bytes]:
    """An Access-Request or Status-Server with a Message-Authenticator, and its
    Request Authenticator."""
    authenticator = secrets.token_bytes(16)
    # First in the packet, as the 2024 guidance against forged answers asks.
    listed = [(AUTHENTICATOR, bytes(16)), *attributes]
    signed = hmac_md5(secret, encode(code, ident, authenticator, listed))
    listed[0] = (AUTHENTICATOR, signed)
    return encode(code, ident, authenticator, listed), authenticator


def answers(reply: bytes, ident: int, authenticator: bytes, secret: bytes) -> bool:
    """Whether a reply belongs to the request and was made with the secret."""
    if len(reply) < 20 or reply[1] != ident:
        return False
    length = int.from_bytes(reply[2:4], "big")
    if not 20 <= length <= len(reply):
        return False
    reply = reply[:length]
    return hmac.compare_digest(
        md5(reply[:4], authenticator, reply[20:], secret), reply[4:20]
    )


def hidden(password: bytes, authenticator: bytes, secret: bytes) -> bytes:
    """User-Password as RFC 2865 section 5.2 hides it."""
    password = password.ljust(-(-len(password) // 16) * 16 or 16, b"\x00")
    out, last = b"", authenticator
    for at in range(0, len(password), 16):
        pad = md5(secret, last)
        last = bytes(a ^ b for a, b in zip(password[at : at + 16], pad, strict=True))
        out += last
    return out


def clean(raw: bytes, limit=128) -> str:
    """Text a device sent: printable, without padding."""
    text = raw.split(b"\x00", 1)[0].decode("utf-8", "replace")
    return "".join(c for c in text if c.isprintable())[:limit].strip()


def mac(text: str) -> str | None:
    """aa:bb:cc:dd:ee:ff from any usual way of writing a MAC address, or None."""
    digits = "".join(c for c in text if c not in "-:. ").lower()
    if len(digits) != 12 or any(c not in "0123456789abcdef" for c in digits):
        return None
    return ":".join(digits[i : i + 2] for i in range(0, 12, 2))


def _number(value: bytes) -> int:
    return int.from_bytes(value[:8], "big")


def _address(value: bytes) -> str | None:
    if len(value) == 4:
        return socket.inet_ntoa(value)
    if len(value) == 16:
        return str(ipaddress.IPv6Address(value))
    return None


def record(attributes, source: str, moment: float) -> dict | None:
    """One accounting packet as the hub gets it. None when it is not about a
    session or a device restart."""
    found: dict = {}
    counted = {"rx": 0, "tx": 0}
    for kind, value in attributes:
        if kind == STATUS:
            found["kind"] = KINDS.get(_number(value))
        elif kind == USER:
            found["user"] = clean(value)
        elif kind == CALLING:
            text = clean(value, 64)
            found["mac" if mac(text) else "caller"] = mac(text) or text
        elif kind == CALLED:
            text = clean(value, 96)
            station, _, ssid = text.partition(":")
            if mac(station):
                found["ap"] = mac(station)
                if ssid:
                    found.setdefault("ssid", ssid[:64])
            elif mac(text):
                found["ap"] = mac(text)
            elif text:
                found["called"] = text[:64]
        elif kind in (FRAMED_IP, NAS_IP) and len(value) == 4:
            found["ip" if kind == FRAMED_IP else "nas"] = socket.inet_ntoa(value)
        elif kind == FRAMED_IP6 and len(value) == 16:
            found["ip6"] = _address(value)
        elif kind == NAS_IP6 and len(value) == 16:
            found.setdefault("nas", _address(value))
        elif kind == NAS_ID:
            found["nas_name"] = clean(value, 80)
        elif kind == NAS_PORT_ID:
            found["port"] = clean(value, 80)
        elif kind == NAS_PORT:
            found.setdefault("port", str(_number(value)))
        elif kind == PORT_TYPE:
            found["medium"] = _number(value)
        elif kind == SESSION:
            found["session"] = clean(value, 96)
        elif kind == MULTI:
            found["multi"] = clean(value, 96)
        elif kind == SESSION_TIME:
            found["seconds"] = _number(value)
        elif kind == DELAY:
            found["delay"] = min(_number(value), 86400)
        elif kind == EVENT_TIME:
            found["sent"] = _number(value)
        elif kind == CAUSE:
            found["cause"] = _number(value)
        elif kind == IN_OCTETS:
            counted["rx"] += _number(value)
        elif kind == OUT_OCTETS:
            counted["tx"] += _number(value)
        elif kind == IN_GIGA:
            counted["rx"] += _number(value) << 32
        elif kind == OUT_GIGA:
            counted["tx"] += _number(value) << 32
        elif kind == TUNNEL_GROUP and value:
            # A tag of 1 to 31 may come first.
            found["vlan"] = clean(value[1:] if value[0] <= 0x1F else value, 32)
        elif kind == CONNECT_INFO:
            found["info"] = clean(value, 64)
        elif kind == FILTER:
            found["filter"] = clean(value, 64)
        elif kind == VENDOR and len(value) > 6:
            _vendor(found, value)
    if found.get("kind") is None:
        return None
    if found["kind"] in ("on", "off"):
        found = {k: found[k] for k in ("kind", "nas", "nas_name") if k in found}
    elif not found.get("session"):
        return None
    else:
        found.update({k: min(v, 2**62) for k, v in counted.items() if v})
    found["source"] = source
    found["at"] = int(moment) - found.pop("delay", 0)
    return {k: v for k, v in found.items() if v not in (None, "")}


def _vendor(found, value):
    vendor, at = int.from_bytes(value[:4], "big"), 4
    while at + 2 <= len(value):
        kind, size = value[at], value[at + 1]
        if size < 2 or at + size > len(value):
            return
        item = value[at + 2 : at + size]
        at += size
        if vendor == CISCO and kind == 1:
            name, _, text = clean(item, 200).partition("=")
            key = CISCO_PAIRS.get(name.strip().lower())
            if key and text:
                found.setdefault(key, text.strip()[:96])
        elif vendor == ARUBA and kind in ARUBA_TEXT:
            found.setdefault(ARUBA_TEXT[kind], clean(item, 64))
        elif vendor == ARUBA and kind == 2 and len(item) == 4:
            found.setdefault("vlan", str(_number(item)))


# ------------------------------------------------------ the server's side


def verified(data: bytes, secret: bytes):
    """(identifier, authenticator, attributes) of an accounting packet made with the
    secret, or None."""
    try:
        code, ident, authenticator, attributes = decode(data)
    except ValueError:
        return None
    if code != ACCOUNTING_REQUEST:
        return None
    length = int.from_bytes(data[2:4], "big")
    signed = md5(data[:4], bytes(16), data[20:length], secret)
    if not hmac.compare_digest(signed, authenticator):
        return None
    return ident, authenticator, attributes


def response(data: bytes, secret: bytes) -> bytes | None:
    """The signed answer to an accounting packet. None for a wrong secret: RFC 2866
    discards those without one."""
    found = verified(data, secret)
    if found is None:
        return None
    ident, authenticator, attributes = found
    # Proxy-State goes back as it came, in order.
    back = [(k, v) for k, v in attributes if k == PROXY_STATE]
    body = encode(ACCOUNTING_RESPONSE, ident, bytes(16), back)
    return body[:4] + md5(body[:4], authenticator, body[20:], secret) + body[20:]


def opened(sealed, secret: bytes):
    """One packet as a connector queued it ({"source", "at", "sealed"}), read here:
    (whether it was made with the secret, its record or None)."""
    try:
        data = base64.b64decode(sealed["sealed"], validate=True)
        source = str(ipaddress.ip_address(sealed["source"]))
        moment = int(sealed["at"])
    except (ValueError, KeyError, TypeError):
        return False, None
    found = verified(data, secret)
    if found is None:
        return False, None
    try:
        return True, record(found[2], source, moment)
    except (ValueError, IndexError, struct.error):
        return True, None


def published() -> int | None | bool:
    """The host port of a Docker connector (CONNECTOR_RADIUS_PUBLISHED, written by
    compose.connector.yaml). None: the host publishes none. False: not in Docker."""
    docker = os.getenv("CONNECTOR_KIND") == "docker"
    value = os.getenv("CONNECTOR_RADIUS_PUBLISHED", "")
    if not value and not docker:
        return False
    for item in value.split(","):
        kind, _, where = item.strip().partition("=")
        address, _, port = where.rpartition(":")
        if kind == "accounting" and port.isdigit() and not address.startswith("127."):
            return int(port)
    return None


# ---------------------------------------------------------------- collector


class Sender:
    __slots__ = ("packets", "proven", "seen")

    def __init__(self):
        self.packets = 0
        self.proven = False
        self.seen = 0.0


class Collector:
    """The connector's part: the port, and what came in on it until the server has it."""

    def __init__(self, accept=None):
        self.accept = accept or (
            site_receiver.inside if site_receiver else lambda address: False
        )
        # connector_link.Edge.hear: (source, data, answer) -> whether it was passed on.
        self.hear = None
        self.wanted: dict | None = None
        self.digest: str | None = None
        self.queue: collections.deque = collections.deque()
        self.number = itertools.count(1)
        self.refused: collections.Counter[str] = collections.Counter()
        self.senders: dict[str, Sender] = {}
        self.repeats: collections.OrderedDict = collections.OrderedDict()
        self.open: tuple | None = None  # (transport, asked port, real port)
        self.failed: str | None = None
        self.host = "0.0.0.0"
        self.task: asyncio.Task | None = None
        self.told = 0.0
        self.tokens, self.at = float(BURST), time.monotonic()

    # ------------------------------------------------------- settings

    def configure(self, value):
        """Settings from the hub (settings()), or None for off. Safe at any time;
        a running connector opens and closes its port by itself."""
        self.wanted = value
        self.digest = value["digest"] if value else self.digest
        self.told = 0.0
        if value is None:
            self.queue.clear()
            self.senders.clear()
            self.repeats.clear()
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return  # not running yet
        if self.task is not None:
            self.task.cancel()
        self.task = loop.create_task(self.follow())

    def apply(self, value):
        """What the hub answered under "radius". Bad settings turn it off."""
        try:
            wanted = settings(value)
        except (ValueError, TypeError):
            wanted = None
        if isinstance(value, dict) and isinstance(value.get("digest"), str):
            self.digest = value["digest"][:64]
        self.configure(wanted)

    def target(self) -> int | None:
        if self.wanted is None:
            return None
        # In Docker the host decides the port; inside the container it never moves.
        return PORT if published() is not False else self.wanted["port"]

    async def follow(self):
        while True:
            target = self.target()
            if self.open and self.open[1] != target:
                self.open[0].close()
                self.open = None
            await asyncio.sleep(0)
            if target is None:
                self.failed = None
                return
            if self.open is None:
                await self.listen(target)
            if not self.failed:
                return
            await asyncio.sleep(RETRY)

    async def listen(self, port):
        seen = activity()
        try:
            sock = site_receiver.datagram_socket(self.host, port)
            with contextlib.suppress(OSError):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2 << 20)
            transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
                lambda: Datagram(self), sock=sock
            )
        except OSError as exc:
            owner = None
            with contextlib.suppress(OSError, ValueError, AttributeError):
                owner = site_receiver.port_owner(port)
            text = (
                f"The Stratum Sensor may not open port {port} on this computer"
                if isinstance(exc, PermissionError) and owner is None
                else f"UDP {port} is in use by {owner or 'another program'}"
            )
            if self.failed != text:
                note("radius.listener.failed", text, logging.ERROR, port=port)
            self.failed = text
            if seen is not None:
                seen.port(KIND, port, text)
            return
        self.failed = None
        self.told = 0.0
        self.open = (transport, port, transport.get_extra_info("sockname")[1])
        if seen is not None:
            # In Docker, devices send to the port the host publishes.
            host = published()
            if host is None:
                seen.port(KIND, None, "The Docker host publishes no port for it")
            else:
                seen.port(KIND, port if host is False else host, None)
        note("radius.listener.started", "Receiving RADIUS accounting.", port=port)

    def close(self):
        if self.task is not None:
            self.task.cancel()
        if self.open:
            self.open[0].close()
        self.open = None

    # ---------------------------------------------------------- intake

    def refuse(self, why: str, source: str, size: int):
        self.refused[why] += 1
        seen = activity()
        if seen is not None:
            seen.refuse(KIND, source, why, size)

    def make_room(self) -> bool:
        """Forget the sender heard longest ago that never proved the shared secret.
        A source address is easy to make up, so made-up ones must not fill the table
        and keep a real switch out. Senders the server answered are never forgotten."""
        unproven = [(s.seen, a) for a, s in self.senders.items() if not s.proven]
        if not unproven:
            return False
        del self.senders[min(unproven)[1]]
        return True

    def receive(self, data: bytes, source: str, moment=None) -> bool:
        """One datagram. Whether it is one for the server to check and answer."""
        if self.wanted is None:
            return False
        moment = time.time() if moment is None else moment
        sender = self.senders.get(source)
        if sender is None:
            if not self.accept(source):
                self.refuse("outside management ranges", source, len(data))
                return False
            if len(self.senders) >= SENDERS and not self.make_room():
                self.refuse("too many senders", source, len(data))
                return False
        tick = time.monotonic()
        self.tokens = min(BURST, self.tokens + (tick - self.at) * RATE)
        self.at = tick
        if self.tokens < 1:
            self.refuse("rate limited", source, len(data))
            return False
        self.tokens -= 1
        try:
            code, ident, authenticator, _ = decode(data)
        except ValueError:
            self.refuse("malformed", source, len(data))
            return False
        if code != ACCOUNTING_REQUEST:
            # Sign-ins belong at the RADIUS server. This is not one.
            self.refuse("not accounting", source, len(data))
            return False
        sender = sender or Sender()
        self.senders[source] = sender
        sender.seen = moment
        sender.packets += 1
        seen = activity()
        if seen is not None:
            seen.saw(KIND, source, len(data))
        key = (source, ident, authenticator)
        again = self.repeats.get(key)
        if again is not None and moment - again < REPEAT_SECONDS:
            return True  # sent again because no answer reached it
        self.repeats[key] = moment
        while len(self.repeats) > REPEATS:
            self.repeats.popitem(last=False)
        if len(self.queue) >= QUEUE:
            self.queue.popleft()
            self.refused["buffer full"] += 1
        length = int.from_bytes(data[2:4], "big")
        sealed = base64.b64encode(data[:length]).decode("ascii")
        kept = {"source": source, "at": int(moment), "sealed": sealed}
        self.queue.append((next(self.number), kept))
        return True

    def proven(self, source: str):
        """The server answered this sender, so it has the shared secret."""
        if source in self.senders:
            self.senders[source].proven = True

    # ---------------------------------------------------- hub exchange

    def message(self, moment=None):
        """What the next exchange carries. The digest always travels, so the hub
        can send settings; packets stay queued until delivered()."""
        out: dict = {"digest": self.digest}
        if self.wanted is None:
            return out
        records, size = [], 0
        for number, kept in itertools.islice(self.queue, SEND):
            size += len(kept["sealed"]) + 100
            if records and size > SEND_BYTES:
                break
            records.append(kept)
            out["upto"] = number
        if records:
            out["records"] = records
        out["clock"] = int(time.time() if moment is None else moment)
        if time.monotonic() - self.told >= STATUS_EVERY or not self.told:
            out["status"] = self.status()
        return out

    def delivered(self, sent):
        upto = sent.get("upto", 0)
        while self.queue and self.queue[0][0] <= upto:
            self.queue.popleft()
        if "status" in sent:
            self.told = time.monotonic()

    def status(self) -> dict:
        host = published()
        port = self.open[2] if self.open else None
        allowed = None
        if host is not False:
            port = host if self.open else None
        elif port and getattr(sys, "frozen", False) and site_receiver is not None:
            rules = site_receiver.windows_rules()
            if rules is not None:
                allowed = site_receiver.firewall_allows(port, sys.executable, rules)
        busiest = sorted(self.senders.items(), key=lambda kv: -kv[1].seen)[:20]
        return {
            "wanted": self.wanted["port"] if self.wanted else None,
            "port": port,
            "failed": self.failed,
            "docker": host is not False,
            "windows_firewall": allowed,
            "refused": dict(self.refused.most_common(8)),
            "queued": len(self.queue),
            "senders": [
                {"address": a, "packets": s.packets, "seen": int(s.seen)}
                for a, s in busiest
            ],
        }


class Datagram(asyncio.DatagramProtocol):
    def __init__(self, collector: Collector):
        self.collector = collector
        self.transport = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        collector, source = self.collector, str(addr[0])
        if not collector.receive(data, source) or collector.hear is None:
            return

        def answer(reply):
            collector.proven(source)
            if self.transport is not None and not self.transport.is_closing():
                self.transport.sendto(reply, addr)

        collector.hear(source, data, answer)


# ---------------------------------------------------------------- asking


class Checker:
    """Asks a site's RADIUS servers whether they answer. Runs on the server, inside
    that site's relay (site_relay.py). reach(address): whether it may be asked."""

    def __init__(self, secret: bytes, servers, reach, tell):
        self.secret, self.servers = secret, servers
        self.reach, self.tell = reach, tell

    async def watch(self):
        """Ask each server once a minute, one after the other. tell(work) awaits one
        question and keeps its result."""
        certified: dict[str, float] = {}
        while True:
            started = time.monotonic()
            for server in self.servers:
                if server["check"] == "off":
                    continue
                result = await self.tell(self.check(server))
                due = certified.get(server["id"], -CERTIFICATE_EVERY)
                if (
                    server["certificate"]
                    and result
                    and "error" not in result
                    and time.monotonic() - due >= CERTIFICATE_EVERY
                ):
                    certified[server["id"]] = time.monotonic()
                    await self.tell(self.certificate(server))
            await asyncio.sleep(max(1.0, CHECK_EVERY - (time.monotonic() - started)))

    async def check(self, server) -> dict:
        """One question to one server: {"server", "at", "ms"} or with "error"."""
        out = {"server": server["id"], "at": int(time.time()), "mode": server["check"]}
        if not self.reach(server["address"]):
            return out | {"error": "outside"}
        ident = secrets.randbelow(256)
        if server["check"] == "status":
            packet, authenticator = request(
                STATUS_SERVER, ident, [(NAS_ID, NAME)], self.secret
            )
        else:
            authenticator = secrets.token_bytes(16)
            password = secrets.token_urlsafe(12).encode()
            listed = [
                (AUTHENTICATOR, bytes(16)),
                (USER, CHECK_USER.encode()),
                (PASSWORD, hidden(password, authenticator, self.secret)),
                (NAS_ID, NAME),
            ]
            signed = hmac_md5(
                self.secret, encode(ACCESS_REQUEST, ident, authenticator, listed)
            )
            listed[0] = (AUTHENTICATOR, signed)
            packet = encode(ACCESS_REQUEST, ident, authenticator, listed)
        try:
            reply, ms = await ask(server["address"], server["port"], packet)
        except TimeoutError:
            return out | {"error": "timeout"}
        except ConnectionError:
            return out | {"error": "closed"}
        except OSError:
            return out | {"error": "unreachable"}
        if not answers(reply, ident, authenticator, self.secret):
            # It is there, but does not share this secret (or the connector is not
            # a client it knows, and it says so in its own way).
            return out | {"ms": ms, "error": "secret"}
        return out | {"ms": ms}

    async def certificate(self, server) -> dict:
        out = {"server": server["id"], "at": int(time.time())}
        try:
            der = await asyncio.wait_for(
                server_certificate(server["address"], server["port"], self.secret), 30
            )
            return out | {"certificate": describe(der)}
        except TimeoutError:
            return out | {"certificate_error": "timeout"}
        except NoCertificate as exc:
            return out | {"certificate_error": str(exc)[:80]}
        except (OSError, ValueError, IndexError, struct.error, ssl.SSLError):
            return out | {"certificate_error": "unreadable"}


class _Answer(asyncio.DatagramProtocol):
    def __init__(self):
        self.got: asyncio.Queue = asyncio.Queue()

    def datagram_received(self, data, addr):
        self.got.put_nowait(data)

    def error_received(self, exc):
        self.got.put_nowait(exc)


async def ask(address, port, packet, wait=CHECK_WAIT, tries=CHECK_TRIES):
    """Send one packet and wait for its answer: (reply, milliseconds).
    TimeoutError when none comes, OSError when the network refuses."""
    loop = asyncio.get_running_loop()
    transport, protocol = await loop.create_datagram_endpoint(
        _Answer, remote_addr=(address, port)
    )
    try:
        for _ in range(tries):
            started = time.monotonic()
            transport.sendto(packet)
            try:
                got = await asyncio.wait_for(protocol.got.get(), wait)
            except TimeoutError:
                continue
            if isinstance(got, Exception):
                raise got
            return got, round((time.monotonic() - started) * 1000, 1)
        raise TimeoutError
    finally:
        transport.close()


class NoCertificate(Exception):
    """The server did not get as far as showing a certificate. The text is one of a
    few fixed words the hub explains."""


def _eap(code, ident, kind, data=b"") -> bytes:
    return struct.pack(">BBHB", code, ident, 5 + len(data), kind) + data


def client_hello() -> bytes:
    """A TLS 1.2 ClientHello. Up to TLS 1.2 a server shows its certificate before
    anything is encrypted, so the conversation can stop right after it."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.maximum_version = ssl.TLSVersion.TLSv1_2
    with contextlib.suppress(ssl.SSLError):
        context.set_ciphers("DEFAULT:@SECLEVEL=0")  # old servers show one too
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    conversation = context.wrap_bio(incoming, outgoing)
    with contextlib.suppress(ssl.SSLWantReadError):
        conversation.do_handshake()
    return outgoing.read()


def leaf(data: bytes) -> bytes | None:
    """The server's own certificate (DER) from the start of a TLS handshake, or
    None when it has not arrived yet. NoCertificate when the server gave up."""
    at, handshake = 0, bytearray()
    while at + 5 <= len(data):
        kind, size = data[at], int.from_bytes(data[at + 3 : at + 5], "big")
        if at + 5 + size > len(data):
            break
        body = data[at + 5 : at + 5 + size]
        at += 5 + size
        if kind == 21:
            raise NoCertificate("alert")
        if kind == 22:
            handshake += body
    at = 0
    while at + 4 <= len(handshake):
        kind, size = handshake[at], int.from_bytes(handshake[at + 1 : at + 4], "big")
        if at + 4 + size > len(handshake):
            return None
        if kind == 11:
            first = int.from_bytes(handshake[at + 7 : at + 10], "big")
            der = bytes(handshake[at + 10 : at + 10 + first])
            if not first or len(der) != first:
                raise NoCertificate("empty")
            return der
        if kind == 14:  # ServerHelloDone without a certificate
            raise NoCertificate("anonymous")
        at += 4 + size
    return None


IDENTITY = CHECK_USER.encode()


async def server_certificate(address, port, secret: bytes, identity=IDENTITY):
    """Start a PEAP, EAP-TTLS or EAP-TLS sign-in and return the certificate (DER)
    the RADIUS server shows. The sign-in is then called off: no name or password
    of a real account is involved."""
    state: list = []
    answer = _eap(2, 0, 1, identity)
    data, declined, hello = bytearray(), False, b""
    for _ in range(60):
        chunks = [answer[i : i + 253] for i in range(0, len(answer), 253)]
        attributes = [
            (USER, identity),
            (NAS_ID, NAME),
            (SERVICE, struct.pack(">I", 2)),  # Framed, as a supplicant's switch says
            (PORT_TYPE, struct.pack(">I", 15)),  # Ethernet
            *((EAP_MESSAGE, chunk) for chunk in chunks),
            *((STATE, value) for value in state),
        ]
        ident = secrets.randbelow(256)
        packet, authenticator = request(ACCESS_REQUEST, ident, attributes, secret)
        reply, _ = await ask(address, port, packet)
        if not answers(reply, ident, authenticator, secret):
            raise NoCertificate("secret")
        code, _, _, got = decode(reply)
        if code != ACCESS_CHALLENGE:
            raise NoCertificate("rejected" if code == ACCESS_REJECT else "unexpected")
        state = [v for k, v in got if k == STATE]
        message = b"".join(v for k, v in got if k == EAP_MESSAGE)
        if len(message) < 6 or message[0] != 1:
            raise NoCertificate("unexpected")
        eap_id, kind, flags = message[1], message[4], message[5]
        size = int.from_bytes(message[2:4], "big")
        if kind not in (EAP_TLS, EAP_TTLS, EAP_PEAP):
            if declined:
                raise NoCertificate("method")
            declined = True
            # Nak: ask for a method that begins with TLS.
            answer = _eap(2, eap_id, 3, bytes((EAP_PEAP, EAP_TLS, EAP_TTLS)))
            continue
        if flags & 0x20:  # start
            hello = hello or client_hello()
            answer = _eap(2, eap_id, kind, b"\x00" + hello)
            continue
        data += message[10 if flags & 0x80 else 6 : size]
        found = leaf(bytes(data))
        if found is not None:
            # Call it off: a TLS alert "user canceled", so the server need not wait.
            alert = b"\x15\x03\x03\x00\x02\x02\x5a"
            packet, _ = request(
                ACCESS_REQUEST,
                secrets.randbelow(256),
                [
                    (USER, identity),
                    (NAS_ID, NAME),
                    (EAP_MESSAGE, _eap(2, eap_id, kind, b"\x00" + alert)),
                    *((STATE, value) for value in state),
                ],
                secret,
            )
            with contextlib.suppress(OSError, TimeoutError):
                await ask(address, port, packet, wait=1, tries=1)
            return found
        if not flags & 0x40:
            raise NoCertificate("none")
        answer = _eap(2, eap_id, kind, b"\x00")  # acknowledge the fragment
    raise NoCertificate("unexpected")


def describe(der: bytes) -> dict:
    """What the hub keeps of a certificate: names, dates and a fingerprint."""
    from cryptography import x509
    from cryptography.x509.oid import NameOID

    certificate = x509.load_der_x509_certificate(der)

    def common(name):
        found = name.get_attributes_for_oid(NameOID.COMMON_NAME)
        text = str(found[0].value) if found else name.rfc4514_string()
        return "".join(c for c in text if c.isprintable())[:120]

    return {
        "subject": common(certificate.subject),
        "issuer": common(certificate.issuer),
        "starts": int(certificate.not_valid_before_utc.timestamp()),
        "expires": int(certificate.not_valid_after_utc.timestamp()),
        "serial": format(certificate.serial_number, "x")[:64],
        "fingerprint": hashlib.sha256(der).hexdigest(),
    }
