"""Measure an internet connection with one small ping a second.

Runs at the site inside its connector, and on the Stratum server for sites without
one (wan_quality.py). It keeps time by itself, on threads, so a busy connector does
not distort the figures.

What is measured: every ``every`` seconds each target gets one echo request. An
answer later than TIMEOUT counts as lost. Results are summed up in blocks of 10
seconds with latency (average, lowest, highest), jitter (the average change between
one answer and the next) and loss for each target. The connection is down while
every internet target stays silent for at least RUN requests in a row; those seconds
are reported exactly. Blocks wait here while the hub cannot be reached, for up to a
day, so an outage of the site's own connection is delivered once it is over.

Nothing is counted before the first answer: a network that blocks pings gives no
data instead of a false outage. Where no ICMP answer ever arrives, a TCP connection
to port 443 of the same target is timed instead.

Only the hub turns this on and names the targets (connector.apply_config). A ping
carries no data about the site.
"""

import ctypes
import ipaddress
import itertools
import os
import secrets
import select
import socket
import struct
import threading
import time
from collections import deque

BLOCK = 10
RUN = 3
TIMEOUT = 0.95
KEEP = 86400 // BLOCK  # blocks held while the hub is away: one day
SEND = 60  # blocks per exchange
EVERY = (1, 2, 5, 10)
MAX_TARGETS = 4
ADDRESS_EVERY = 600


def target(value):
    """An IPv4 address that may be pinged, or ValueError."""
    found = ipaddress.IPv4Address(value)
    if (
        found.is_loopback
        or found.is_multicast
        or found.is_unspecified
        or found.is_link_local
        or found.is_reserved
    ):
        raise ValueError("This address cannot be pinged")
    return str(found)


def settings(value):
    """Checked settings from the hub, or None when pings are off. ValueError if bad."""
    if value is None:
        return None
    if not isinstance(value, dict) or value.get("every") not in EVERY:
        raise ValueError()
    targets = value.get("targets")
    if not isinstance(targets, list) or not 0 < len(targets) <= MAX_TARGETS:
        raise ValueError()
    gateway = value.get("gateway")
    return {
        "every": value["every"],
        "targets": list(dict.fromkeys(target(t) for t in targets)),
        "gateway": target(gateway) if gateway else None,
        "address": value.get("address") is True,
    }


# ------------------------------------------------------------------ one ping


def checksum(data):
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    return ~(total + (total >> 16)) & 0xFFFF


class Icmp:
    """Echo requests over a Linux ping socket, or a raw one where only that is allowed."""

    def __init__(self, address, size=8, tos=0):
        self.address = address
        self.filler = bytes(max(0, size - 8))
        self.sequence = 0
        self.id = secrets.randbelow(65536)
        try:
            self.sock = socket.socket(
                socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP
            )
            self.raw = False
        except OSError:
            self.sock = socket.socket(
                socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP
            )
            self.raw = True
        if tos:
            self.sock.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, tos)
        self.sock.setblocking(False)

    def echo(self, timeout):
        self.sequence = (self.sequence + 1) % 65536
        token = secrets.token_bytes(8)
        data = token + self.filler
        head = struct.pack("!BBHHH", 8, 0, 0, self.id, self.sequence)
        head = struct.pack(
            "!BBHHH", 8, 0, checksum(head + data), self.id, self.sequence
        )
        started = time.perf_counter()
        self.sock.sendto(head + data, (self.address, 0))
        while (left := started + timeout - time.perf_counter()) > 0:
            if not select.select([self.sock], [], [], left)[0]:
                break
            data, peer = self.sock.recvfrom(2048)
            arrived = time.perf_counter()
            if self.raw:
                data = data[(data[0] & 15) * 4 :]
            # The random token ties the answer to this very request.
            if peer[0] == self.address and data[:1] == b"\0" and data[8:16] == token:
                return arrived - started
        return None

    def close(self):
        self.sock.close()


class WindowsIcmp:
    """Echo requests through the Windows ICMP service, which needs no administrator."""

    def __init__(self, address, size=8):
        self.size = size
        self.api = ctypes.WinDLL("iphlpapi")  # type: ignore[attr-defined]
        self.api.IcmpCreateFile.restype = ctypes.c_void_p
        self.api.IcmpCloseHandle.argtypes = [ctypes.c_void_p]
        self.api.IcmpSendEcho.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_char_p,
            ctypes.c_uint16,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
        ]
        self.api.IcmpSendEcho.restype = ctypes.c_uint32
        self.address = struct.unpack("=I", socket.inet_aton(address))[0]
        self.handle = self.api.IcmpCreateFile()
        if self.handle in (None, ctypes.c_void_p(-1).value):
            raise OSError("ICMP is unavailable")

    def echo(self, timeout):
        reply = ctypes.create_string_buffer(256 + self.size)
        started = time.perf_counter()
        count = self.api.IcmpSendEcho(
            self.handle,
            self.address,
            b"\0" * self.size,
            self.size,
            None,
            reply,
            len(reply),
            int(timeout * 1000),
        )
        took = time.perf_counter() - started
        # ICMP_ECHO_REPLY: the address, then the status. 0 is an answer from the target.
        if not count or struct.unpack_from("=I", reply.raw, 4)[0]:
            return None
        return took

    def close(self):
        self.api.IcmpCloseHandle(self.handle)


class Tcp:
    """The time to open a TCP connection, for networks that drop pings."""

    def __init__(self, address):
        self.address = address

    def echo(self, timeout):
        started = time.perf_counter()
        try:
            with socket.create_connection((self.address, 443), timeout):
                return time.perf_counter() - started
        except ConnectionRefusedError:
            return time.perf_counter() - started  # a refusal is an answer too
        except OSError:
            return None

    def close(self):
        pass


def icmp(address):
    return WindowsIcmp(address) if os.name == "nt" else Icmp(address)


class Pinger:
    """Pings one target. ICMP first; the first way that gets an answer is kept."""

    def __init__(self, address, fallback=True):
        self.address = address
        self.fallback = fallback
        self.method = None
        self.tries = 0
        self.ways = {}

    def way(self, name):
        if name not in self.ways:
            self.ways[name] = (Tcp if name == "tcp" else icmp)(self.address)
        return self.ways[name]

    def echo(self, timeout):
        self.tries += 1
        name = self.method
        if name is None:
            name = "tcp" if self.fallback and self.tries % 4 == 0 else "icmp"
        try:
            took = self.way(name).echo(timeout)
        except OSError:  # no route, or this kind of socket is not allowed here
            return None
        if took is not None:
            self.method = name
        return took

    def close(self):
        for way in self.ways.values():
            way.close()


# ------------------------------------------------------------------ public address

# Two DNS servers that answer with the address the question came from.
WHOAMI = (
    ("1.1.1.1", "whoami.cloudflare", 3),
    ("216.239.32.10", "o-o.myaddr.l.google.com", 1),
)


def dns_question(name, kind):
    ident = secrets.token_bytes(2)
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
    return (
        ident
        + struct.pack("!5H", 0, 1, 0, 0, 0)
        + labels
        + b"\0"
        + struct.pack("!2H", 16, kind)
    )


def dns_text(question, answer):
    """The first TXT string of an answer to exactly this question, or None."""
    if len(answer) < len(question) + 13 or answer[:2] != question[:2]:
        return None
    if answer[3] & 15 or not struct.unpack_from("!H", answer, 6)[0]:
        return None
    at = len(question)
    while at < len(answer) and answer[at]:  # the name: labels or a pointer
        if answer[at] >= 192:
            at += 1
            break
        at += answer[at] + 1
    at += 1
    if at + 11 > len(answer) or struct.unpack_from("!H", answer, at)[0] != 16:
        return None
    size = answer[at + 10]
    return answer[at + 11 : at + 11 + size].decode("ascii", "replace")


def public_address():
    """This network's public IPv4 address, or None when it cannot be learned."""
    for server, name, kind in WHOAMI:
        question = dns_question(name, kind)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(2)
                sock.connect((server, 53))
                sock.send(question)
                found = ipaddress.IPv4Address(dns_text(question, sock.recv(512)) or "")
        except (OSError, ValueError):
            continue
        if found.is_global:
            return str(found)
    return None


# ------------------------------------------------------------------ blocks


def runs(ticks, targets, every):
    """[start, end) of every stretch in which no internet target answered."""
    found, start, last = [], None, None

    def finish():
        if start is not None and (last - start) // every + 1 >= RUN:
            found.append((start, last + every))

    for tick in sorted(ticks):
        silent = all(ticks[tick].get(t) is None for t in targets)
        if start is not None and (not silent or tick - last != every):
            finish()
            start = None
        if silent:
            start = tick if start is None else start
            last = tick
    finish()
    return found


def figures(values):
    """[sent, lost, average, lowest, highest, jitter] in tenths of a millisecond."""
    heard = [v for v in values if v is not None]
    steps = [abs(b - a) for a, b in itertools.pairwise(heard)]
    return [
        len(values),
        len(values) - len(heard),
        round(sum(heard) / len(heard) * 1e4) if heard else None,
        round(min(heard) * 1e4) if heard else None,
        round(max(heard) * 1e4) if heard else None,
        round(sum(steps) / len(steps) * 1e4) if steps else None,
    ]


class Prober:
    """Pings the configured targets and holds finished blocks until delivered."""

    def __init__(self, clock=time.time, pinger=Pinger, address=public_address):
        self.clock = clock
        self.pinger = pinger
        self.lookup = address
        self.lock = threading.Lock()
        self.config = None
        self.stop = None
        self.blocks = deque(maxlen=KEEP)
        self.address = None
        self.reset()

    def reset(self):
        self.ticks = {}
        self.methods = {}
        self.first = None  # the tick of the first answer: counting starts here
        self.next = 0
        self.seen = 0

    def configure(self, config):
        """Apply checked settings (see settings()). The same settings change nothing."""
        if config == self.config:
            return
        self.close()
        self.config = config
        if config is None:
            return
        with self.lock:
            self.reset()
        self.stop = threading.Event()
        wanted = [(t, True) for t in config["targets"]]
        if config["gateway"] and config["gateway"] not in config["targets"]:
            wanted.append((config["gateway"], False))
        for address, internet in wanted:
            self.start(self.loop, address, internet, self.stop, config["every"])
        if config["address"]:
            self.start(self.watch_address, self.stop)

    @staticmethod
    def start(work, *args):
        threading.Thread(target=work, args=args, daemon=True, name="ping").start()

    def close(self):
        if self.stop is not None:
            self.stop.set()
        self.stop = self.config = None

    def watch_address(self, stop):
        while True:
            found = self.lookup()
            if stop.is_set():
                return
            self.address = found or self.address
            if stop.wait(ADDRESS_EVERY if found else 60):
                return

    def loop(self, address, internet, stop, every):
        pinger = self.pinger(address, internet)
        try:
            while True:
                now = self.clock()
                tick = int(now // every + 1) * every
                if stop.wait(max(0, tick - now)):
                    return
                took = pinger.echo(TIMEOUT)
                if stop.is_set():
                    return
                self.note(tick, address, took, internet)
                self.methods[address] = pinger.method
        finally:
            pinger.close()

    def note(self, tick, address, took, internet=True):
        with self.lock:
            if took is not None and internet and self.first is None:
                self.first = tick
                self.next = tick - tick % BLOCK
            if self.first is not None and tick >= self.first:
                self.ticks.setdefault(tick, {})[address] = took

    def finish(self):
        """Turn ticks that are settled into blocks."""
        config, now = self.config, self.clock()
        if config is None:
            return
        with self.lock:
            if now < self.seen - 30:  # the clock was set back: start over
                self.reset()
            self.seen = now
            if self.first is None:
                return
            every, targets = config["every"], config["targets"]
            # Late enough that every answer is in and an outage has shown itself.
            settled = now - RUN * every - 3
            if self.next + BLOCK > settled:
                return
            silent = runs(self.ticks, targets, every)
            while self.next + BLOCK <= settled:
                self.block(self.next, silent)
                self.next += BLOCK
            old = self.next - RUN * every - BLOCK
            self.ticks = {t: v for t, v in self.ticks.items() if t >= old}

    def block(self, at, silent):
        ticks = [t for t in sorted(self.ticks) if at <= t < at + BLOCK]
        if not ticks:
            return  # nothing was measured (the host slept): a gap, not an outage
        config = self.config
        down = [
            [max(a, at) - at, min(b, at + BLOCK) - at]
            for a, b in silent
            if a < at + BLOCK and b > at
        ]
        rows = []
        for kind, addresses in (
            ("internet", config["targets"]),
            ("gateway", [config["gateway"]] if config["gateway"] else []),
        ):
            for address in addresses:
                values = [
                    self.ticks[t][address] for t in ticks if address in self.ticks[t]
                ]
                if values:
                    way = self.methods.get(address) or ""
                    rows.append([address, kind, way, *figures(values)])
        seconds = min(BLOCK, len(ticks) * config["every"])
        self.blocks.append(
            {"at": at, "seconds": seconds, "down": down, "targets": rows}
        )

    # What the connector sends ------------------------------------------------

    def message(self):
        """The next blocks for the hub, or None. clock lets the hub correct ours."""
        self.finish()
        if not self.blocks:
            return None
        return {
            "clock": int(self.clock()),
            "address": self.address,
            "blocks": [self.blocks[i] for i in range(min(SEND, len(self.blocks)))],
        }

    def delivered(self, message):
        last = message["blocks"][-1]["at"]
        while self.blocks and self.blocks[0]["at"] <= last:
            self.blocks.popleft()
