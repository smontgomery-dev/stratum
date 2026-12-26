"""Syslog and SNMPv3 trap reception at a site connector.

Network devices send to the connector host at their own site, never to the main
Stratum install, so the main install opens no syslog or SNMP ports. The
connector forwards what it receives to the hub inside its existing encrypted
channel (mutual TLS, or the end-to-end tunnel channel), where syslog_intake.py
parses, classifies and stores it.

Listeners (inside the container; compose.connector.yaml publishes them):

- syslog over TLS, RFC 5425, TCP 6514 (recommended). TLS 1.2+, AEAD ciphers
  only. The connector creates its own certificate unless one is provided in
  ``CONNECTOR_SYSLOG_TLS`` (cert.pem, key.pem). With a ``client-ca.pem`` there
  (or ``CONNECTOR_SYSLOG_CLIENT_CA``), devices must present a certificate issued
  by that CA (mutual TLS).
- syslog over UDP, RFC 5426, port 5514 (published as 514). For devices that
  cannot do TLS. Unencrypted: keep it on the management network.
- plain syslog over TCP (RFC 6587) only when ``CONNECTOR_INTAKE`` lists ``tcp``.
- SNMPv3 traps, UDP 5162 (published as 162), authPriv only (snmp_trap.py).
  Credentials come from the hub (entered per site in Stratum) and stay in memory.

Only senders inside the site's MANAGEMENT_CIDRS are accepted. Each sender is
rate limited, and the buffer is bounded so a flood or a long hub outage cannot
exhaust memory. During an outage log_spool.py moves the oldest messages to disk,
encrypted for the server. Messages are forwarded as received (at most 8 KiB each).
"""

from __future__ import annotations

import asyncio
import base64
import collections
import contextlib
import datetime
import errno
import hashlib
import ipaddress
import json
import logging
import os
import re
import socket
import ssl
import sys
import time
from functools import partial
from pathlib import Path

try:
    import events
except ImportError:  # pragma: no cover - older installs
    events = None  # type: ignore[assignment]
try:
    import snmp_trap
except ImportError:  # pragma: no cover
    snmp_trap = None  # type: ignore[assignment]

LOG = logging.getLogger("stratum.intake")
MAX_MESSAGE = 8192
BUFFER = 20000
BATCH = 300
RATE = 200  # messages per second per sender, with a burst of 2000
BURST = 2000
MAX_CONNECTIONS = 256
IDLE = 600
PORTS = {"udp": 5514, "tcp": 5515, "tls": 6514, "snmp": 5162, "dhcp": 6767}
# Client DHCP requests copied here by an extra "ip helper-address" on the site's
# gateways. Listen only: nothing is ever answered, so the real DHCP server is
# unaffected. Off unless CONNECTOR_INTAKE names "dhcp". The hub reads the
# hostname, vendor class and option 55 fingerprint from each packet.
DHCP_TAG = "<134>1 - - stratum-dhcp-packet - - - "
DHCP_MAX = 1500
# UDP listeners whose port can be set in the console, and the ports that other
# parts of the connector use: syslog over TLS and the DHCP/DNS agents.
MOVABLE = ("udp", "snmp")
RESERVED = (6514, 6516)
# The ports a Windows service was told to use in its environment. An MSI upgrade
# drops that environment, so the next version reads them back from here.
KEPT_PORTS = "service-ports.json"
# A listener whose port was taken is tried again this often (seconds).
RETRY = 60
NAMES = {
    "udp": "syslog",
    "tcp": "syslog",
    "tls": "syslog",
    "snmp": "SNMP traps",
    "dhcp": "DHCP requests",
}


def note(name, message=None, level=logging.INFO, **fields):
    if events is not None:
        events.emit(name, message, **fields)
    else:
        LOG.log(level, "%s %s", message or name, fields)


def enabled() -> set[str]:
    default = "udp,tls,snmp" if os.getenv("CONNECTOR_KIND") == "docker" else ""
    value = os.getenv("CONNECTOR_INTAKE", default)
    return {p.strip().lower() for p in value.split(",") if p.strip().lower() in PORTS}


def configured_ports() -> dict[str, int]:
    """Listening ports from CONNECTOR_INTAKE_PORTS, for example "udp=514,tls=6514,snmp=162".

    Docker maps the standard ports to the defaults above. A native host such as
    the Windows service has no mapping, so it listens on the standard ports.
    """
    ports = {}
    for item in os.getenv("CONNECTOR_INTAKE_PORTS", "").split(","):
        kind, _, number = item.partition("=")
        kind, number = kind.strip().lower(), number.strip()
        if kind in PORTS and number.isdigit() and 0 < int(number) < 65536:
            ports[kind] = int(number)
    return ports


def published() -> dict[str, int | None] | None:
    """Host ports of a Docker connector, or None where there is no port mapping.

    compose.connector.yaml passes its port settings as CONNECTOR_PUBLISHED, such
    as "udp=0.0.0.0:514,tls=127.0.0.1:,snmp=0.0.0.0:162". A loopback address or
    no port means devices cannot reach that listener."""
    value = os.getenv("CONNECTOR_PUBLISHED", "")
    if not value:
        return None
    ports: dict[str, int | None] = {}
    for item in value.split(","):
        kind, _, where = item.strip().partition("=")
        address, _, number = where.rpartition(":")
        if kind in PORTS:
            reachable = number.isdigit() and not address.startswith("127.")
            ports[kind] = int(number) if reachable else None
    return ports


def host_managed() -> bool:
    """In Docker only the host can change the port devices send to."""
    return published() is not None or os.getenv("CONNECTOR_KIND") == "docker"


def asked_ports(value) -> dict[str, int]:
    """Ports the console set, such as {"udp": 5514}. ValueError when unusable."""
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError("ports")  # noqa: TRY004 - one error for a bad setting
    ports = {kind: value[kind] for kind in MOVABLE if value.get(kind) is not None}
    for port in ports.values():
        if type(port) is not int or not 0 < port < 65536 or port in RESERVED:
            raise ValueError("ports")
    if len(set(ports.values())) != len(ports):
        raise ValueError("ports")
    return ports


def windows_rules():
    """Windows Firewall rules as text, or None when the firewall is off or this is
    not Windows. Only reads the registry, which the service account may do."""
    if sys.platform != "win32":
        return None
    import winreg

    policy = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy"
    group = r"SOFTWARE\Policies\Microsoft\WindowsFirewall\FirewallRules"
    on = []
    for profile in ("DomainProfile", "StandardProfile", "PublicProfile"):
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE, policy + "\\" + profile
            ) as key:
                on.append(winreg.QueryValueEx(key, "EnableFirewall")[0])
        except OSError:
            on.append(1)
    if not any(on):
        return None
    rules = []
    for path in (policy + r"\FirewallRules", group):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
                for index in range(winreg.QueryInfoKey(key)[1]):
                    value = winreg.EnumValue(key, index)[1]
                    if isinstance(value, str):
                        rules.append(value)
        except OSError:
            if path != group:
                return None
    return rules


def firewall_allows(port: int, program: str, rules) -> bool:
    """Whether inbound UDP to this program on this port has a rule. Rules look like
    v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=17|LPort=514|App=C:\\x.exe|..."""
    allowed = False
    for text in rules:
        fields: dict[str, list[str]] = {}
        for item in text.split("|"):
            name, found, value = item.partition("=")
            if found:
                fields.setdefault(name, []).append(value)
        first = {name: values[0] for name, values in fields.items()}
        app = os.path.expandvars(first.get("App", ""))
        if (
            first.get("Active") != "TRUE"
            or first.get("Dir") != "In"
            or first.get("Protocol", "17") != "17"
            or (app and app.lower() != program.lower())
            # A rule for every program must name the port, and not one service.
            or (
                not app
                and ("LPort" not in fields or {"Svc", "AppPkgId"} & first.keys())
            )
        ):
            continue
        ports = fields.get("LPort", []) + fields.get("LPort2_10", [])
        if ports and not any(_covers(item, port) for item in ports):
            continue
        if first.get("Action") == "Block":
            return False  # a block rule wins over every allow rule
        allowed = allowed or first.get("Action") == "Allow"
    return allowed


def _covers(item: str, port: int) -> bool:
    low, _, high = item.partition("-")
    if not low.isdigit():
        return False
    return int(low) <= port <= (int(high) if high.isdigit() else int(low))


def host_conflicts() -> dict[str, dict]:
    """Ports the installer found taken on the Docker host: CONNECTOR_BUSY, such as
    "udp:514:rsyslogd". The container cannot see them itself."""
    found = {}
    for item in os.getenv("CONNECTOR_BUSY", "").split(","):
        match = re.fullmatch(r"(\w+):(\d{1,5}):([\w. -]{0,64})", item.strip())
        if match and match[1] in PORTS:
            found[match[1]] = {"port": int(match[2]), "owner": match[3]}
    return found


def port_owner(port: int, protocol: str = "udp") -> str | None:
    """The program that holds an IPv4 port on this Windows computer.

    None when it is free, "" when the program cannot be named. Only reads the
    system's tables, which the service account may do."""
    if sys.platform != "win32":
        return None
    import ctypes
    from ctypes import wintypes

    helper = ctypes.WinDLL("iphlpapi")
    udp = protocol == "udp"
    query = helper.GetExtendedUdpTable if udp else helper.GetExtendedTcpTable
    # UDP_TABLE_OWNER_PID: address, port, pid. TCP_TABLE_OWNER_PID_LISTENER:
    # state, address, port, remote address, remote port, pid.
    table, width, port_at, pid_at = (1, 3, 1, 2) if udp else (3, 6, 2, 5)
    size = wintypes.DWORD(0)
    data = None
    for _ in range(5):
        code = query(data, ctypes.byref(size), False, socket.AF_INET, table, 0)
        if code == 0 and data is not None:
            break
        if code not in (0, 122):  # ERROR_INSUFFICIENT_BUFFER
            return None
        size.value += 1024
        data = ctypes.create_string_buffer(size.value)
    else:
        return None
    if data is None:
        return None
    words = memoryview(data.raw[: 4 + 4 * width * _word(data.raw, 0)]).cast("I")
    for row in range(words[0]):
        first = 1 + row * width
        if socket.ntohs(words[first + port_at] & 0xFFFF) == port:
            return process_name(words[first + pid_at])
    return None


def _word(data: bytes, at: int) -> int:
    return int.from_bytes(data[at * 4 : at * 4 + 4], sys.byteorder)


def process_name(pid: int) -> str:
    """From the process list, which needs no rights on the process itself."""
    import ctypes
    from ctypes import wintypes

    class Entry(ctypes.Structure):
        _fields_ = [
            ("size", wintypes.DWORD),
            ("usage", wintypes.DWORD),
            ("pid", wintypes.DWORD),
            ("heap", ctypes.c_size_t),
            ("module", wintypes.DWORD),
            ("threads", wintypes.DWORD),
            ("parent", wintypes.DWORD),
            ("priority", wintypes.LONG),
            ("flags", wintypes.DWORD),
            ("name", wintypes.WCHAR * 260),
        ]

    kernel = ctypes.WinDLL("kernel32")
    kernel.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    for step in (kernel.Process32FirstW, kernel.Process32NextW):
        step.argtypes = [wintypes.HANDLE, ctypes.POINTER(Entry)]
    snapshot = kernel.CreateToolhelp32Snapshot(2, 0)  # TH32CS_SNAPPROCESS
    if snapshot in (None, wintypes.HANDLE(-1).value):
        return ""
    try:
        entry = Entry(size=ctypes.sizeof(Entry))
        more = kernel.Process32FirstW(snapshot, ctypes.byref(entry))
        while more:
            if entry.pid == pid:
                return entry.name[:64]
            more = kernel.Process32NextW(snapshot, ctypes.byref(entry))
    finally:
        kernel.CloseHandle(snapshot)
    return ""


def datagram_socket(host: str, port: int) -> socket.socket:
    """A bound UDP socket. On Windows it is exclusive, so another program can
    neither share the port unnoticed nor take single addresses of it."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        if sys.platform == "win32":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        sock.setblocking(False)
        sock.bind((host, port))
    except BaseException:
        sock.close()
        raise
    return sock


def inside(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if ip.version != 4:
        return False
    from drivers import permitted

    return permitted(str(ip))


def taken_text(kind: str, port: int, owner: str) -> str:
    protocol = "TCP" if kind in ("tcp", "tls") else "UDP"
    return f"{protocol} {port} is in use by {owner or 'another program'}"


class Bucket:
    def __init__(self):
        self.tokens = float(BURST)
        self.at = time.monotonic()

    def take(self) -> bool:
        moment = time.monotonic()
        self.tokens = min(BURST, self.tokens + (moment - self.at) * RATE)
        self.at = moment
        if self.tokens >= 1:
            self.tokens -= 1
            return True
        return False


class Activity:
    """What reached each listener, for the console (listeners.py on the hub).

    One count per kind of traffic: how much came in, who sent it, and what was
    refused and why. Only counts, addresses and times: never a message, a user name
    or a secret. Everything is in memory and bounded, because anyone who can reach
    a UDP port can make up sender addresses.

    A listener calls saw() for a packet it took, refuse() for one it did not, and
    port() when it opens or fails. Syslog, traps and DHCP report from here, flow
    records from flow_collector.py."""

    SENDERS = 256  # remembered per kind
    SHOWN = 12  # sent to the hub per kind and per list
    MINUTES = 60
    CHANGED_EVERY = 15  # seconds between reports while something arrives
    QUIET_EVERY = 60

    def __init__(self):
        self.since = int(time.time())
        self.kinds: dict[str, dict] = {}
        self.ports: dict[str, dict] = {}
        self.dirty = True
        self.told: float | None = None

    def _kind(self, kind):
        return self.kinds.setdefault(
            kind,
            {
                "received": 0,
                "refused": 0,
                "bytes": 0,
                "last": None,
                "last_refused": None,
                "reasons": collections.Counter(),
                "minutes": {},
                "senders": {},
            },
        )

    def _sender(self, held, source):
        senders = held["senders"]
        x = senders.pop(source, None)
        if x is None:
            if len(senders) >= self.SENDERS:
                # The longest silent one, but rather an address that was refused
                # than a device: made-up senders must not push real ones out.
                gone = next((a for a, s in senders.items() if not s["received"]), None)
                senders.pop(gone if gone is not None else next(iter(senders)))
            x = {"received": 0, "refused": 0, "last": None, "last_refused": None, "reason": None}  # fmt: skip
        senders[source] = x  # newest at the end
        return x

    def _minute(self, held, moment, at):
        minute = int(moment) // 60
        counts = held["minutes"].get(minute)
        if counts is None:
            for old in [m for m in held["minutes"] if m <= minute - self.MINUTES]:
                del held["minutes"][old]
            counts = held["minutes"][minute] = [0, 0]
        counts[at] += 1

    def saw(self, kind: str, source: str, size: int = 0, moment=None):
        moment = time.time() if moment is None else moment
        held = self._kind(kind)
        held["received"] += 1
        held["bytes"] += size
        held["last"] = int(moment)
        self._minute(held, moment, 0)
        x = self._sender(held, source)
        x["received"] += 1
        x["last"] = int(moment)
        self.dirty = True

    def refuse(self, kind: str, source: str | None, reason: str, size=0, moment=None):
        """A packet that arrived but was not taken. Without a source: a message
        that was taken and then lost, such as when the buffer is full."""
        moment = time.time() if moment is None else moment
        held = self._kind(kind)
        held["refused"] += 1
        held["bytes"] += size
        held["last_refused"] = int(moment)
        held["reasons"][reason[:60]] += 1
        self._minute(held, moment, 1)
        if source is not None:
            x = self._sender(held, source)
            x["refused"] += 1
            x["last_refused"] = int(moment)
            x["reason"] = reason[:60]
        self.dirty = True

    def port(self, kind: str, port: int | None, problem: str | None = None):
        """For listeners whose ports the hub does not learn another way."""
        self.ports[kind] = {"port": port, "problem": (problem or "")[:160] or None}
        self.dirty = True

    def message(self, moment=None):
        """What the next exchange carries, or None while nothing is due."""
        tick = time.monotonic()
        wait = self.CHANGED_EVERY if self.dirty else self.QUIET_EVERY
        if self.told is not None and tick - self.told < wait:
            return None
        clock = int(time.time() if moment is None else moment)
        minute = clock // 60
        kinds = {}
        for kind, held in self.kinds.items():
            newest = [{"address": a, **x} for a, x in reversed(held["senders"].items())]
            taken = [x for x in newest if x["received"]][: self.SHOWN]
            missed = [x for x in newest if not x["received"]][: self.SHOWN]
            span = range(minute - self.MINUTES + 1, minute + 1)
            kinds[kind] = {
                **{k: held[k] for k in ("received", "refused", "bytes", "last", "last_refused")},
                "reasons": dict(held["reasons"].most_common(8)),
                # Oldest minute first; the last one is still running.
                "minutes": [held["minutes"].get(m, (0, 0))[0] for m in span],
                "missed": [held["minutes"].get(m, (0, 0))[1] for m in span],
                "senders": taken + missed,
                "sender_count": len(held["senders"]),
            }  # fmt: skip
        return {
            "since": self.since,
            "clock": clock,
            "kinds": kinds,
            "ports": {k: dict(v) for k, v in self.ports.items()},
        }

    def delivered(self):
        self.told = time.monotonic()
        self.dirty = False


# Shared by every listener of this connector.
ACTIVITY = Activity()


class Intake:
    def __init__(self, state: Path | None = None, accept=inside, activity=None):
        self.activity = ACTIVITY if activity is None else activity
        self.buffer: collections.deque = collections.deque()
        self.flight = 0  # of these, how many the current exchange carries
        self.accept = accept
        self.buckets: dict[str, Bucket] = {}
        self.counts: collections.Counter[str] = collections.Counter()
        self.refused: collections.Counter[str] = collections.Counter()
        self.listening: dict[str, int] = {}
        self.failed: dict[str, str] = {}  # settings the hub sent
        # Listeners that are not up: {kind: {"port", "text", "owner"}}.
        self.down: dict[str, dict] = {}
        self.retrying: asyncio.Task | None = None
        # Ports: this computer's own setting, what the console set, and the
        # console's ports that could not be opened (same shape as `down`).
        self.local: dict[str, int] = {}
        self.wanted: dict[str, int] = {}
        self.missed: dict[str, dict] = {}
        self.asked: dict[str, int] = {}  # the port each open listener was given
        self.open: dict = {}
        self.host = "0.0.0.0"
        self.gate = asyncio.Semaphore(MAX_CONNECTIONS)
        self.lock = asyncio.Lock()
        self.moving: asyncio.Task | None = None
        self.changed = False  # report at the next exchange, not in a minute
        self.state = state or Path(os.getenv("CONNECTOR_STATE", "state"))
        self.certificate: str | None = None
        self.mutual = False
        self.servers: list = []
        self.limited_at: dict[str, float] = {}

    # ---------------------------------------------------------- intake

    def refuse(self, kind: str, source: str | None, reason: str, size=0):
        self.refused[reason] += 1
        self.activity.refuse(kind, source, reason, size)

    def admit(self, source: str, kind: str = "udp", size=0) -> bool:
        if not self.accept(source):
            self.refuse(kind, source, "outside management ranges", size)
            return False
        bucket = self.buckets.get(source)
        if bucket is None:
            if len(self.buckets) > 4096:
                self.buckets.clear()
            bucket = self.buckets[source] = Bucket()
        if not bucket.take():
            self.refuse(kind, source, "rate limited", size)
            if time.monotonic() - self.limited_at.get(source, 0) > 300:
                self.limited_at[source] = time.monotonic()
                note("syslog.rate_limited", source=source, limit=RATE)
            return False
        return True

    def make_room(self):
        if len(self.buffer) >= BUFFER:
            # Not one that is on its way to the hub: delivered() removes those.
            at = self.flight if self.flight < len(self.buffer) else 0
            self.flight = self.flight if at else 0
            lost = self.buffer[at]
            del self.buffer[at]
            dhcp = (lost.get("raw") or "").startswith(DHCP_TAG)
            self.refuse("dhcp" if dhcp else lost["transport"], None, "buffer full")

    def add(self, record: dict, size=0):
        self.make_room()
        self.buffer.append(record)
        self.counts[record["transport"]] += 1
        self.activity.saw(record["transport"], record["source"], size)

    def syslog(self, raw: bytes, source: str, transport: str):
        size = len(raw)
        raw = raw.strip(b"\r\n\x00")
        if not raw or not self.admit(source, transport, size):
            return
        self.add(
            {
                "source": source,
                "raw": raw[:MAX_MESSAGE].decode("utf-8", "replace"),
                "transport": transport,
                "received": int(time.time()),
            },
            size,
        )

    def dhcp(self, data: bytes, source: str):
        """One relayed client request, forwarded whole as a tagged syslog record."""
        # BOOTREQUEST for Ethernet with the DHCP magic cookie; anything else is noise.
        if (
            not 240 <= len(data) <= DHCP_MAX
            or data[0] != 1
            or data[1] != 1
            or data[2] != 6
            or data[236:240] != b"\x63\x82\x53\x63"
        ):
            self.refuse("dhcp", source, "DHCP malformed", len(data))
            return
        if not self.admit(source, "dhcp", len(data)):
            return
        self.buffer_dhcp(data, source)

    def buffer_dhcp(self, data: bytes, source: str):
        self.make_room()
        self.buffer.append(
            {
                "source": source,
                "raw": DHCP_TAG + base64.b64encode(data).decode("ascii"),
                "transport": "udp",
                "received": int(time.time()),
            }
        )
        self.counts["dhcp"] += 1
        self.activity.saw("dhcp", source, len(data))

    def trap(self, data: bytes, source: str):
        if not self.admit(source, "snmp", len(data)):
            return
        # The secrets of the site's trap user stay on the server, which decodes the trap
        # (syslog_intake.open_traps). Here only its outer form is checked.
        try:
            if snmp_trap is None:
                raise ValueError()
            snmp_trap.envelope(data)
        except snmp_trap.Refused as reason:
            self.refuse("snmp", source, "SNMP " + str(reason), len(data))
            return
        except Exception:  # noqa: BLE001 - malformed input must not stop the listener
            self.refuse("snmp", source, "SNMP malformed", len(data))
            return
        self.add(
            {
                "source": source,
                "sealed": base64.b64encode(data).decode("ascii"),
                "transport": "snmp",
                "received": int(time.time()),
            },
            len(data),
        )

    # ---------------------------------------------------------- hub exchange

    def peek(self, limit=BATCH) -> list:
        """The oldest records, kept until delivered() after the hub's reply."""
        out: list[dict] = []
        size = 0
        for record in self.buffer:
            size += len(record.get("raw") or record.get("sealed") or "") + 400
            if len(out) >= limit or size > 2_000_000:
                break
            out.append(record)
        self.flight = len(out)
        return out

    def delivered(self, count: int):
        for _ in range(min(count, self.flight)):
            self.buffer.popleft()
        self.flight = 0

    def spill(self, limit: int, room: int) -> list:
        """Take the oldest records out for the disk (log_spool.py), except those on
        their way to the hub and copies of DHCP requests."""
        sent = [self.buffer.popleft() for _ in range(self.flight)]
        out: list[dict] = []
        stay: list[dict] = []
        size = 0
        while self.buffer and len(out) < limit and size < room:
            record = self.buffer.popleft()
            text = record.get("raw") or record.get("sealed") or ""
            if text.startswith(DHCP_TAG):
                stay.append(record)
                continue
            out.append(record)
            size += len(text) + 100
        self.buffer.extendleft(reversed(sent + stay))
        return out

    def unspill(self, records: list):
        """Put back what could not be written, in its old place."""
        sent = [self.buffer.popleft() for _ in range(self.flight)]
        self.buffer.extendleft(reversed(sent + records))

    def status(self) -> dict:
        listening = dict(self.listening)
        failed = dict(self.failed)
        # The ports devices send to, and who holds one that is taken.
        ports: dict[str, int | None] = {
            **listening,
            **{kind: item["port"] for kind, item in self.down.items()},
        }
        conflicts = {
            kind: {"port": item["port"], "owner": item["owner"]}
            for kind, item in self.down.items()
            if item["owner"] is not None
        }
        host = published()
        if host is not None:
            taken = host_conflicts()
            for kind in list(ports):
                if kind not in host:
                    continue
                ports[kind] = host[kind]
                if host[kind] is None:
                    # Up inside the container, but no device can reach it.
                    listening.pop(kind, None)
                    failed[kind] = "Not published on the host"
                    if kind in taken:
                        conflicts[kind] = taken[kind]
                        ports[kind] = taken[kind]["port"]
                        failed[kind] = taken_text(kind, **taken[kind])
        failed.update({kind: item["text"] for kind, item in self.down.items()})
        allowed: dict[str, bool] = {}
        if getattr(sys, "frozen", False):
            rules = windows_rules()
            if rules is not None:
                allowed = {
                    kind: firewall_allows(listening[kind], sys.executable, rules)
                    for kind in MOVABLE
                    if kind in listening
                }
        self.changed = False
        return {
            "listening": listening,
            "ports": ports,
            "conflicts": conflicts,
            "failed": failed,
            # For the port setting in the console (receiver_ports.py).
            "local": dict(self.local),
            "wanted": dict(self.wanted),
            "missed": {
                kind: {"port": item["port"], "text": item["text"]}
                for kind, item in self.missed.items()
            },
            "fixed": host_managed(),
            "windows_firewall": allowed,
            "received": dict(self.counts),
            "refused": dict(self.refused.most_common(12)),
            "buffered": len(self.buffer),
            "certificate": self.certificate,
            "mutual_tls": self.mutual,
        }

    # ---------------------------------------------------------- listeners

    def tls_context(self) -> ssl.SSLContext:
        operator = Path(os.getenv("CONNECTOR_SYSLOG_TLS", "") or "/nonexistent")
        cert, key = operator / "cert.pem", operator / "key.pem"
        if not (cert.is_file() and key.is_file()):
            # No operator certificate: the connector's own, kept in its state folder.
            folder = self.state / "syslog-tls"
            cert, key = folder / "cert.pem", folder / "key.pem"
            if not (cert.is_file() and key.is_file()):
                folder.mkdir(parents=True, exist_ok=True)
                make_certificate(cert, key)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20")
        context.options |= ssl.OP_NO_COMPRESSION | ssl.OP_NO_RENEGOTIATION
        context.load_cert_chain(cert, key)
        client_ca = os.getenv("CONNECTOR_SYSLOG_CLIENT_CA", "") or str(
            operator / "client-ca.pem"
        )
        if Path(client_ca).is_file():
            context.load_verify_locations(client_ca)
            context.verify_mode = ssl.CERT_REQUIRED
            self.mutual = True
        self.certificate = cert.read_text()
        return context

    async def start(
        self, kinds: set[str] | None = None, host: str = "0.0.0.0", ports=None
    ):
        kinds = enabled() if kinds is None else kinds
        ports = {**PORTS, **configured_ports(), **(ports or {})}
        self.host = host
        self.local = {kind: ports[kind] for kind in MOVABLE if kind in kinds}
        self.keep_ports()
        async with self.lock:
            for kind in sorted(kinds - set(MOVABLE)):
                await self.listen(kind, ports[kind])
            await self.move()
        return self

    def keep_ports(self):
        """Remember ports other than the standard ones for the next version of the
        Windows service (site_firewall.ports). Written by the running service, so
        a value that only its environment had is not lost with an upgrade."""
        if sys.platform != "win32" or not os.getenv("CONNECTOR_STATE"):
            return
        path = self.state / KEPT_PORTS
        given = configured_ports()
        try:
            if {given.get("udp", 514), given.get("snmp", 162)} == {514, 162}:
                path.unlink(missing_ok=True)
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(json.dumps(self.local), encoding="utf-8")
        except OSError:
            pass

    def request_ports(self, value):
        """Ports set in the console, or None for this computer's own setting. Safe
        to call at any time: a running intake moves its listeners by itself."""
        try:
            wanted = asked_ports(value)
        except ValueError:
            return False
        if wanted == self.wanted:
            return True
        self.wanted = wanted
        self.changed = True
        if self.local and (self.moving is None or self.moving.done()):
            self.moving = asyncio.create_task(self.follow())
        return True

    async def follow(self):
        done = None
        while done != self.wanted:  # another change may arrive while moving
            done = dict(self.wanted)
            async with self.lock:
                await self.move()

    async def move(self):
        """Bring the UDP listeners to the ports they should have. The new port is
        opened before the old one closes, so a taken port loses nothing.

        `missed` holds a port that could not be opened while another still
        listens; `down` a kind with no listener at all."""
        wanted = {} if host_managed() else self.wanted
        target = {kind: wanted.get(kind, port) for kind, port in self.local.items()}
        known = {**self.down, **self.missed}
        if len(target) > 1 and target["udp"] == target["snmp"] != 0:
            # The console's port is this computer's own port for the other kind.
            text = f"UDP {target['udp']} is already used by the Stratum Sensor itself"
            clash = {
                kind: {"port": target[kind], "text": text, "owner": None}
                for kind in wanted
                if kind in target
            }
            target = {k: self.asked.get(k) or p for k, p in self.local.items()}
        else:
            clash = {}
        moving = {k: port for k, port in target.items() if self.asked.get(k) != port}
        before = dict(self.asked)
        # Two listeners that trade ports have to let go of them first.
        for kind in moving:
            others = [port for k, port in moving.items() if k != kind]
            if before.get(kind) and before[kind] in others:
                await self.release(kind)
        self.missed = clash
        for kind, port in moving.items():
            try:
                await self.replace(kind, port)
                continue
            except (OSError, ValueError) as exc:
                problem = self.problem(kind, port, exc, known)
            # Rather an earlier port than none.
            for spare in (before.get(kind), self.local[kind]):
                if kind in self.asked:
                    break
                if spare and spare != port and spare not in self.asked.values():
                    with contextlib.suppress(OSError, ValueError):
                        await self.replace(kind, spare)
            (self.missed if kind in self.asked else self.down)[kind] = problem
        self.changed = True
        if (self.down or self.missed) and (
            self.retrying is None or self.retrying.done()
        ):
            self.retrying = asyncio.create_task(self.recover())

    async def recover(self):
        """Try the listeners that are down again, so one comes back when the
        other program lets go of its port."""
        while self.down or self.missed:
            await asyncio.sleep(RETRY)
            async with self.lock:
                for kind in sorted(set(self.down) - set(MOVABLE)):
                    await self.listen(kind, self.down[kind]["port"])
                if self.down or self.missed:
                    await self.move()

    async def release(self, kind):
        server = self.open.pop(kind, None)
        self.asked.pop(kind, None)
        self.listening.pop(kind, None)
        if server is None:
            return
        self.servers.remove(server)
        server.close()
        protocol = server.get_protocol()
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(protocol.closed.wait(), 5)
        await asyncio.sleep(0)  # the socket closes right after connection_lost

    async def replace(self, kind, number):
        """Open a listener, then close the one it takes over from."""
        server, port = await self.bind(kind, number)
        await self.release(kind)
        self.servers.append(server)
        self.open[kind] = server
        self.asked[kind] = number
        self.listening[kind] = port
        self.down.pop(kind, None)
        note("syslog.listener.started", transport=kind, port=port)
        if kind in ("udp", "tcp"):
            note(
                "system.insecure_transport",
                "Plain syslog accepted. Prefer TLS (6514) where devices support it.",
                transport=kind,
            )

    async def bind(self, kind, number):
        if kind in ("udp", "snmp", "dhcp"):
            sock = datagram_socket(self.host, number)
            loop = asyncio.get_running_loop()
            transport, _ = await loop.create_datagram_endpoint(
                partial(Datagram, self, kind), sock=sock
            )
            return transport, transport.get_extra_info("sockname")[1]
        context = self.tls_context() if kind == "tls" else None
        server = await asyncio.start_server(
            partial(self.stream, kind=kind, gate=self.gate),
            self.host,
            number,
            ssl=context,
            ssl_handshake_timeout=10 if context else None,
        )
        return server, server.sockets[0].getsockname()[1]

    async def listen(self, kind, number):
        """Open one listener. A failure is recorded and leaves the others alone."""
        try:
            await self.replace(kind, number)
        except (OSError, ssl.SSLError, ValueError) as exc:
            self.down[kind] = self.problem(kind, number, exc, self.down)
            return False
        return True

    def problem(self, kind, number, exc, known):
        """Why a port could not be opened. Logged once, not at every retry."""
        text, owner = type(exc).__name__, None
        # Windows answers 10013 when the other program's socket is exclusive.
        code = getattr(exc, "winerror", None) or getattr(exc, "errno", None)
        if code in (errno.EADDRINUSE, 10048, 10013):
            try:
                protocol = "udp" if kind in ("udp", "snmp", "dhcp") else "tcp"
                owner = port_owner(number, protocol)
            except (OSError, ValueError, AttributeError):
                owner = None
            if owner is None and code != 10013:
                owner = ""
            if owner is not None:
                text = taken_text(kind, number, owner)
        elif isinstance(exc, PermissionError):
            text = f"The Stratum Sensor may not open port {number} on this computer"
        before = known.get(kind)
        if before is None or before["text"] != text or before["port"] != number:
            note(
                "syslog.listener.failed",
                f"The Stratum Sensor cannot receive {NAMES[kind]}: {text}."
                f" Trying again every {RETRY} seconds.",
                level=logging.ERROR,
                transport=kind,
                port=number,
                error=type(exc).__name__,
            )
        return {"port": number, "text": text, "owner": owner}

    async def stream(self, reader, writer, kind, gate):
        peer = writer.get_extra_info("peername") or ("", 0)
        source = str(peer[0])
        if not self.accept(source):
            self.refuse(kind, source, "outside management ranges")
            writer.close()
            return
        if gate.locked():
            self.refuse(kind, source, "too many connections")
            writer.close()
            return
        async with gate:
            try:
                await self.frames(reader, source, kind)
            except (
                TimeoutError,
                ConnectionError,
                ssl.SSLError,
                asyncio.IncompleteReadError,
                asyncio.LimitOverrunError,
                ValueError,
            ):
                pass
            finally:
                writer.close()

    async def frames(self, reader, source, kind):
        """RFC 6587/5425 octet counting, or newline-delimited frames."""
        while True:
            first = await asyncio.wait_for(reader.read(1), IDLE)
            if not first:
                return
            if first.isdigit():
                digits = first + await asyncio.wait_for(reader.readuntil(b" "), IDLE)
                size = int(digits[:-1])
                if size <= 0 or size > MAX_MESSAGE * 8:
                    raise ValueError("frame size")
                data = await asyncio.wait_for(reader.readexactly(size), IDLE)
            else:
                rest = await asyncio.wait_for(reader.readuntil(b"\n"), IDLE)
                data = first + rest
            self.syslog(data, source, kind)

    def close(self):
        for task in (self.retrying, self.moving):
            if task is not None:
                task.cancel()
        for server in self.servers:
            server.close()
        self.servers.clear()


class Datagram(asyncio.DatagramProtocol):
    def __init__(self, intake: Intake, kind: str):
        self.intake = intake
        self.kind = kind
        self.closed = asyncio.Event()

    def connection_lost(self, exc):
        self.closed.set()

    def datagram_received(self, data, addr):
        if self.kind == "snmp":
            self.intake.trap(data, str(addr[0]))
        elif self.kind == "dhcp":
            self.intake.dhcp(data, str(addr[0]))
        else:
            self.intake.syslog(data, str(addr[0]), "udp")


def make_certificate(cert_path: Path, key_path: Path):
    """A self-signed ECDSA certificate for the site's syslog TLS listener."""
    import socket

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = os.getenv("CONNECTOR_SYSLOG_NAME") or socket.gethostname() or "stratum-site"
    names: list[x509.GeneralName] = [x509.DNSName(name)]
    for item in os.getenv("CONNECTOR_SYSLOG_ADDRESSES", "").split(","):
        try:
            names.append(x509.IPAddress(ipaddress.ip_address(item.strip())))
        except ValueError:
            pass
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name[:64])])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=825))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    key_path.chmod(0o600)
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def digest(config: dict | None) -> str:
    return hashlib.sha256(
        json.dumps(config or {}, sort_keys=True).encode()
    ).hexdigest()[:32]
