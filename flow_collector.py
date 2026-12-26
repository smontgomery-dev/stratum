"""NetFlow, IPFIX and sFlow reception at a site connector.

Network devices send flow records to the connector at their own site, like syslog
(site_receiver.py). They arrive in volumes that must not cross the hub link, so the
connector decodes them here and adds them up. Every five minutes, and every minute
for a device that has just started sending, it hands the hub one batch per device:
the largest conversations, and the rest summed per application and interface. The hub
stores them in flow_analysis.py.

What is read, told apart by the version in the packet and not by the port:

- NetFlow version 5 and version 9 (RFC 3954), IPFIX (RFC 7011) with templates,
  options data for sampling rates, interface names and application names, and
  both directions in one record (OUT_BYTES, RFC 5103 and Cisco ASA counters);
- sFlow version 5: sampled packet headers, multiplied by the sampling rate.

Nothing listens until Flow analysis is turned on for the site in Stratum. Only
senders inside MANAGEMENT_CIDRS are accepted, everything held in memory is bounded,
and packet contents are never kept: a record is two addresses, a protocol, the
service port, two interfaces and counters.
"""

from __future__ import annotations

import asyncio
import collections
import contextlib
import ipaddress
import logging
import os
import secrets
import socket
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

LOG = logging.getLogger("stratum.flows")
PORTS = {"netflow": 2055, "sflow": 6343}
# Ports other parts of the connector use.
RESERVED = (514, 162, 5514, 5162, 6514, 6516)
WINDOW = 300  # seconds one batch covers, aligned
EARLY = 60  # a new exporter reports this often until it has a full window
TOP = 250  # conversations per batch; the rest is summed per application
REST = 100  # rows the rest may take
KEYS = 60_000  # conversations held per exporter and window
EXPORTERS = 64
TEMPLATES = 256
FIELDS = 200
QUEUE = 400  # batches kept while the hub is away
SEND_ROWS = 2400
RATE, BURST = 4000, 20_000  # packets per second over all exporters
RETRY = 60
STATUS_EVERY = 30
VARIABLE = 65535
REVERSE = 29305  # RFC 5103
UNKNOWN_IF = 0

# Information elements by number (IANA "IPFIX Information Elements").
BYTES, PACKETS, PROTO = 1, 2, 4
SPORT, SRC4, INPUT = 7, 8, 10
DPORT, DST4, OUTPUT = 11, 12, 14
OUT_BYTES, OUT_PACKETS = 23, 24
SRC6, DST6 = 27, 28
SAMPLING, SAMPLER_ID, SAMPLER_RATE = 34, 48, 50
DIRECTION, IF_NAME, IF_DESC = 61, 82, 83
TOTAL_BYTES, TOTAL_PACKETS = 85, 86
APP_ID, APP_NAME = 95, 96
FWD_BYTES, REV_BYTES, FWD_PACKETS, REV_PACKETS = 231, 232, 298, 299
SELECTOR, SAMPLE_EVERY, SAMPLE_SPACE = 302, 305, 306
R_BYTES, R_PACKETS = -1, -2  # reverse counters of a biflow
WANTED = {
    BYTES, PACKETS, PROTO, SPORT, SRC4, INPUT, DPORT, DST4, OUTPUT, OUT_BYTES,
    OUT_PACKETS, SRC6, DST6, SAMPLING, SAMPLER_ID, SAMPLER_RATE, DIRECTION, IF_NAME,
    IF_DESC, TOTAL_BYTES, TOTAL_PACKETS, APP_ID, APP_NAME, FWD_BYTES, REV_BYTES,
    FWD_PACKETS, REV_PACKETS, SELECTOR, SAMPLE_EVERY, SAMPLE_SPACE,
}  # fmt: skip
TEXT = {IF_NAME, IF_DESC, APP_NAME}

# Ports that name a service. The side of a conversation that uses one is its server.
# flow_analysis.py gives them names; a test keeps the two in step.
SERVICES = frozenset(
    {
        20, 21, 22, 23, 25, 37, 43, 49, 53, 67, 68, 69, 80, 88, 102, 110, 111, 119, 123,
        135, 137, 138, 139, 143, 161, 162, 179, 194, 389, 427, 443, 445, 464, 465, 500,
        502, 514, 515, 520, 546, 547, 548, 554, 587, 623, 631, 636, 853, 860, 873, 902,
        989, 990, 993, 995, 1194, 1433, 1434, 1521, 1645, 1646, 1701, 1723, 1812, 1813,
        1883, 1900, 2049, 2055, 2375, 2376, 3074, 3128, 3260, 3268, 3269, 3306, 3389,
        3478, 3479, 3480, 3481, 4500, 4739, 4789, 5004, 5005, 5060, 5061, 5201, 5222,
        5228, 5246, 5247, 5353, 5355, 5357, 5432, 5671, 5672, 5900, 5938, 5985, 5986,
        6343, 6379, 6443, 6514, 6516, 7680, 8006, 8080, 8443, 8883, 9000, 9042, 9092,
        9100, 9200, 9443, 10050, 10051, 10123, 11211, 19302, 27017, 32400, 41641, 51820,
    }
)  # fmt: skip


def note(name, message, level=logging.INFO, **fields):
    if events is not None and name in getattr(events, "CATALOG", {}):
        events.emit(name, message, **fields)
    else:
        LOG.log(level, "%s %s", message, fields)


def settings(value) -> dict[str, int] | None:
    """The hub's setting: {"netflow": port, "sflow": port}, or None for off."""
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ValueError("flows")  # noqa: TRY004 - one error for a bad setting
    ports = {}
    for kind, standard in PORTS.items():
        port = value.get(kind, standard)
        if type(port) is not int or not 0 < port < 65536 or port in RESERVED:
            raise ValueError("flows")
        ports[kind] = port
    if ports["netflow"] == ports["sflow"]:
        raise ValueError("flows")
    return ports


def clean(raw: bytes, limit=80) -> str:
    """Text a device sent: printable, without padding."""
    text = raw.split(b"\x00", 1)[0].decode("utf-8", "replace")
    return "".join(c for c in text if c.isprintable())[:limit].strip()


def service(src, dst, proto, sport, dport):
    """(client, server, port, up): which side serves, and on what port. up is True
    when the packet travels from client to server. Both directions of a
    conversation always give the same client, server and port."""
    if proto not in (6, 17, 132) or sport == dport:
        port = sport if proto in (6, 17, 132) else 0
        # No side is the server by its port: take the public one, else the higher.
        up = (outside(dst), dst) > (outside(src), src)
    else:
        known_s, known_d = sport in SERVICES, dport in SERVICES
        up = known_d if known_s != known_d else dport < sport
        port = dport if up else sport
    return (src, dst, port, True) if up else (dst, src, port, False)


_outside: dict[str, bool] = {}


def outside(address: str) -> bool:
    found = _outside.get(address)
    if found is None:
        if len(_outside) > 50_000:
            _outside.clear()
        found = _outside[address] = ipaddress.ip_address(address).is_global
    return found


class Template:
    """How one kind of record is laid out. scope is above 0 for options data."""

    __slots__ = ("fields", "fixed", "scope", "size")

    def __init__(self, fields, scope=0):
        self.scope = scope
        self.size = sum(1 if n == VARIABLE else n for _, n in fields)
        self.fixed = all(n != VARIABLE for _, n in fields)
        if not self.size:
            raise ValueError("template")
        if self.fixed:
            at, wanted = 0, []
            for element, n in fields:
                if element in WANTED or element in (R_BYTES, R_PACKETS):
                    wanted.append((element, at, at + n))
                at += n
            self.fields = tuple(wanted)
        else:
            self.fields = tuple(fields)

    def records(self, data, at, end):
        """Each record as {element: bytes}."""
        if self.fixed:
            size, fields = self.size, self.fields
            while at + size <= end:
                yield {e: data[at + a : at + b] for e, a, b in fields}
                at += size
            return
        while at + self.size <= end:
            record = {}
            for element, n in self.fields:
                if n == VARIABLE:
                    if at >= end:
                        return
                    n = data[at]
                    at += 1
                    if n == 255:
                        n = int.from_bytes(data[at : at + 2], "big")
                        at += 2
                if at + n > end:
                    return
                record[element] = data[at : at + n]
                at += n
            yield record


def number(record, *elements):
    """The first of these elements that the record has, or None."""
    for element in elements:
        value = record.get(element)
        if value:
            return int.from_bytes(value, "big")
    return None


class Exporter:
    """One device that sends flow records."""

    def __init__(self, address, moment):
        self.address = address
        self.agent = None
        self.kind = ""
        self.born = moment
        self.seen = moment
        self.sent = moment
        self.packets = self.records = self.lost = self.undecoded = self.skipped = 0
        self.templates: dict = {}
        self.samplers: dict = {}
        self.rate = 1  # the sampling rate that applies when a record names none
        self.shown = 1
        self.names: dict[int, list[str]] = {}
        self.apps: dict = {}
        self.sequence: dict = {}
        self.ingress: dict[int, float] = {}
        self.window: dict = {}
        self.bucket = None
        self.reported = (0, 0, 0)

    def order(self, domain, sequence, count):
        """Count what the network lost, from the exporter's own numbering."""
        expected = self.sequence.get(domain)
        if len(self.sequence) > 256:
            self.sequence.clear()
        self.sequence[domain] = (sequence + count) & 0xFFFFFFFF
        if expected is not None:
            missing = (sequence - expected) & 0xFFFFFFFF
            if 0 < missing < 100_000:  # more is a restart, not loss
                self.lost += missing

    def add(self, src, dst, proto, sport, dport, inp, out, size, packets, egress, app):
        client, server, port, up = service(src, dst, proto, sport, dport)
        key = (client, server, proto, port, app, up, inp, out, egress)
        row = self.window.get(key)
        if row is None:
            if len(self.window) >= KEYS:
                self.skipped += 1
                key = ("", "", proto, port if port in SERVICES else 0, app, up, inp, out, egress)  # fmt: skip
                row = self.window.setdefault(key, [0, 0, 0])
            else:
                row = self.window[key] = [0, 0, 0]
        row[0] += size
        row[1] += packets
        row[2] += 1

    def rows(self, moment):
        """The window as rows for the hub, every packet counted once.

        A device may report a packet where it comes in and again where it goes out.
        A record made on the way out is left out when the port the packet came in on
        reports too. Some switches do not say which port that was: such a record is
        marked as an echo when the same conversation was also reported coming in. It
        then counts for its own port, not again for the device."""
        merged: dict = {}
        arrivals = {k[:6] for k in self.window if not k[8] and not k[7]}
        for key, counts in self.window.items():
            egress, inp = key[8], key[6]
            if egress and inp and moment - self.ingress.get(inp, -1e9) < 900:
                continue
            echo = bool(egress and not inp and key[:6] in arrivals)
            held = merged.setdefault((*key[:8], echo), [0, 0, 0])
            for i in range(3):
                held[i] += counts[i]
        ranked = sorted(merged.items(), key=lambda kv: kv[1][0], reverse=True)
        kept, rest = [], {}
        for key, counts in ranked:
            if key[0] and len(kept) < TOP:
                kept.append((key, counts))
            else:
                _fold(rest, key, counts)
        small = sorted(rest.items(), key=lambda kv: kv[1][0], reverse=True)
        if len(small) > REST:
            folded: dict = {}
            for key, counts in small[REST:]:
                plain = ("", "", 0, 0, "", True, *key[6:])
                _fold(folded, plain, counts)
            small = small[:REST] + list(folded.items())[:REST]
        return [
            [k[0], k[1], k[2], k[3], k[4], int(k[5]), k[6], k[7], int(k[8]), *v]
            for k, v in kept + small
        ]


def _fold(into, key, counts):
    """Add a conversation to the rest: no addresses, and only a service's port."""
    _, _, proto, port, app, up, inp, out, echo = key
    if port not in SERVICES and port >= 1024:
        port = 0
    held = into.setdefault(("", "", proto, port, app, up, inp, out, echo), [0, 0, 0])
    for i in range(3):
        held[i] += counts[i]


class Decoder:
    """Packets in, window rows on their Exporter out. Raises ValueError, IndexError
    or struct.error for anything malformed."""

    def packet(self, x: Exporter, data: bytes, moment: float):
        version = int.from_bytes(data[:2], "big")
        if version == 5:
            self.v5(x, data, moment)
        elif version == 9:
            self.v9(x, data, moment)
        elif version == 10:
            self.ipfix(x, data, moment)
        elif data[:4] == b"\x00\x00\x00\x05":
            self.sflow(x, data, moment)
        else:
            raise ValueError("version")

    def v5(self, x, data, moment):
        x.kind = "netflow5"
        count = int.from_bytes(data[2:4], "big")
        if not 0 < count <= 30 or len(data) < 24 + 48 * count:
            raise ValueError("netflow5")
        sequence, engine, sampling = struct.unpack_from(">IHH", data, 16)
        x.order(engine, sequence, count)
        x.shown = rate = max(1, sampling & 0x3FFF)
        for at in range(24, 24 + 48 * count, 48):
            src, dst, _, inp, out, packets, size, _, _, sport, dport = (
                struct.unpack_from(">4s4s4sHHIIIIHH", data, at)
            )
            x.records += 1
            if inp:
                x.ingress[inp] = moment
            x.add(
                socket.inet_ntoa(src), socket.inet_ntoa(dst), data[at + 38], sport,
                dport, inp, out, size * rate, packets * rate, False, "",
            )  # fmt: skip

    def v9(self, x, data, moment):
        x.kind = "netflow9"
        if len(data) < 20:
            raise ValueError("netflow9")
        sequence, domain = struct.unpack_from(">II", data, 12)
        x.order(domain, sequence, 1)  # numbered per packet
        at = 20
        while at + 4 <= len(data):
            kind, size = struct.unpack_from(">HH", data, at)
            if size < 4 or at + size > len(data):
                raise ValueError("flowset")
            self.set(x, domain, kind, data, at + 4, at + size, moment, 9)
            at += size

    def ipfix(self, x, data, moment):
        x.kind = "ipfix"
        if len(data) < 16:
            raise ValueError("ipfix")
        total, _, sequence, domain = struct.unpack_from(">HIII", data, 2)
        if not 16 <= total <= len(data):
            raise ValueError("ipfix")
        at, counted = 16, 0
        while at + 4 <= total:
            kind, size = struct.unpack_from(">HH", data, at)
            if size < 4 or at + size > total:
                raise ValueError("set")
            done = self.set(x, domain, kind, data, at + 4, at + size, moment, 10)
            counted = None if done is None or counted is None else counted + done
            at += size
        if counted is None:
            x.sequence.pop(domain, None)  # numbered per record, and some are unread
        else:
            x.order(domain, sequence, counted)

    def set(self, x, domain, kind, data, at, end, moment, version):
        """One set. Returns the data records in it, or None without a template."""
        if kind == (0 if version == 9 else 2):
            self.templates(x, domain, data, at, end, version, options=False)
            return 0
        if kind == (1 if version == 9 else 3):
            self.templates(x, domain, data, at, end, version, options=True)
            return 0
        if kind < 256:
            return 0
        template = x.templates.get((domain, kind))
        if template is None:
            x.undecoded += 1
            return None
        done = 0
        for record in template.records(data, at, end):
            done += 1
            if template.scope:
                self.options(x, domain, record)
            else:
                self.flow(x, domain, record, moment)
        return done

    def templates(self, x, domain, data, at, end, version, options):
        while at + 4 <= end:
            uid, count = struct.unpack_from(">HH", data, at)
            if uid < 256:
                return  # padding
            at += 4
            scope = 0
            if options and version == 9:
                # Here `count` is the scope's length in bytes, then the options'.
                scope = count // 4
                count = scope + int.from_bytes(data[at : at + 2], "big") // 4
                at += 2
            elif options and count:
                scope = int.from_bytes(data[at : at + 2], "big")
                at += 2
            if count == 0:
                x.templates.pop((domain, uid), None)  # withdrawn
                continue
            if count > FIELDS:
                raise ValueError("template")
            fields = []
            for index in range(count):
                if at + 4 > end:
                    raise ValueError("template")
                element, size = struct.unpack_from(">HH", data, at)
                at += 4
                if version == 9 and index < scope:
                    # Scope types of their own: 2 is an interface.
                    element = INPUT if element == 2 else element if element == APP_ID else 0  # fmt: skip
                elif version == 10 and element & 0x8000:
                    owner = int.from_bytes(data[at : at + 4], "big")
                    at += 4
                    element &= 0x7FFF
                    if owner == REVERSE:
                        element = {BYTES: R_BYTES, PACKETS: R_PACKETS, TOTAL_BYTES: R_BYTES, TOTAL_PACKETS: R_PACKETS}.get(element, 0)  # fmt: skip
                    else:
                        element = 0  # a vendor's own
                if version == 9 and size == VARIABLE:
                    raise ValueError("template")
                fields.append((element, size))
            if len(x.templates) >= TEMPLATES and (domain, uid) not in x.templates:
                raise ValueError("templates")
            x.templates[domain, uid] = Template(fields, max(scope, int(options)))
            if version == 9 and options:
                at = end  # padded to four bytes; one per set in practice

    def options(self, x, domain, record):
        """Sampling rates, interface names and application names."""
        rate = number(record, SAMPLER_RATE, SAMPLING)
        every = number(record, SAMPLE_EVERY)
        if every:
            rate = (every + (number(record, SAMPLE_SPACE) or 0)) // every
        if rate and rate < 2**24:
            sampler = number(record, SAMPLER_ID, SELECTOR)
            if sampler is not None and len(x.samplers) < 256:
                x.samplers[domain, sampler] = rate
            else:
                x.rate = rate
            x.shown = rate
        if IF_NAME in record or IF_DESC in record:
            index = number(record, INPUT, OUTPUT)
            if index and (index in x.names or len(x.names) < 4096):
                x.names[index] = [
                    clean(record.get(IF_NAME) or record.get(IF_DESC) or b""),
                    clean(record.get(IF_DESC) or b"", 120),
                ]
        if APP_ID in record and APP_NAME in record:
            name = clean(record[APP_NAME], 60)
            if name and (record[APP_ID] in x.apps or len(x.apps) < 8192):
                x.apps[record[APP_ID]] = name

    def flow(self, x, domain, r, moment):
        x.records += 1
        if len(r.get(SRC4, b"")) == 4 and len(r.get(DST4, b"")) == 4 and any(r[SRC4]):
            src, dst = socket.inet_ntoa(r[SRC4]), socket.inet_ntoa(r[DST4])
        elif len(r.get(SRC6, b"")) == 16 and len(r.get(DST6, b"")) == 16:
            src = socket.inet_ntop(socket.AF_INET6, r[SRC6])
            dst = socket.inet_ntop(socket.AF_INET6, r[DST6])
        else:
            return  # not IP
        size = number(r, BYTES, TOTAL_BYTES, FWD_BYTES)
        packets = number(r, PACKETS, TOTAL_PACKETS, FWD_PACKETS)
        back, back_packets = number(r, R_BYTES, REV_BYTES), number(r, R_PACKETS, REV_PACKETS)  # fmt: skip
        if BYTES in r:
            # With both counters in a record, OUT_BYTES is the way back (FortiOS).
            back = back or number(r, OUT_BYTES)
            back_packets = back_packets or number(r, OUT_PACKETS)
        elif size is None:
            size, packets = number(r, OUT_BYTES), number(r, OUT_PACKETS)
        size, packets = size or 0, packets or 0
        rate = number(r, SAMPLING, SAMPLER_RATE)
        if not rate:
            sampler = number(r, SAMPLER_ID, SELECTOR)
            rate = x.samplers.get((domain, sampler), x.rate) if sampler else x.rate
        rate = min(max(1, rate), 2**24)
        if rate > 1:
            x.shown = rate
        inp, out = number(r, INPUT) or 0, number(r, OUTPUT) or 0
        egress = number(r, DIRECTION) == 1
        if inp and not egress and len(x.ingress) < 4096:
            x.ingress[inp] = moment
        app = ""
        if APP_NAME in r:
            app = clean(r[APP_NAME], 60)
        elif APP_ID in r:
            app = x.apps.get(r[APP_ID], "")
        if app.lower() in ("unknown", "unclassified", "unknown application"):
            app = ""
        proto = number(r, PROTO) or 0
        sport, dport = number(r, SPORT) or 0, number(r, DPORT) or 0
        if size or packets:
            x.add(src, dst, proto, sport, dport, inp, out, size * rate, packets * rate, egress, app)  # fmt: skip
        if back or back_packets:
            x.add(dst, src, proto, dport, sport, out, inp, (back or 0) * rate, (back_packets or 0) * rate, egress, app)  # fmt: skip

    # ------------------------------------------------------------- sFlow

    def sflow(self, x, data, moment):
        x.kind = "sflow"
        kind = int.from_bytes(data[4:8], "big")
        width = {1: 4, 2: 16}.get(kind)
        if width is None:
            raise ValueError("sflow")
        if width == 4:
            x.agent = socket.inet_ntoa(data[8:12])
        at = 8 + width
        sub, sequence, _, samples = struct.unpack_from(">IIII", data, at)
        x.order(sub, sequence, 1)
        at += 16
        for _ in range(min(samples, 512)):
            tag, size = struct.unpack_from(">II", data, at)
            at += 8
            if at + size > len(data):
                raise ValueError("sample")
            if tag in (1, 3):
                self.sample(x, data, at, at + size, tag == 3, moment)
            at += size

    def sample(self, x, data, at, end, expanded, moment):
        if expanded:
            _, _, source, rate, _, _, in_kind, inp, out_kind, out, count = (
                struct.unpack_from(">11I", data, at)
            )
            at += 44
        else:
            _, source, rate, _, _, inp, out, count = struct.unpack_from(">8I", data, at)
            source &= 0xFFFFFF
            in_kind, inp = inp >> 30, inp & 0x3FFFFFFF
            out_kind, out = out >> 30, out & 0x3FFFFFFF
            at += 32
        # Not one interface (dropped, several), or the "unknown" value.
        if in_kind or inp == 0x3FFFFFFF:
            inp = 0
        if out_kind or out == 0x3FFFFFFF:
            out = 0
        rate = min(max(1, rate), 2**24)
        x.shown = rate
        egress = bool(out) and source == out and inp != out
        for _ in range(min(count, 64)):
            tag, size = struct.unpack_from(">II", data, at)
            at += 8
            if at + size > end:
                raise ValueError("record")
            found = None
            if tag == 1:
                protocol, length, _, kept = struct.unpack_from(">4I", data, at)
                if kept > size - 16:
                    raise ValueError("header")
                head = data[at + 16 : at + 16 + kept]
                found = header(head, protocol)
            elif tag == 3 and size >= 24:
                length, proto, src, dst, sport, dport = struct.unpack_from(">II4s4sII", data, at)  # fmt: skip
                found = (socket.inet_ntoa(src), socket.inet_ntoa(dst), proto, sport, dport)  # fmt: skip
            at += size + (-size % 4)
            if found:
                x.records += 1
                if inp and not egress and len(x.ingress) < 4096:
                    x.ingress[inp] = moment
                x.add(*found, inp, out, min(length, 65536) * rate, rate, egress, "")
                return  # one packet, whichever way it is described


def header(head: bytes, protocol: int):
    """(source, destination, protocol, ports) from a sampled packet's first bytes."""
    at = 0
    if protocol == 1:
        kind, at = int.from_bytes(head[12:14], "big"), 14
        while kind in (0x8100, 0x88A8, 0x9100) and at + 4 <= len(head):
            kind, at = int.from_bytes(head[at + 2 : at + 4], "big"), at + 4
    else:
        kind = {11: 0x0800, 12: 0x86DD}.get(protocol, 0)
    if kind == 0x0800 and len(head) >= at + 20 and head[at] >> 4 == 4:
        proto = head[at + 9]
        src, dst = socket.inet_ntoa(head[at + 12 : at + 16]), socket.inet_ntoa(head[at + 16 : at + 20])  # fmt: skip
        first = not int.from_bytes(head[at + 6 : at + 8], "big") & 0x1FFF
        at += (head[at] & 15) * 4
    elif kind == 0x86DD and len(head) >= at + 40:
        proto, first = head[at + 6], True
        src = socket.inet_ntop(socket.AF_INET6, head[at + 8 : at + 24])
        dst = socket.inet_ntop(socket.AF_INET6, head[at + 24 : at + 40])
        at += 40
    else:
        return None
    sport = dport = 0
    if first and proto in (6, 17, 132) and len(head) >= at + 4:
        sport, dport = struct.unpack_from(">HH", head, at)
    return src, dst, proto, sport, dport


def published() -> dict[str, int | None] | None:
    """Host ports of a Docker connector (CONNECTOR_FLOW_PUBLISHED, written by
    compose.connector.yaml), or None where there is no port mapping. An install from
    before flow analysis publishes neither port."""
    docker = os.getenv("CONNECTOR_KIND") == "docker"
    value = os.getenv("CONNECTOR_FLOW_PUBLISHED", "")
    if not value and not docker:
        return None
    ports: dict[str, int | None] = dict.fromkeys(PORTS)
    for item in value.split(","):
        kind, _, where = item.strip().partition("=")
        address, _, port = where.rpartition(":")
        if kind in PORTS and port.isdigit() and not address.startswith("127."):
            ports[kind] = int(port)
    return ports


class Collector:
    def __init__(self, accept=None, activity=None):
        self.activity = activity or getattr(site_receiver, "ACTIVITY", None)
        self.accept = accept or (
            site_receiver.inside if site_receiver else lambda address: False
        )
        self.decoder = Decoder()
        self.exporters: dict[str, Exporter] = {}
        self.queue: collections.deque = collections.deque()
        self.refused: collections.Counter[str] = collections.Counter()
        self.wanted: dict[str, int] | None = None
        self.open: dict = {}  # kind: (transport, asked port, real port)
        self.failed: dict[str, str] = {}
        self.host = "0.0.0.0"
        self.task: asyncio.Task | None = None
        self.told = 0.0
        self.tokens, self.at = float(BURST), time.monotonic()

    # ------------------------------------------------------- listeners

    def configure(self, value):
        """The hub's setting (settings()). Safe at any time; a running connector
        opens and closes its ports by itself."""
        self.wanted = value
        self.told = 0.0
        for address in list(self.exporters):
            # Switched off, or no longer inside the site's networks.
            if value is None or not self.accept(address):
                del self.exporters[address]
        if value is None:
            self.queue.clear()
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return  # not running yet
        if self.task is not None:
            self.task.cancel()
        self.task = loop.create_task(self.follow())

    def target(self) -> dict[str, int]:
        if self.wanted is None:
            return {}
        # In Docker the host decides the port; inside the container it never moves.
        return dict(PORTS) if published() is not None else dict(self.wanted)

    async def follow(self):
        while True:
            target = self.target()
            for kind in list(self.open):
                if self.open[kind][1] != target.get(kind):
                    self.open.pop(kind)[0].close()
            await asyncio.sleep(0)
            self.failed = {k: v for k, v in self.failed.items() if k in target}
            for kind, port in target.items():
                if kind not in self.open:
                    await self.listen(kind, port)
            if not self.failed:
                return
            await asyncio.sleep(RETRY)

    async def listen(self, kind, port):
        try:
            sock = site_receiver.datagram_socket(self.host, port)
            with contextlib.suppress(OSError):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
            transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
                lambda: Datagram(self, kind), sock=sock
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
            if self.failed.get(kind) != text:
                note("flows.listener.failed", text, logging.ERROR, transport=kind, port=port)  # fmt: skip
            self.failed[kind] = text
            return
        self.failed.pop(kind, None)
        self.told = 0.0
        self.open[kind] = (transport, port, transport.get_extra_info("sockname")[1])
        note("flows.listener.started", "Receiving flow records.", transport=kind, port=port)  # fmt: skip

    def close(self):
        if self.task is not None:
            self.task.cancel()
        for transport, _, _ in self.open.values():
            transport.close()
        self.open.clear()

    # ---------------------------------------------------------- intake

    def refuse(self, kind, source, reason, size):
        self.refused[reason] += 1
        if self.activity is not None:
            self.activity.refuse(kind, source, reason, size)

    def receive(self, data: bytes, source: str, moment=None, kind="netflow"):
        """One packet. `kind` is the port it came in on (site_receiver.Activity)."""
        if self.wanted is None:
            return
        moment = time.time() if moment is None else moment
        x = self.exporters.get(source)
        if x is None:
            if not self.accept(source):
                self.refuse(kind, source, "outside management ranges", len(data))
                return
            if len(self.exporters) >= EXPORTERS:
                self.refuse(kind, source, "too many devices", len(data))
                return
        tick = time.monotonic()
        self.tokens = min(BURST, self.tokens + (tick - self.at) * RATE)
        self.at = tick
        if self.tokens < 1:
            self.refuse(kind, source, "rate limited", len(data))
            return
        self.tokens -= 1
        fresh = x or Exporter(source, moment)
        self.roll(fresh, moment)
        try:
            self.decoder.packet(fresh, data, moment)
        except (ValueError, IndexError, struct.error, OSError):
            self.refuse(kind, source, "malformed", len(data))
            return
        fresh.packets += 1
        fresh.seen = moment
        self.exporters[source] = fresh
        if self.activity is not None:
            self.activity.saw(kind, source, len(data))

    def roll(self, x, moment):
        """Close the exporter's window when its five minutes are over."""
        bucket = int(moment) - int(moment) % WINDOW
        if x.bucket is not None and x.bucket != bucket:
            self.batch(x, moment)
        x.bucket = bucket

    def batch(self, x, moment):
        x.sent = moment
        counted = (x.packets, x.records, x.lost)
        if not x.window and counted == x.reported:
            return
        rows = x.rows(moment)
        x.window = {}
        used = {i for r in rows for i in (r[6], r[7]) if i}
        self.queue.append(
            {
                "id": secrets.token_hex(8),
                "address": x.address,
                "agent": x.agent,
                "kind": x.kind,
                "bucket": x.bucket,
                "seen": int(x.seen),
                "sampling": x.shown,
                "packets": counted[0] - x.reported[0],
                "records": counted[1] - x.reported[1],
                "lost": counted[2] - x.reported[2],
                "names": {str(i): x.names[i] for i in used if i in x.names},
                "rows": rows,
            }
        )
        x.reported = counted
        while len(self.queue) > QUEUE:
            self.queue.popleft()
            self.refused["buffer full"] += 1

    def harvest(self, moment=None):
        """Close windows that are due, also of devices that went quiet."""
        moment = time.time() if moment is None else moment
        for address, x in list(self.exporters.items()):
            self.roll(x, moment)
            if moment - x.born < 2 * WINDOW and moment - x.sent >= EARLY:
                self.batch(x, moment)
            if moment - x.seen > 86400:
                del self.exporters[address]

    # ---------------------------------------------------- hub exchange

    def message(self, moment=None):
        """What the next exchange carries, or None. A batch stays queued until
        delivered(). One batch per device, so the hub can tell a repeat."""
        if self.wanted is None:
            return None
        self.harvest(moment)
        batches, rows, seen = [], 0, set()
        for batch in self.queue:
            if batch["address"] in seen or rows + len(batch["rows"]) > SEND_ROWS:
                break
            seen.add(batch["address"])
            rows += len(batch["rows"])
            batches.append(batch)
        due = time.monotonic() - self.told >= STATUS_EVERY or not self.told
        if not batches and not due:
            return None
        # The hub corrects batch times by the difference to its own clock.
        clock = int(time.time() if moment is None else moment)
        out: dict = {"batches": batches, "clock": clock}
        if due:
            out["status"] = self.status()
        return out

    def delivered(self, sent):
        gone = {b["id"] for b in sent["batches"]}
        while self.queue and self.queue[0]["id"] in gone:
            self.queue.popleft()
        if "status" in sent:
            self.told = time.monotonic()

    def status(self) -> dict:
        host = published()
        ports = {k: v[2] for k, v in self.open.items()}
        allowed = {}
        if host is not None:
            ports = {k: host[k] for k in ports}
        elif getattr(sys, "frozen", False) and site_receiver is not None:
            rules = site_receiver.windows_rules()
            if rules is not None:
                allowed = {
                    k: site_receiver.firewall_allows(p, sys.executable, rules)
                    for k, p in ports.items()
                }
        return {
            "wanted": self.wanted,
            "ports": ports,
            "failed": dict(self.failed),
            "docker": host is not None,
            "windows_firewall": allowed,
            "refused": dict(self.refused.most_common(8)),
            "waiting": [
                x.address
                for x in self.exporters.values()
                if x.undecoded and not x.records
            ][:20],
        }


class Datagram(asyncio.DatagramProtocol):
    def __init__(self, collector: Collector, kind: str = "netflow"):
        self.collector = collector
        self.kind = kind

    def datagram_received(self, data, addr):
        self.collector.receive(data, str(addr[0]), kind=self.kind)
