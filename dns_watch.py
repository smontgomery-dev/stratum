"""Which client asks this Windows DNS server for which name (DHCP/DNS agent).

The DNS Server service describes every answer it sends as an event for Windows event
tracing (ETW, provider Microsoft-Windows-DNSServer, the same events as its Analytical
log). ``Session`` opens a tracing session of its own and reads the two events for
answers to clients: 257 RESPONSE_SUCCESS and 258 RESPONSE_FAILURE. Nothing of the DNS
server is changed: no debug log, no setting, no file on disk, and the Analytical log
in Event Viewer stays as it was. Microsoft measured no loss of speed up to 50,000
queries per second.

``Tally`` adds lookups up per hour, client and name. Only those sums leave the server,
in the agent's normal reports (dhcp_role.Collector). Contents of answers are used for
one thing: the first public addresses a name points to, which Stratum compares with its
threat lists.

Windows alone has the events. Elsewhere ``Session.start`` says so and the rest of the
module works on made-up events (test_dns_lookups.py).
"""

from __future__ import annotations

import atexit
import contextlib
import ipaddress
import re
import struct
import sys
import threading
import time

SESSION = "StratumDnsLookups"
PROVIDER = "eb79061a-a566-4698-9119-3ed2807060e7"
SUCCESS, FAILURE = 257, 258
KEYWORDS = 0x2 | 0x4  # RESPONSE_SUCCESS, RESPONSE_FAILURE
KEYS = 60_000  # client and name pairs held between two reports
NAMES_PER_CLIENT = 4000  # in one hour, then names are folded (see Tally.add)
ANSWERS = 4  # addresses kept per name
ROWS_PER_REPORT = 4000
KEEP = 24 * 3600  # what could not be sent for this long is dropped
TYPES = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT",
    28: "AAAA", 33: "SRV", 35: "NAPTR", 43: "DS", 48: "DNSKEY", 64: "SVCB",
    65: "HTTPS", 255: "ANY", 257: "CAA",
}  # fmt: skip
_NAME = re.compile(r"^[^\s\x00-\x1f\x7f\"<>\\]{1,253}$")


# ------------------------------------------------------------------ one event


class Reader:
    """Fields of an event in the order its manifest lists them."""

    def __init__(self, data: bytes):
        self.data, self.at = data, 0

    def number(self, form: str) -> int:
        value = struct.unpack_from("<" + form, self.data, self.at)[0]
        self.at += struct.calcsize(form)
        return value

    def text(self) -> str:
        end = self.data.index(b"\0", self.at)
        value = self.data[self.at : end].decode("utf-8", "replace")
        self.at = end + 1
        return value

    def wide(self) -> str:
        end = self.at
        while self.data[end : end + 2] != b"\0\0":
            if end >= len(self.data):
                raise ValueError("no end")
            end += 2
        value = self.data[self.at : end].decode("utf-16-le", "replace")
        self.at = end + 2
        return value


def event(number: int, data: bytes) -> dict | None:
    """An answer the DNS server sent: who asked, for what, and how it ended. None when
    the event is another one or cannot be read. The order of the fields is the same in
    Windows Server 2016 to 2025; later versions only add fields after the packet."""
    try:
        r = Reader(data)
        if number == SUCCESS:
            r.number("B")  # TCP
            r.text()  # the server's own address
            client = r.text()
            own = bool(r.number("B"))  # AA: from a zone of this server
            r.number("B")
            name, kind = r.text(), r.number("I")
            r.number("I")
            r.number("B")
            code = r.number("I")
            r.number("I")
            r.number("I")
            r.wide()  # scope
            zone = r.wide()
        elif number == FAILURE:
            r.number("B")
            r.text()
            r.wide()  # the reason, in Windows' own words
            client = r.text()
            own = False
            name, kind = r.text(), r.number("I")
            r.number("I")
            code = r.number("I")
            r.number("I")
            r.number("I")
            zone = r.wide()
        else:
            return None
    except (ValueError, struct.error):
        return None
    packet = b""
    with contextlib.suppress(ValueError, struct.error):
        r.wide()  # the policy
        size = r.number("I")
        packet = data[r.at : r.at + size]
    return {
        "client": client,
        "name": name,
        "type": kind,
        "code": code,
        # Names of the organization's own zones: the server answers for them itself.
        # "..Cache" and "..RootHints" are where it keeps what it asked others.
        "own": own or bool(zone and zone != "NULL" and not zone.startswith("..")),
        "packet": packet,
    }


def _skip(packet: bytes, at: int) -> int:
    """The position after a name in a DNS message."""
    while True:
        size = packet[at]
        if size == 0:
            return at + 1
        if size >= 0xC0:
            return at + 2
        at += size + 1


def addresses(packet: bytes) -> list[str]:
    """The public addresses in a DNS answer, at most ANSWERS."""
    found: list[str] = []
    try:
        questions, answers = struct.unpack_from(">HH", packet, 4)
        at = 12
        for _ in range(questions):
            at = _skip(packet, at) + 4
        for _ in range(min(answers, 40)):
            at = _skip(packet, at)
            kind, _, _, size = struct.unpack_from(">HHIH", packet, at)
            at += 10
            if (kind, size) in ((1, 4), (28, 16)):
                raw = packet[at : at + size]
                ip = ipaddress.ip_address(raw) if len(raw) == size else None
                if ip and ip.is_global and str(ip) not in found:
                    found.append(str(ip))
                    if len(found) >= ANSWERS:
                        break
            at += size
    except (IndexError, struct.error, ValueError):
        pass
    return found


def host(value: str) -> str | None:
    """A client address without its zone ("fe80::1%4")."""
    try:
        ip = ipaddress.ip_address(value.split("%", 1)[0].strip())
    except ValueError:
        return None
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return "self" if ip.is_loopback else str(ip)


def parent(name: str) -> str:
    """The domain a name is folded into: two labels, or three under a short second one
    such as co.uk."""
    parts = name.split(".")
    keep = 3 if len(parts) > 2 and len(parts[-2]) <= 3 and len(parts[-1]) == 2 else 2
    return ".".join(parts[-keep:])


# ------------------------------------------------------------------ sums


class Tally:
    """Lookups per hour, client and name, until the site connector took them."""

    def __init__(self, clock=time.time):
        self.clock = clock
        self.lock = threading.Lock()
        self.rows: dict[tuple, list] = {}  # (hour, client, name) -> sums
        self.names: dict[tuple, int] = {}  # (hour, client) -> names so far
        self.answers: dict[str, list[str]] = {}
        self.flight: tuple[dict, dict, int] | None = None
        self.dropped = 0  # lookups that found no room

    def add(self, found: dict, at: float | None = None):
        client = host(found["client"])
        name = found["name"].rstrip(".").lower()
        if client is None or not _NAME.match(name):
            return
        t = int(at or self.clock())
        hour = t - t % 3600
        with self.lock:
            key = (hour, client, name)
            row = self.rows.get(key)
            if row is None:
                # A program that makes up names (a tunnel through DNS, a broken
                # script) must not push out everybody else.
                count = self.names.get((hour, client), 0)
                if count >= NAMES_PER_CLIENT:
                    key = (hour, client, "*." + parent(name))
                    row = self.rows.get(key)
                if row is None:
                    if len(self.rows) >= KEYS:
                        self.dropped += 1
                        return
                    self.names[(hour, client)] = count + 1
                    row = self.rows[key] = [0, 0, set(), found["own"], t, t]
            row[0] += 1
            row[1] += found["code"] != 0
            if len(row[2]) < 8:
                row[2].add(TYPES.get(found["type"]) or f"TYPE{found['type']}")
            row[5] = max(row[5], t)
            if (
                found["type"] in (1, 28)
                and not found["code"]
                and not found["own"]
                and key[2] == name
            ):
                held = self.answers.setdefault(name, [])
                if len(held) < ANSWERS:
                    held += [a for a in addresses(found["packet"]) if a not in held][
                        : ANSWERS - len(held)
                    ]

    def take(self) -> tuple[list[list], dict[str, list[str]], int]:
        """What to send now: rows, addresses per name and how many were dropped.
        Rows that were taken before and never confirmed (done) are in it again."""
        self.back()
        with self.lock:
            rows, answers, dropped = self.rows, self.answers, self.dropped
            self.rows, self.answers, self.dropped = {}, {}, 0
            hour = int(self.clock()) // 3600 * 3600
            self.names = {k: n for k, n in self.names.items() if k[0] >= hour}
            self.flight = rows, answers, dropped
        out = [
            [hour, client, name, r[0], r[1], ",".join(sorted(r[2])), int(r[3]), r[4], r[5]]
            for (hour, client, name), r in rows.items()
        ]  # fmt: skip
        return out, {k: v for k, v in answers.items() if v}, dropped

    def done(self):
        self.flight = None

    def back(self):
        """Put back what did not arrive, next to what was counted since."""
        with self.lock:
            if self.flight is None:
                return
            (rows, answers, dropped), self.flight = self.flight, None
            oldest = self.clock() - KEEP
            for key, old in rows.items():
                new = self.rows.get(key)
                if new:
                    new[0] += old[0]
                    new[1] += old[1]
                    new[2] |= old[2]
                    new[4], new[5] = min(new[4], old[4]), max(new[5], old[5])
                elif key[0] < oldest or len(self.rows) >= KEYS:
                    dropped += old[0]
                else:
                    self.rows[key] = old
            for name, held in answers.items():
                new = self.answers.setdefault(name, [])
                new += [a for a in held if a not in new][: ANSWERS - len(new)]
            self.dropped += dropped


# ------------------------------------------------------------------ Windows event tracing


class Session:
    """The agent's own tracing session. ``start`` can be called again and again: it
    does nothing while the session runs, and starts it again when somebody ended it."""

    def __init__(self, tally: Tally, stop: threading.Event | None = None):
        self.tally = tally
        self.stop_event = stop
        self.thread: threading.Thread | None = None
        self.trace = None
        self.api: _Windows | None = None

    @property
    def running(self) -> bool:
        return self.thread is not None and self.thread.is_alive()

    def start(self) -> str | None:
        """None when lookups are read, else a sentence that says why not."""
        if self.running:
            return None
        if sys.platform != "win32":
            return "DNS lookups can only be read on a Windows DNS server."
        try:  # pragma: no cover - Windows only, windows/verify_dns_lookups.py
            self.api = self.api or _Windows()
            self.trace = self.api.open(self.event)
        except OSError as exc:  # pragma: no cover
            return f"Windows did not let the agent read DNS lookups ({exc})."
        self.thread = threading.Thread(  # pragma: no cover
            target=self.api.process, args=(self.trace,), daemon=True, name="dns-lookups"
        )
        self.thread.start()  # pragma: no cover
        atexit.register(self.close)  # pragma: no cover
        if self.stop_event is not None:  # pragma: no cover
            threading.Thread(target=self._wait, daemon=True).start()
        return None  # pragma: no cover

    def _wait(self):  # pragma: no cover
        self.stop_event.wait()
        self.close()

    def event(self, number: int, data: bytes, at: float):
        found = event(number, data)
        if found:
            self.tally.add(found, at)

    def lost(self) -> int:
        """Events Windows had no room for since the session started."""
        return self.api.lost() if self.api and self.running else 0

    def close(self):
        """End the session. Windows would otherwise keep it after the agent is gone."""
        thread, self.thread = self.thread, None
        if self.api and thread is not None:  # pragma: no cover
            atexit.unregister(self.close)
            self.api.close(self.trace)
            thread.join(5)


# ruff: noqa: RUF012 - ctypes reads _fields_ from the class
class _Windows:  # pragma: no cover - checked by windows/verify_dns_lookups.py
    """StartTrace, EnableTraceEx2, OpenTrace and ProcessTrace through ctypes."""

    def __init__(self):
        import ctypes
        import uuid
        from ctypes import wintypes as w

        self.c = c = ctypes
        u64, u32, u16, u8 = c.c_uint64, w.DWORD, w.USHORT, c.c_ubyte

        class Guid(c.Structure):
            _fields_ = [("raw", u8 * 16)]

        class Header(c.Structure):  # WNODE_HEADER
            _fields_ = [
                ("BufferSize", u32), ("ProviderId", u32), ("HistoricalContext", u64),
                ("TimeStamp", u64), ("Guid", Guid), ("ClientContext", u32), ("Flags", u32),
            ]  # fmt: skip

        class Properties(c.Structure):  # EVENT_TRACE_PROPERTIES and room for the names
            _fields_ = [
                ("Wnode", Header), ("BufferSize", u32), ("MinimumBuffers", u32),
                ("MaximumBuffers", u32), ("MaximumFileSize", u32), ("LogFileMode", u32),
                ("FlushTimer", u32), ("EnableFlags", u32), ("AgeLimit", c.c_long),
                ("NumberOfBuffers", u32), ("FreeBuffers", u32), ("EventsLost", u32),
                ("BuffersWritten", u32), ("LogBuffersLost", u32),
                ("RealTimeBuffersLost", u32), ("LoggerThreadId", w.HANDLE),
                ("LogFileNameOffset", u32), ("LoggerNameOffset", u32),
                ("Names", c.c_wchar * 512),
            ]  # fmt: skip

        class Descriptor(c.Structure):
            _fields_ = [
                ("Id", u16), ("Version", u8), ("Channel", u8), ("Level", u8),
                ("Opcode", u8), ("Task", u16), ("Keyword", u64),
            ]  # fmt: skip

        class Record(c.Structure):  # EVENT_RECORD
            _fields_ = [
                ("Size", u16), ("HeaderType", u16), ("Flags", u16), ("EventProperty", u16),
                ("ThreadId", u32), ("ProcessId", u32), ("TimeStamp", c.c_int64),
                ("ProviderId", Guid), ("Event", Descriptor), ("ProcessorTime", u64),
                ("ActivityId", Guid), ("BufferContext", u32), ("ExtendedDataCount", u16),
                ("UserDataLength", u16), ("ExtendedData", c.c_void_p),
                ("UserData", c.c_void_p), ("UserContext", c.c_void_p),
            ]  # fmt: skip

        self.callback_type = c.WINFUNCTYPE(None, c.POINTER(Record))

        class LogFile(c.Structure):  # EVENT_TRACE_LOGFILEW
            _fields_ = [
                ("LogFileName", w.LPWSTR), ("LoggerName", w.LPWSTR),
                ("CurrentTime", c.c_int64), ("BuffersRead", u32), ("Mode", u32),
                ("CurrentEvent", u8 * 88), ("LogfileHeader", u8 * 280),
                ("BufferCallback", c.c_void_p), ("BufferSize", u32), ("Filled", u32),
                ("EventsLost", u32), ("Callback", self.callback_type),
                ("IsKernelTrace", u32), ("Context", c.c_void_p),
            ]  # fmt: skip

        self.Properties, self.LogFile = Properties, LogFile
        self.guid = Guid((u8 * 16)(*uuid.UUID(PROVIDER).bytes_le))
        a = self.a = c.WinDLL("advapi32")
        a.StartTraceW.argtypes = [c.POINTER(u64), w.LPCWSTR, c.POINTER(Properties)]
        a.ControlTraceW.argtypes = [u64, w.LPCWSTR, c.POINTER(Properties), u32]
        a.EnableTraceEx2.argtypes = [
            u64, c.POINTER(Guid), u32, u8, u64, u64, u32, c.c_void_p,
        ]  # fmt: skip
        a.OpenTraceW.argtypes, a.OpenTraceW.restype = [c.POINTER(LogFile)], u64
        a.ProcessTrace.argtypes = [c.POINTER(u64), u32, c.c_void_p, c.c_void_p]
        a.CloseTrace.argtypes = [u64]
        for name in (
            "StartTraceW", "ControlTraceW", "EnableTraceEx2", "ProcessTrace", "CloseTrace",
        ):  # fmt: skip
            getattr(a, name).restype = u32
        self.callback = None

    def properties(self):
        p = self.Properties()
        p.Wnode.BufferSize = self.c.sizeof(p)
        p.Wnode.ClientContext = 2  # system time
        p.Wnode.Flags = 0x00020000  # WNODE_FLAG_TRACED_GUID
        p.BufferSize, p.MinimumBuffers, p.MaximumBuffers = 128, 16, 128  # 16 MB at most
        p.LogFileMode = 0x100  # real time, no file
        p.FlushTimer = 1
        p.LoggerNameOffset = self.Properties.Names.offset
        return p

    def control(self, code: int):
        p = self.properties()
        return self.a.ControlTraceW(0, SESSION, self.c.byref(p), code), p

    def open(self, take):
        c, handle = self.c, self.c.c_uint64()
        for last in (False, True):
            p = self.properties()
            error = self.a.StartTraceW(c.byref(handle), SESSION, c.byref(p))
            if error == 183 and not last:  # left by an agent that was ended
                self.control(1)
                continue
            break
        if error:
            raise c.WinError(error)
        error = self.a.EnableTraceEx2(
            handle, c.byref(self.guid), 1, 4, KEYWORDS, 0, 0, None
        )
        if error:
            self.control(1)
            raise c.WinError(error)

        def each(record):
            # Nothing may leave a callback of Windows.
            with contextlib.suppress(Exception):
                r = record.contents
                if r.Event.Id in (SUCCESS, FAILURE) and r.UserData:
                    take(
                        r.Event.Id,
                        c.string_at(r.UserData, r.UserDataLength),
                        r.TimeStamp / 1e7 - 11644473600,
                    )

        self.callback = self.callback_type(each)  # kept: Windows holds the address
        log = self.LogFile()
        log.LoggerName = SESSION
        log.Mode = 0x100 | 0x10000000  # real time, event records
        log.Callback = self.callback
        trace = self.a.OpenTraceW(c.byref(log))
        if trace in (2**64 - 1, 2**32 - 1):
            error = c.WinError()
            self.control(1)
            raise error
        return trace

    def process(self, trace):
        handle = self.c.c_uint64(trace)
        self.a.ProcessTrace(self.c.byref(handle), 1, None, None)

    def lost(self) -> int:
        error, p = self.control(0)
        return 0 if error else p.EventsLost + p.RealTimeBuffersLost

    def close(self, trace):
        self.control(1)
        self.a.CloseTrace(trace)
