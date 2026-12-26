"""Ping and traceroute: is one address reachable from here, how well, and by which way.

Runs inside the site connector, and on the Stratum server for a site without one
(pings.py). One ping a second, up to a minute, and every answer is reported as it
arrives. When no ping is answered, a TCP connection to the usual management ports
tells a device that ignores pings from one that is not there.

A traceroute sends the same small ping with a growing hop limit. Each router on the way
that drops one for that reason says so, which names it. It needs no more rights than a
ping: Linux hands those answers to the ping socket that asked (IP_RECVERR, ip(7)), and
Windows has them in IcmpSendEcho. Nothing runs a program or takes an option from outside:
a job is an address and fixed numbers.

Boundaries, as in synthetic_probe.py: a private address must be inside the management
networks; loopback and link-local addresses are refused. Nothing but timings is read.
"""

import ctypes
import errno
import os
import secrets
import select
import socket
import struct
import threading
import time

import site_probe
from synthetic_probe import usable

COUNTS = (5, 10, 30, 60)
SIZES = (56, 512, 1472)  # bytes of data; 1472 fills a 1500 byte packet
EVERY = 1.0
TIMEOUT = 0.95
PORTS = (443, 22)

HOPS = 30
PROBES = 3
GAP = 0.05  # between the probes of one hop: routers limit how fast they answer
QUIET = 6  # silent hops in a row after which a traceroute gives up


class Problem(Exception):
    """A test that could not run. The code is one of ERRORS in pings.py."""


def pinger(address, size):
    kind = site_probe.WindowsIcmp if os.name == "nt" else site_probe.Icmp
    return kind(address, size)


def answers(address, ports=PORTS, timeout=1.5):
    """The first TCP port that answers, a refusal included, or None."""
    for port in ports:
        try:
            with socket.create_connection((address, port), timeout):
                return port
        except ConnectionRefusedError:
            return port
        except OSError:
            continue
    return None


def settings(job):
    """(address, count, size) of a job. Problem when it is not valid."""
    address, count, size = job.get("address"), job.get("count"), job.get("size")
    if not isinstance(address, str) or count not in COUNTS or size not in SIZES:
        raise Problem("failed")
    return address, count, size


def test(job, permitted, progress, pinger=pinger, answers=answers, every=EVERY):
    """Run a job {id, address, count, size}. Returns the last part of its report."""
    address, count, size = settings(job)
    if not usable(address, permitted):
        raise Problem("blocked")
    try:
        line = pinger(address, size)
    except OSError:
        raise Problem("icmp") from None
    took: list[int | None] = []
    routeless = 0
    start = time.monotonic()
    try:
        for i in range(count):
            time.sleep(max(0, start + i * every - time.monotonic()))
            answer = None
            try:
                answer = line.echo(TIMEOUT)
            except OSError as problem:
                if problem.errno in (errno.EPERM, errno.EACCES):
                    raise Problem("icmp") from None
                routeless += 1
            took.append(None if answer is None else round(answer * 1e4))
            progress(list(took))
    finally:
        line.close()
    if routeless == count:
        raise Problem("route")
    port = answers(address) if all(t is None for t in took) else None
    return {"replies": took, "port": port, "done": True}


# ------------------------------------------------------------------ traceroute

# What came back for one probe.
EXPIRED, REACHED, REFUSED = "expired", "reached", "refused"
SILENT = (None, None, None)
KINDS = {11: EXPIRED, 3: REFUSED}  # ICMP time exceeded, destination unreachable


class Path:
    """Probes with a hop limit, over a Linux ping socket or a raw one."""

    RECVERR, ERRQUEUE = 11, 0x2000  # linux/in.h, linux/socket.h
    FROM_ICMP = 2  # SO_EE_ORIGIN_ICMP, linux/errqueue.h

    def __init__(self, address):
        self.address, self.sequence = address, 0
        self.id = secrets.randbelow(65536)
        self.data = secrets.token_bytes(8) + bytes(24)
        icmp = socket.IPPROTO_ICMP
        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, icmp)
            self.raw = False
        except OSError:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, icmp)
            self.raw = True
        self.sock.setblocking(False)
        if not self.raw:
            self.sock.setsockopt(socket.IPPROTO_IP, self.RECVERR, 1)
        self.poll = select.poll()
        self.poll.register(self.sock, select.POLLIN)

    def hop(self, limit, timeout):
        """[(who answered, seconds, kind)], one for each probe, SILENT when none did."""
        self.sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, limit)
        sent: dict[int, float] = {}
        found: dict[int, tuple] = {}
        for _ in range(PROBES):
            self.sequence = (self.sequence + 1) % 65536
            head = (8, 0, 0, self.id, self.sequence)
            total = site_probe.checksum(struct.pack("!BBHHH", *head) + self.data)
            packet = struct.pack("!BBHHH", 8, 0, total, *head[3:]) + self.data
            # An answer to an earlier probe must not fail this send.
            self.sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            sent[self.sequence] = time.perf_counter()
            self.sock.sendto(packet, (self.address, 0))
            self._gather(sent, found, time.perf_counter() + GAP)
        self._gather(sent, found, time.perf_counter() + timeout)
        return [found.get(sequence, SILENT) for sequence in sent]

    def _gather(self, sent, found, until):
        while len(found) < PROBES and (left := until - time.perf_counter()) > 0:
            if not self.poll.poll(left * 1000):
                return
            arrived = time.perf_counter()
            for answer in (self._error(), self._reply()):
                if answer:
                    sequence, who, kind = answer
                    if sequence in sent and sequence not in found:
                        found[sequence] = (who, arrived - sent[sequence], kind)

    def _error(self):
        """(sequence, router, kind) of an error the system matched to this socket."""
        if self.raw:
            return None
        try:
            data, extra, _, _ = self.sock.recvmsg(512, 512, self.ERRQUEUE)
        except OSError:
            self.sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            return None
        for level, kind, value in extra:
            if (level, kind) != (socket.IPPROTO_IP, self.RECVERR) or len(value) < 24:
                continue
            _, origin, about, _, _, _, _ = struct.unpack_from("=IBBBBII", value)
            if origin == self.FROM_ICMP and about in KINDS and len(data) >= 8:
                who = socket.inet_ntoa(value[20:24])  # the sockaddr_in behind it
                return struct.unpack_from("!H", data, 6)[0], who, KINDS[about]
        return None

    def _reply(self):
        """(sequence, who, kind) of an answer. A raw socket has the errors here too."""
        try:
            data, peer = self.sock.recvfrom(2048)
        except OSError:
            return None
        if self.raw:
            data = data[(data[0] & 15) * 4 :]
        if len(data) < 8:
            return None
        if data[0] == 0 and peer[0] == self.address and data[8:40] == self.data:
            return struct.unpack_from("!H", data, 6)[0], peer[0], REACHED
        if self.raw and data[0] in KINDS and len(data) >= 28:
            asked = data[8:]  # the IP header and the first 8 bytes of the probe
            inner = asked[(asked[0] & 15) * 4 :]
            if (
                asked[9] == socket.IPPROTO_ICMP
                and asked[16:20] == socket.inet_aton(self.address)
                and len(inner) >= 8
                and struct.unpack_from("!H", inner, 4)[0] == self.id
            ):
                return struct.unpack_from("!H", inner, 6)[0], peer[0], KINDS[data[0]]
        return None

    def close(self):
        self.sock.close()


class WindowsPath(site_probe.WindowsIcmp):
    """The same through the Windows ICMP service, one probe after the other."""

    # Icmpapi, IP_STATUS: success, TTL expired in transit, and what is unreachable.
    STATUS = {0: REACHED, 11013: EXPIRED} | dict.fromkeys(range(11002, 11006), REFUSED)

    class Options(ctypes.Structure):
        _fields_ = [
            ("ttl", ctypes.c_ubyte),
            ("tos", ctypes.c_ubyte),
            ("flags", ctypes.c_ubyte),
            ("size", ctypes.c_ubyte),
            ("data", ctypes.c_void_p),
        ]

    def __init__(self, address):
        super().__init__(address, 32)

    def hop(self, limit, timeout):
        return [self._probe(limit, timeout) for _ in range(PROBES)]

    def _probe(self, limit, timeout):
        reply = ctypes.create_string_buffer(256 + self.size)
        options = self.Options(ttl=limit)
        started = time.perf_counter()
        count = self.api.IcmpSendEcho(
            self.handle,
            self.address,
            b"\0" * self.size,
            self.size,
            ctypes.byref(options),
            reply,
            len(reply),
            int(timeout * 1000),
        )
        took = time.perf_counter() - started
        kind = self.STATUS.get(struct.unpack_from("=I", reply.raw, 4)[0])
        if not count or kind is None:
            return SILENT
        return socket.inet_ntoa(reply.raw[:4]), took, kind


def tracer(address):
    return (WindowsPath if os.name == "nt" else Path)(address)


def boxed(root="/"):
    """Whether this runs behind a container bridge: the first hop is then the computer
    itself. A container on the host's own network sees the host's real cards."""
    if not os.path.exists(os.path.join(root, ".dockerenv")):
        return False
    cards = os.path.join(root, "sys/class/net")
    try:
        names = os.listdir(cards)
    except OSError:
        return False
    return not any(os.path.exists(os.path.join(cards, n, "device")) for n in names)


def trace(job, permitted, progress, tracer=tracer, answers=answers, boxed=boxed):
    """Run a job {id, address, trace}. Returns the last part of its report.

    A hop is a list of [address, tenths of a millisecond], one for each probe."""
    address = job.get("address")
    if not isinstance(address, str):
        raise Problem("failed")
    if not usable(address, permitted):
        raise Problem("blocked")
    try:
        line = tracer(address)
    except OSError:
        raise Problem("icmp") from None
    hops: list[list] = []
    quiet, ending = 0, "limit"
    try:
        for limit in range(1, HOPS + 1):
            try:
                probes = line.hop(limit, TIMEOUT)
            except OSError as problem:
                denied = problem.errno in (errno.EPERM, errno.EACCES)
                raise Problem("icmp" if denied else "route") from None
            hops.append(
                [[who, None if t is None else round(t * 1e4)] for who, t, _ in probes]
            )
            progress(list(hops))
            kinds = {kind for _, _, kind in probes}
            if REACHED in kinds:
                ending = "reached"
            elif REFUSED in kinds:
                ending = "refused"
            quiet = 0 if kinds != {None} else quiet + 1
            if ending != "limit":
                break
            if quiet == QUIET:
                ending = "silent"
                break
    finally:
        line.close()
    port = None if ending == "reached" else answers(address)
    return {
        "hops": hops,
        "ending": ending,
        "port": port,
        "boxed": boxed(),
        "done": True,
    }


def perform(job, permitted, progress):
    return (trace if job.get("trace") is True else test)(job, permitted, progress)


class Runner:
    """One test at a time in a thread, with a report to pick up at any moment."""

    def __init__(self, permitted, test=perform):
        self.permitted, self.test = permitted, test
        self.lock = threading.Lock()
        self.report = None
        self.busy = False

    def start(self, job):
        """Take a job. False when a test is still running or the job is not one."""
        if (
            self.busy
            or not isinstance(job, dict)
            or not isinstance(job.get("id"), str)
            or len(job["id"]) > 64
        ):
            return False
        self.busy = True
        threading.Thread(target=self._work, args=(job,), daemon=True).start()
        return True

    def _tell(self, uid, **fields):
        with self.lock:
            self.report = {"id": uid, **fields}

    def _work(self, job):
        uid = job["id"]
        part = "hops" if job.get("trace") is True else "replies"
        try:
            last = self.test(
                job, self.permitted, lambda found: self._tell(uid, **{part: found})
            )
            self._tell(uid, **last)
        except Problem as problem:
            self._tell(uid, error=str(problem))
        except Exception:  # noqa: BLE001 - a fixed code, never exception text
            self._tell(uid, error="failed")
        finally:
            self.busy = False

    def message(self):
        """What the site reports in its next exchange with the hub."""
        with self.lock:
            return {"busy": self.busy, "report": self.report, "trace": True}

    def delivered(self, message):
        """The hub has this report: drop it unless a newer one replaced it."""
        with self.lock:
            if self.report is message["report"]:
                self.report = None
