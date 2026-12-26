"""A security scan at a site: which devices answer, and what is open on them.

Runs inside the site connector for the site's own subnets, and on the Stratum server
(or at another site) for a site's public address. site_scans.py asks for a scan and
judges what comes back; this module only looks.

Boundaries. A network scan stays inside the management networks. A public scan goes to
the one public address in the job. It never signs in, never tries a password and never
sends an exploit. It opens a connection, reads the greeting, and asks a few harmless
questions: a web server for its first page, a certificate, whether SMB version 1 or a
remote desktop without sign-in is offered, and whether SNMP answers to "public".

Gentle on purpose. Few connections per device and a fixed pace, so that switches, phones
and printers keep up. Printer ports are never written to, because a printer prints what
it gets there, and ports of machine controllers are not touched at all.
"""

import asyncio
import datetime
import ipaddress
import os
import re
import secrets
import socket
import ssl
import struct
import subprocess
import threading
import time
import warnings
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress

from cryptography import x509
from cryptography.x509.oid import NameOID

import site_probe

KINDS = ("network", "public")
PORTS = ("common", "all")
MAX_HOSTS = 4096
MAX_SECONDS = 3600
SEND = 40  # devices per exchange with the hub
KEEP = 200  # open ports kept per device

# What business and home networks really run. Machine controllers (Modbus 502, S7 102,
# EtherNet/IP 44818 and the like) are left out: old ones stop when they are connected to.
COMMON = (
    21, 22, 23, 25, 53, 80, 81, 82, 88, 110, 111, 135, 139, 143, 161, 179, 389, 443, 444,
    445, 465, 512, 513, 514, 515, 541, 548, 554, 587, 593, 631, 636, 873, 902, 990, 993,
    995, 1080, 1194, 1433, 1521, 1723, 1883, 1900, 2000, 2049, 2082, 2083, 2086, 2087,
    2222, 2323, 2375, 2376, 2379, 3000, 3128, 3268, 3306, 3389, 3690, 4443, 4444, 4786,
    4899, 5000, 5001, 5060, 5061, 5357, 5432, 5555, 5601, 5631, 5672, 5800, 5900, 5901,
    5938, 5984, 5985, 5986, 6379, 6443, 7001, 7070, 7443, 7547, 7680, 8000, 8001, 8006,
    8008, 8009, 8080, 8081, 8083, 8086, 8088, 8089, 8090, 8123, 8181, 8200, 8291, 8443,
    8500, 8554, 8728, 8834, 8880, 8883, 8888, 9000, 9001, 9042, 9090, 9091, 9100, 9200,
    9443, 10000, 10250, 10443, 11211, 15672, 27017, 32400, 37777, 49152, 50000, 51413,
    62078,
)  # fmt: skip
# Tried on an address that ignores pings, to tell a silent device from a free address.
KNOCK = (443, 80, 22, 445, 3389, 62078)
# Never written to: what arrives here is printed.
SILENT = frozenset({515, *range(9100, 9108)})
GREETS = frozenset({21, 22, 23, 25, 110, 143, 587, 2222, 2323, 3306, 5900, 5901, 990})
TLS_FIRST = frozenset(
    {443, 465, 636, 990, 993, 995, 2083, 2087, 2376, 4443, 5001, 5061, 5986, 6443, 7443,
     8006, 8443, 8834, 8883, 9443, 10250, 10443}
)  # fmt: skip
# Open, and known by their number alone: the question would be of no use there.
QUIET = frozenset(
    {53, 88, 111, 135, 139, 179, 389, 513, 514, 593, 1433, 1521, 1723, 1883, 2049, 3268,
     4786, 5060, 5432, 5555, 5631, 5672, 8009, 8291, 8728, 9042, 27017, 37777, 62078}
)  # fmt: skip
AGENT = "StratumSecurityScan"


class Problem(Exception):
    """A scan that could not run. The code is one of ERRORS in site_scans.py."""


class Pace:
    """How fast, and how many at once."""

    def __init__(self, rate, hosts, each, wait, again):
        self.rate, self.hosts, self.each = rate, hosts, each
        self.wait, self.again = wait, again


PACES = {
    ("network", "common"): Pace(120, 16, 4, 1.2, False),
    ("public", "common"): Pace(20, 1, 20, 2.0, True),
    ("public", "all"): Pace(150, 1, 250, 1.6, False),
}


def printable(data, limit=160):
    """What a device said, as one short line of plain text."""
    if isinstance(data, bytes):
        data = data.decode("utf-8", "replace")
    data = "".join(ch if ch.isprintable() and ch != "\ufffd" else " " for ch in data)
    return re.sub(r"\s+", " ", data).strip()[:limit]


def settings(job, permitted):
    """(kind, addresses, ports) of a job. Problem when it is not one."""
    kind, ports = job.get("kind"), job.get("ports", "common")
    if kind not in KINDS or (kind, ports) not in PACES:
        raise Problem("failed")
    try:
        if kind == "public":
            address = ipaddress.IPv4Address(job["address"])
            if not address.is_global or address.is_multicast:
                raise Problem("blocked")
            return kind, [str(address)], ports
        nets = [ipaddress.IPv4Network(n) for n in job["networks"]]
        skip = [ipaddress.IPv4Network(n) for n in job.get("skip") or []]
    except (KeyError, TypeError, ValueError):
        raise Problem("failed") from None
    if not nets or sum(n.num_addresses for n in nets) > MAX_HOSTS:
        raise Problem("failed")
    found = sorted({ip for n in nets for ip in n.hosts()})
    # The hub checked this too. This computer decides for itself what it may reach.
    if not all(permitted(str(ip)) for ip in found):
        raise Problem("blocked")
    return kind, [str(ip) for ip in found if not any(ip in s for s in skip)], ports


# ------------------------------------------------------------------ one connection


class Line:
    """Opens connections at the scan's pace."""

    def __init__(self, pace, clock=time.monotonic):
        self.pace, self.clock, self.free = pace, clock, 0.0

    async def turn(self):
        now = self.clock()
        self.free = max(now, self.free) + 1 / self.pace.rate
        await asyncio.sleep(self.free - now)

    async def knock(self, address, port):
        """True: open. False: refused, so something is there. None: no answer."""
        for _ in range(2 if self.pace.again else 1):
            await self.turn()
            try:
                _, writer = await asyncio.wait_for(
                    asyncio.open_connection(address, port), self.pace.wait
                )
            except ConnectionRefusedError:
                return False
            except (TimeoutError, OSError):
                continue
            await shut(writer)
            return True
        return None

    async def talk(self, address, port, say=None, wait=3.0, tls=None, limit=16384):
        """(what came back, the TLS connection's facts). OSError when it fails."""
        await self.turn()
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(address, port, ssl=tls), 5
        )
        facts = None
        try:
            if tls:
                sock = writer.get_extra_info("ssl_object")
                facts = (sock.version(), sock.getpeercert(binary_form=True))
            if say:
                writer.write(say)
                await asyncio.wait_for(writer.drain(), 3)
            data = b""
            until = self.clock() + wait
            with suppress(TimeoutError, OSError):
                while len(data) < limit and (left := until - self.clock()) > 0:
                    more = await asyncio.wait_for(reader.read(4096), left)
                    if not more:
                        break
                    data += more
                    if say is None or not data.startswith(b"HTTP/"):
                        break  # a greeting or a short answer comes in one piece
                    if b"</title>" in data.lower():
                        break
            return data, facts
        finally:
            await shut(writer)


async def shut(writer):
    writer.close()
    with suppress(Exception):
        await asyncio.wait_for(writer.wait_closed(), 1)


def lenient(old=False):
    """TLS that connects to anything, because a scan looks at what is wrong with it."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        context.set_ciphers("ALL:@SECLEVEL=0")
        context.minimum_version = ssl.TLSVersion.TLSv1
        if old:
            context.maximum_version = ssl.TLSVersion.TLSv1_1
    return context


def certificate(der):
    """Who a certificate is for, who signed it and when it ends."""

    def name(of):
        for oid in (NameOID.COMMON_NAME, NameOID.ORGANIZATION_NAME):
            if found := of.get_attributes_for_oid(oid):
                return printable(str(found[0].value), 120)
        return ""

    try:
        cert = x509.load_der_x509_certificate(der)
        return {
            "subject": name(cert.subject),
            "issuer": name(cert.issuer),
            "own": cert.subject == cert.issuer,
            "expires": int(
                cert.not_valid_after_utc.replace(tzinfo=datetime.UTC).timestamp()
            ),
        }
    except (ValueError, TypeError):
        return {}


# ------------------------------------------------------------------ questions


def page(data):
    """Status, server, title and sign-in of a web answer, or None."""
    if not data.startswith(b"HTTP/"):
        return None
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status = re.match(r"HTTP/[\d.]+ (\d{3})", lines[0])
    if not status:
        return None
    fields: dict[str, str] = {}
    for line in lines[1:]:
        key, _, value = line.partition(":")
        fields.setdefault(key.strip().lower(), value.strip())
    title = re.search(rb"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
    out = {
        "status": int(status[1]),
        "server": printable(fields.get("server", ""), 120),
        "powered": printable(fields.get("x-powered-by", ""), 80),
        "title": printable(title[1], 120) if title else "",
        "to": printable(fields.get("location", ""), 120),
    }
    flags = []
    if fields.get("www-authenticate", "").lower().startswith("basic"):
        flags.append("basic")
    if re.search(rb"""<input[^>]+type=["']?password""", body, re.IGNORECASE):
        flags.append("login")
    # Answers that only a service without a password gives to a stranger.
    if status[1] == "200":
        if b'"cluster_name"' in body and b'"lucene_version"' in body:
            flags += ["elastic", "unlocked"]
        elif b'"ApiVersion"' in body and b'"MinAPIVersion"' in body:
            flags += ["docker", "unlocked"]
        elif b'"couchdb"' in body:
            flags.append("couchdb")
    return {k: v for k, v in out.items() if v != ""} | {"flags": flags}


def request(address, port):
    # Docker answers its version page to anybody when it has no password.
    path = "/version" if port == 2375 else "/"
    return (
        f"GET {path} HTTP/1.1\r\nHost: {address}\r\nUser-Agent: {AGENT}\r\n"
        "Accept: */*\r\nConnection: close\r\n\r\n"
    ).encode()


# A negotiation that offers version 1 of SMB and nothing else. Nobody signs in.
_SMB1 = b"\xffSMBr" + bytes(4) + b"\x18\x01\x28" + bytes(12) + b"\xff\xff\xff\xfe" + bytes(4)  # fmt: skip
_DIALECT = b"\x02NT LM 0.12\x00"
SMB1 = _SMB1 + b"\x00" + struct.pack("<H", len(_DIALECT)) + _DIALECT
SMB1 = struct.pack("!I", len(SMB1)) + SMB1
# The first packet of a remote desktop connection, without network level authentication.
RDP = bytes.fromhex("030000130ee000000000000100080000000000")


def smb1(data):
    """Whether the answer accepts SMB version 1."""
    return (
        data[4:9] == b"\xffSMBr"
        and len(data) >= 39
        and data[36] > 0
        and data[37:39] != b"\xff\xff"
    )


def rdp(data):
    """ "nla" or "no-nla" from a remote desktop's answer, or None when it is not one."""
    if len(data) < 11 or data[0] != 3 or data[5] & 0xF0 != 0xD0:
        return None
    if len(data) >= 19 and data[11] == 3:
        # 5: only with network level authentication.
        return "nla" if struct.unpack("<I", data[15:19])[0] == 5 else "no-nla"
    return "no-nla"


async def identify(line, address, port, everything=False):
    """What runs on an open TCP port."""
    found: dict = {"port": port, "proto": "tcp"}
    flags: list[str] = []
    if port in SILENT or port in QUIET:
        return found
    with suppress(TimeoutError, OSError, ssl.SSLError, ValueError):
        if port == 445:
            data, _ = await line.talk(address, port, SMB1)
            if smb1(data):
                flags.append("smb1")
            return found | {"flags": flags}
        if port == 3389:
            data, _ = await line.talk(address, port, RDP)
            if answer := rdp(data):
                flags.append(answer)
            return found | {"flags": flags}
        if port == 6379:
            data, _ = await line.talk(address, port, b"PING\r\n")
            return found | {"flags": ["unlocked"] if data.startswith(b"+PONG") else []}
        if port == 11211:
            data, _ = await line.talk(address, port, b"version\r\n")
            ok = data.startswith(b"VERSION")
            return found | (
                {"banner": printable(data), "flags": ["unlocked"]} if ok else {}
            )
    if port not in TLS_FIRST:
        data = b""
        if port in GREETS or everything:
            with suppress(TimeoutError, OSError):
                data, _ = await line.talk(
                    address, port, wait=4 if port in GREETS else 1.5
                )
            if data:
                if data[:1] == b"\xff":  # Telnet options, no text yet
                    return found | {"flags": ["telnet"]}
                return found | {"banner": printable(data)}
        if port in GREETS and port != 990:
            return found
        with suppress(TimeoutError, OSError):
            data, _ = await line.talk(address, port, request(address, port))
        web = page(data)
        # A web server that wants HTTPS on this port says so with an error 400.
        if web and web["status"] != 400:
            return found | {"http": web}
    return found | await secured(line, address, port)


async def secured(line, address, port):
    try:
        data, facts = await line.talk(
            address, port, request(address, port), tls=lenient()
        )
    except (TimeoutError, OSError, ssl.SSLError, ValueError):
        return {}
    version, der = facts
    tls = {"version": version or "", "old": version in ("TLSv1", "TLSv1.1", "SSLv3")}
    tls |= certificate(der) if der else {}
    if not tls["old"]:
        with suppress(TimeoutError, OSError, ssl.SSLError, ValueError):
            await line.talk(address, port, wait=0, tls=lenient(old=True))
            tls["old"] = True
    out: dict = {"tls": tls}
    if web := page(data):
        out["http"] = web
    elif data:
        out["banner"] = printable(data)
    return out


# ------------------------------------------------------------------ UDP questions


def ask(address, port, packet, wait=1.5):
    """One UDP question. The answer, or None."""
    with suppress(OSError), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(wait)
        sock.connect((address, port))
        sock.send(packet)
        return sock.recv(4096)
    return None


_DESCR = bytes.fromhex("06082b06010201010100")  # sysDescr.0


def snmp_question(ident):
    """A read of the system description with the community everybody knows: "public"."""

    def part(tag, body):
        return bytes((tag, len(body))) + body

    binding = part(0x30, part(0x30, _DESCR + b"\x05\x00"))
    pdu = part(0x02, ident) + b"\x02\x01\x00\x02\x01\x00" + binding
    return part(0x30, b"\x02\x01\x01" + part(0x04, b"public") + part(0xA0, pdu))


def snmp(address, ask=ask):
    # The first bit stays clear: an ASN.1 number with it set would be negative.
    ident = bytes((secrets.randbelow(126) + 1,)) + secrets.token_bytes(3)
    data = ask(address, 161, snmp_question(ident))
    if not data or b"\x02\x04" + ident not in data:
        return None
    at = data.find(_DESCR)
    text = b""
    if at >= 0 and data[at + 10 : at + 11] == b"\x04":
        size, at = data[at + 11], at + 12
        if size & 0x80:
            count = size & 0x7F
            size, at = int.from_bytes(data[at : at + count], "big"), at + count
        text = data[at : at + size]
    return {"port": 161, "proto": "udp", "banner": printable(text), "flags": ["public"]}


def resolver(address, ask=ask):
    """A DNS server that looks up names for strangers."""
    question = (
        secrets.token_bytes(2)
        + struct.pack("!5H", 0x0100, 1, 0, 0, 0)  # please look it up for me
        + b"\x07example\x03com\x00"
        + struct.pack("!2H", 1, 1)
    )
    data = ask(address, 53, question)
    if not data or len(data) < 12 or data[:2] != question[:2] or not data[2] & 0x80:
        return None
    answers = struct.unpack("!H", data[6:8])[0]
    works = data[3] & 0x80 and not data[3] & 0x0F and answers
    return {"port": 53, "proto": "udp", "flags": ["recursion"] if works else []}


NETBIOS = (
    b"\x82\x28\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x20"
    b"CK" + b"A" * 30 + b"\x00\x00\x21\x00\x01"
)


def netbios(address, ask=ask):
    """(computer name, MAC address) that Windows tells its neighbors, or (None, None)."""
    data = ask(address, 137, NETBIOS, 1)
    if not data or len(data) < 57 or data[:2] != NETBIOS[:2]:
        return None, None
    count, name = data[56], None
    if len(data) < 57 + 18 * count + 6:
        return None, None
    for i in range(count):
        row = data[57 + 18 * i : 75 + 18 * i]
        if row[15] == 0 and not row[16] & 0x80:  # the computer itself, not its group
            name = printable(row[:15], 15)
            break
    mac = data[57 + 18 * count : 63 + 18 * count]
    return name or None, mac.hex(":") if any(mac) else None


def reverse(address):
    """The name the site's own DNS has for an address."""
    try:
        name = socket.gethostbyaddr(address)[0]
    except (OSError, UnicodeError):
        return None
    name = printable(name, 120)
    return None if not name or name == address else name


def neighbors():
    """{address: MAC} this computer knows of its own subnet, after the scan's pings."""
    text = ""
    with suppress(OSError, subprocess.SubprocessError):
        if os.name == "nt":
            text = subprocess.run(
                [os.path.join(os.environ["SYSTEMROOT"], "System32", "arp.exe"), "-a"],
                capture_output=True,
                timeout=10,
                creationflags=0x08000000,  # no window
                check=False,
            ).stdout.decode("ascii", "replace")
        else:
            with open("/proc/net/arp", encoding="ascii") as table:
                text = table.read()
    out = {}
    for line in text.splitlines():
        ip = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", line)
        mac = re.search(r"\b([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})\b", line)
        if ip and mac:
            value = mac[1].replace("-", ":").lower()
            if value not in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
                out[ip[1]] = value
    return out


def ping(address):
    try:
        line = site_probe.icmp(address)
    except OSError:
        return None  # pings are not allowed here: the ports have to do
    try:
        return line.echo(0.9)
    except OSError:
        return None
    finally:
        line.close()


# ------------------------------------------------------------------ the scan


class Scan:
    """One scan. tell(phase, done, total) and found(host) are called as it goes."""

    def __init__(self, job, permitted, tell, found, stopped=lambda: False, **swap):
        self.kind, self.addresses, ports = settings(job, permitted)
        self.pace = PACES[self.kind, ports]
        self.ports = COMMON if ports == "common" else tuple(range(1, 65536))
        self.tell, self.found, self.stopped = tell, found, stopped
        self.line = swap.get("line") or Line(self.pace)
        self.ping = swap.get("ping", ping)
        self.ask = swap.get("ask", ask)
        self.names = swap.get("names", reverse)
        self.neighbors = swap.get("neighbors", neighbors)
        self.until = time.monotonic() + MAX_SECONDS
        self.cut = False

    def over(self):
        if time.monotonic() > self.until:
            self.cut = True
        return self.cut or self.stopped()

    async def each(self, items, many, work):
        """work(item) for every item, so many at a time, until the scan is over."""
        waiting = iter(items)

        async def lane():
            for item in waiting:
                if self.over():
                    return
                await work(item)

        await asyncio.gather(*(lane() for _ in range(many)))

    async def alive(self, address):
        """How an address showed that it is in use, or None."""
        await self.line.turn()
        if await asyncio.to_thread(self.ping, address) is not None:
            return "ping"
        for port in KNOCK:
            answer = await self.line.knock(address, port)
            if answer is not None:
                return "open" if answer else "refused"
        return None

    async def host(self, address, seen, count=None):
        """Everything about one device."""
        opened: list[int] = []

        async def port(number):
            if await self.line.knock(address, number):
                opened.append(number)
            if count:
                count()

        await self.each(self.ports, self.pace.each, port)
        opened.sort()
        services = []

        async def look(number):
            services.append(
                await identify(self.line, address, number, self.kind == "public")
            )

        kept = opened[:KEEP]
        await self.each(kept, min(4, self.pace.each), look)
        services.sort(key=lambda s: s["port"])
        for question in (snmp, resolver):
            if not self.over() and (
                answer := await asyncio.to_thread(question, address, self.ask)
            ):
                services.append(answer)
        if seen == "refused" and not services:
            # Some routers refuse for addresses nobody uses.
            return None
        name = mac = None
        if self.kind == "network":
            name = await asyncio.to_thread(self.names, address)
            if {135, 139, 445} & set(opened):
                told, mac = await asyncio.to_thread(netbios, address, self.ask)
                name = name or told
        return {
            "address": address,
            "name": name,
            "mac": mac,
            "seen": seen,
            "open": len(opened),
            "services": services,
        }

    async def network(self):
        total, done, live = len(self.addresses), 0, []

        async def look(address):
            nonlocal done
            if seen := await self.alive(address):
                live.append((address, seen))
            done += 1
            self.tell("devices", done, total)

        await self.each(self.addresses, 32, look)
        live.sort(key=lambda x: ipaddress.IPv4Address(x[0]))
        known = await asyncio.to_thread(self.neighbors)
        done = 0

        async def examine(item):
            nonlocal done
            if (host := await self.host(*item)) and not self.stopped():
                host["mac"] = known.get(item[0]) or host["mac"]
                self.found(host)
            done += 1
            self.tell("ports", done, len(live))

        await self.each(live, self.pace.hosts, examine)

    async def public(self):
        total, done = len(self.ports), 0

        def count():
            nonlocal done
            done += 1
            if done % 25 == 0 or done == total:
                self.tell("ports", done, total)

        host = await self.host(self.addresses[0], "public", count)
        if not self.stopped():
            self.found(host)

    async def run(self):
        # Pings and names wait in threads. The usual number depends on the processor.
        asyncio.get_running_loop().set_default_executor(ThreadPoolExecutor(32))
        await (self.public() if self.kind == "public" else self.network())
        return {"scanned": len(self.addresses), "cut": self.cut}


def scan(job, permitted, tell, found, stopped):
    return asyncio.run(Scan(job, permitted, tell, found, stopped).run())


class Runner:
    """One scan at a time in a thread, with a report to pick up at any moment."""

    def __init__(self, permitted, scan=scan):
        self.permitted, self.scan = permitted, scan
        self.lock = threading.Lock()
        self.busy = False
        self.uid = None
        self.hosts: list[dict] = []
        self.progress = None
        self.end = None
        self.halt = threading.Event()

    def start(self, job):
        """Take a job, or the word to stop the running one. False when refused."""
        if not isinstance(job, dict):
            return False
        if isinstance(stop := job.get("stop"), str):
            self.stop(stop)
            return False
        uid = job.get("id")
        if self.busy or self.uid or not isinstance(uid, str) or len(uid) > 64:
            return False
        with self.lock:
            self.busy, self.uid = True, uid
            self.hosts, self.progress, self.end = [], None, None
            # Its own flag: a scan that was told to stop never hears of the next one.
            self.halt = threading.Event()
        threading.Thread(target=self._work, args=(job, self.halt), daemon=True).start()
        return True

    def stop(self, uid):
        """The hub no longer wants this scan."""
        with self.lock:
            if uid != self.uid:
                return
            self.halt.set()
            self.hosts, self.progress, self.end = [], None, None
            if not self.busy:
                self.uid = None

    def _tell(self, phase, done, total):
        with self.lock:
            self.progress = {"phase": phase, "done": done, "total": total}

    def _found(self, host):
        with self.lock:
            self.hosts.append(host)

    def _work(self, job, halt):
        # The same computer takes in logs and compares traffic. Those go first: Linux
        # keeps a priority per thread, and the threads this one starts inherit it.
        if hasattr(os, "setpriority"):
            with suppress(OSError):
                os.setpriority(os.PRIO_PROCESS, threading.get_native_id(), 10)
        try:
            end = self.scan(job, self.permitted, self._tell, self._found, halt.is_set)
        except Problem as problem:
            end = {"error": str(problem)}
        except Exception:  # noqa: BLE001 - a fixed code, never exception text
            end = {"error": "failed"}
        with self.lock:
            self.busy = False
            if halt.is_set():
                self.uid = None
            else:
                self.end = end

    def message(self):
        """What the site reports in its next exchange with the hub. A report goes with
        every one while a scan runs, so the hub knows that it still does."""
        with self.lock:
            if not self.uid or self.halt.is_set():
                return {"busy": self.busy, "report": None}
            hosts = self.hosts[:SEND]
            report = {"id": self.uid, "hosts": hosts}
            if self.progress:
                report["progress"] = self.progress
            if self.end and len(hosts) == len(self.hosts):
                report |= {"done": True, **self.end}
            return {"busy": True, "report": report}

    def delivered(self, message):
        """The hub has this report."""
        report = message["report"]
        with self.lock:
            if not report or report["id"] != self.uid:
                return
            del self.hosts[: len(report["hosts"])]
            if report.get("done"):
                self.uid = self.end = self.progress = None
