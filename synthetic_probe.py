"""Synthetic checks at a site: is a service reachable from here, and how well.

Runs inside the site connector. The hub names the checks (synthetics.py) and gets one
short result per run: how long it took, or a code that says what went wrong. Four kinds:

- dns: one question to the site's own resolver or a named server.
- http: one GET of a web address, timed step by step, with the certificate's end date.
- saas: one GET to each host of an application. Any answer below 500 means it is there.
- voice: ten seconds of voice-sized packets, 50 a second, for latency, jitter and loss,
  and optionally a SIP OPTIONS question to a phone system.

Boundaries. A check only ever reads. A private address must be inside the connector's
management networks, like a device; loopback and link-local addresses are refused, and
the connection goes to the address that was checked, so a name cannot point elsewhere
in between. Pages are never sent to the hub: only whether the expected text was found.
"""

import http.client
import io
import ipaddress
import os
import re
import secrets
import select
import socket
import ssl
import struct
import threading
import time
from collections import deque
from contextlib import suppress
from urllib.parse import urljoin, urlsplit

import site_probe
from connector_link import web_context

EVERY = (60, 300, 900, 1800, 3600)
VOICE_EVERY = 300  # a voice check sends for ten seconds, so not every minute
MAX_CHECKS = 40
WORKERS = 8
KEEP = 5000  # results held while the hub is away
SEND = 200  # results per exchange
CONFIRM = 30  # a first failure is checked again after this
DEADLINE = 10.0  # seconds for one whole web request
READ = 256 * 1024
REDIRECTS = 5
AGENT = "StratumConnector"
RECORDS = {"A": 1, "NS": 2, "CNAME": 5, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28}
CODES = frozenset(
    {
        "bad-target", "blocked", "resolve", "refused", "timeout", "unreachable", "proxy",
        "certificate", "certificate-expired", "certificate-name", "tls", "status", "text",
        "redirects", "answer", "no-resolver", "nxdomain", "servfail", "dns-refused",
        "dns-error", "empty", "mismatch", "no-answer", "sip-silent", "sip-error", "failed",
    }
)  # fmt: skip
# Voice as G.711 sends it: 160 bytes of sound and 12 of RTP, 50 times a second,
# marked for expedited forwarding.
PACKET, GAP, SECONDS, EF = 172, 0.02, 10, 0xB8
LATE = 0.45  # a packet later than this is of no use in a call
LANES = 25
NAME = re.compile(r"(?=.{1,253}$)(?!-)[A-Za-z0-9_-]{1,63}(\.(?!-)[A-Za-z0-9_-]{1,63})*")


class Failed(Exception):
    """A check that did not succeed. The code is one of CODES."""

    def __init__(self, code, **detail):
        super().__init__(code)
        self.code, self.detail = code, detail


# ------------------------------------------------------------------ settings


def text(value, limit, what, empty=True):
    value = "" if value is None else value
    if not isinstance(value, str) or len(value) > limit or not value.isprintable():
        raise ValueError(f"{what} is not valid")
    value = value.strip()
    if not value and not empty:
        raise ValueError(f"Enter {what[0].lower() + what[1:]}")
    return value


def hostname(value, what="The name", empty=False):
    value = text(value, 253, what, empty).rstrip(".")
    if value and not NAME.fullmatch(value):
        raise ValueError(f"{what} must be a name such as www.example.com")
    return value.lower()


def web(value):
    value = text(value, 1000, "The web address", False)
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        raise ValueError("The web address is not valid") from None
    if parts.scheme not in ("http", "https") or not parts.hostname or port == 0:
        raise ValueError("Enter a web address that starts with https:// or http://")
    if parts.username is not None or parts.password is not None:
        raise ValueError("Leave user names and passwords out of the web address")
    if not value.isascii() or " " in value:
        raise ValueError("Write the web address without spaces or special letters")
    if not NAME.fullmatch(parts.hostname):
        raise ValueError("The web address has no valid host name")
    return value


def number(value, low, high, what):
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not low <= value <= high
    ):
        raise ValueError(f"{what} must be from {low} to {high}")
    return value


def spec(kind, value):
    """The checked settings of one check. ValueError, in words an administrator can
    use. The hub calls it before saving and the connector before running."""
    if not isinstance(value, dict):
        raise ValueError("The check is not valid")  # noqa: TRY004
    if kind == "dns":
        record = value.get("record", "A")
        if record not in RECORDS:
            raise ValueError("Choose a record type")
        server = text(value.get("server"), 45, "The DNS server")
        if server:
            try:
                server = str(ipaddress.IPv4Address(server))
            except ValueError:
                raise ValueError(
                    "Enter the DNS server as an IPv4 address, such as 10.0.0.53"
                ) from None
        return {
            "name": hostname(value.get("name"), "The name to look up"),
            "record": record,
            "server": server,
            "expect": text(value.get("expect"), 253, "The expected answer").lower(),
        }
    if kind == "http":
        status = value.get("status") or 0
        if status:
            number(status, 100, 599, "The expected status")
        return {
            "url": web(value.get("url")),
            "status": status,
            "contains": text(value.get("contains"), 200, "The expected text"),
            "insecure": value.get("insecure") is True,
        }
    if kind == "saas":
        hosts = value.get("hosts")
        if not isinstance(hosts, list) or not 1 <= len(hosts) <= 5:
            raise ValueError("Name one to five hosts")
        return {
            "app": text(value.get("app"), 80, "The application"),
            "hosts": list(dict.fromkeys(hostname(h, "Each host") for h in hosts)),
        }
    if kind == "voice":
        return {
            "host": hostname(value.get("host"), "The phone system or address"),
            "sip": number(value.get("sip") or 0, 0, 65535, "The SIP port"),
        }
    raise ValueError("Choose what to check")


def settings(value):
    """The checks from the hub, or None when there are none. ValueError if bad."""
    if value is None:
        return None
    if not isinstance(value, list) or len(value) > MAX_CHECKS:
        raise ValueError()
    out = {}
    for item in value:
        if not isinstance(item, dict):
            raise ValueError()  # noqa: TRY004
        uid, kind, every = item.get("id"), item.get("kind"), item.get("every")
        if not isinstance(uid, str) or not re.fullmatch(r"[0-9a-f]{32}", uid):
            raise ValueError()
        if every not in EVERY or (kind == "voice" and every < VOICE_EVERY):
            raise ValueError()
        out[uid] = {
            "id": uid,
            "kind": kind,
            "every": every,
            "run": number(item.get("run", 0), 0, 2**40, "run"),
            "spec": spec(kind, item.get("spec")),
        }
    return list(out.values()) or None


# ------------------------------------------------------------------ addresses


def usable(address, permitted):
    """Whether a check may contact this IPv4 address."""
    try:
        ip = ipaddress.IPv4Address(address)
    except ValueError:
        return False
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return False
    return ip.is_global or bool(permitted(str(ip)))


def resolve(host, permitted):
    """The IPv4 addresses of a host that may be contacted, in the resolver's order."""
    try:
        found = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        raise Failed("resolve", host=host) from None
    addresses = list(dict.fromkeys(str(r[4][0]) for r in found))
    allowed = [a for a in addresses if usable(a, permitted)]
    if not allowed:
        raise Failed("blocked", host=host, address=addresses[0] if addresses else "")
    return allowed


# ------------------------------------------------------------------ DNS


def question(name, kind, ident):
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.split("."))
    return (
        ident
        + struct.pack("!5H", 0x0100, 1, 0, 0, 0)
        + labels
        + b"\0"
        + struct.pack("!2H", kind, 1)
    )


def read_name(data, at):
    """(name, where the next field starts). ValueError on a malformed message."""
    parts: list[str] = []
    after, hops = None, 0
    while True:
        size = data[at]
        if size >= 192:
            if after is None:
                after = at + 2
            at = struct.unpack_from("!H", data, at)[0] & 0x3FFF
            hops += 1
            if hops > 20:
                raise ValueError()
        elif not size:
            return ".".join(parts), after if after is not None else at + 1
        elif size > 63 or len(parts) > 127:
            raise ValueError()
        else:
            parts.append(data[at + 1 : at + 1 + size].decode("ascii", "replace"))
            at += size + 1


def answers(asked, data, kind):
    """(result code, [values of the wanted type]) of an answer to this question."""
    count = struct.unpack_from("!H", data, 6)[0]
    at, found = len(asked), []
    for _ in range(min(count, 100)):
        _, at = read_name(data, at)
        sort, _, _, size = struct.unpack_from("!HHIH", data, at)
        at += 10
        value = data[at : at + size]
        if len(value) != size:
            raise ValueError()
        if sort == kind:
            if kind == 1:
                found.append(socket.inet_ntop(socket.AF_INET, value))
            elif kind == 28:
                found.append(socket.inet_ntop(socket.AF_INET6, value))
            elif kind == 15:
                found.append(read_name(data, at + 2)[0].lower())
            elif kind == 16:
                parts, spot = [], 0
                while spot < size:
                    parts.append(value[spot + 1 : spot + 1 + value[spot]])
                    spot += value[spot] + 1
                found.append(b"".join(parts).decode("utf-8", "replace"))
            else:
                found.append(read_name(data, at)[0].lower())
        at += size
    return data[3] & 15, found


def resolvers():
    """The IPv4 DNS servers this computer uses."""
    if os.name == "nt":
        return windows_resolvers()
    found = []
    with suppress(OSError), open("/etc/resolv.conf", encoding="utf-8") as lines:
        for line in lines:
            words = line.split()
            if len(words) > 1 and words[0] == "nameserver":
                with suppress(ValueError):
                    found.append(str(ipaddress.IPv4Address(words[1])))
    return found


def windows_resolvers():
    import winreg  # type: ignore[import-not-found,unused-ignore]

    path = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces"
    routed, others = [], []
    with suppress(OSError), winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as root:  # type: ignore[attr-defined,unused-ignore]
        for i in range(winreg.QueryInfoKey(root)[0]):  # type: ignore[attr-defined,unused-ignore]
            values = {}
            with winreg.OpenKey(root, winreg.EnumKey(root, i)) as key:  # type: ignore[attr-defined,unused-ignore]
                for name in ("NameServer", "DhcpNameServer", "DefaultGateway", "DhcpDefaultGateway"):  # fmt: skip
                    with suppress(OSError):
                        values[name] = winreg.QueryValueEx(key, name)[0]  # type: ignore[attr-defined,unused-ignore]
            servers = values.get("NameServer") or values.get("DhcpNameServer") or ""
            # The network card with a way out is the one in use.
            way = values.get("DefaultGateway") or values.get("DhcpDefaultGateway")
            target = routed if any(way or []) else others
            for server in re.split(r"[\s,]+", servers):
                with suppress(ValueError):
                    target.append(str(ipaddress.IPv4Address(server)))
    return routed or others


def ask(server, asked, timeout):
    """One question over UDP, and over TCP when the answer did not fit."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        until = time.monotonic() + timeout
        sock.connect((server, 53))
        sock.send(asked)
        while True:
            left = until - time.monotonic()
            if left <= 0:
                raise TimeoutError()
            sock.settimeout(left)
            data = sock.recv(4096)
            # Exactly this question, or it is not the answer to it.
            if len(data) >= len(asked) and data[:2] == asked[:2] and data[2] & 128:
                break
    if not data[2] & 2:
        return data
    with socket.create_connection((server, 53), timeout) as sock:
        sock.sendall(struct.pack("!H", len(asked)) + asked)
        with sock.makefile("rb") as reader:
            size = struct.unpack("!H", reader.read(2))[0]
            return reader.read(size)


def run_dns(check, permitted, ask=ask, resolvers=resolvers):
    server = check["server"]
    if server and not usable(server, permitted):
        raise Failed("blocked", address=server)
    if not server:
        # The computer's own resolver may well be on loopback (systemd, Docker).
        server = next(iter(resolvers()), "")
        if not server:
            raise Failed("no-resolver")
    kind = RECORDS[check["record"]]
    asked = question(check["name"], kind, secrets.token_bytes(2))
    detail = {"server": server}
    began = time.perf_counter()
    for attempt in (1, 2):
        try:
            code, found = answers(asked, ask(server, asked, 3), kind)
            break
        except TimeoutError:
            if attempt == 2:
                raise Failed("timeout", **detail) from None
        except OSError:
            raise Failed("unreachable", **detail) from None
        except (ValueError, IndexError, struct.error):
            raise Failed("dns-error", **detail) from None
    # A lost first packet is part of what a user waits for, so it counts.
    took = time.perf_counter() - began
    detail["answers"] = [a[:255] for a in found[:8]]
    if code:
        names = {2: "servfail", 3: "nxdomain", 5: "dns-refused"}
        raise Failed(names.get(code, "dns-error"), **detail)
    if not found:
        raise Failed("empty", **detail)
    wanted = check["expect"].rstrip(".")
    if wanted and not any(
        wanted == a.lower().rstrip(".") or (kind == 16 and wanted in a.lower())
        for a in found
    ):
        raise Failed("mismatch", **detail)
    return took, detail


# ------------------------------------------------------------------ web


class Reader(io.RawIOBase):
    """A socket that is read until one deadline, however slowly the bytes arrive."""

    def __init__(self, sock, until):
        self.sock, self.until = sock, until

    def readable(self):
        return True

    def readinto(self, buffer):
        self.sock.settimeout(remaining(self.until))
        return self.sock.recv_into(buffer)

    def makefile(self, *_):  # what http.client asks a socket for
        return io.BufferedReader(self)


def remaining(until):
    left = until - time.monotonic()
    if left <= 0:
        raise TimeoutError()
    return left


def proxy():
    value = os.getenv("CONNECTOR_PROXY", "").strip()
    return urlsplit(value) if value else None


def dial(host, port, until, permitted, phases):
    """A TCP connection to a host, through the site's proxy when it needs one."""
    began, via = time.perf_counter(), proxy()
    try:
        addresses = resolve(host, permitted)
    except Failed as problem:
        # Behind a proxy the site often cannot resolve public names itself.
        if not via or problem.code != "resolve":
            raise
        addresses = []
    phases["dns"] += time.perf_counter() - began
    if via and not any(not ipaddress.IPv4Address(a).is_global for a in addresses):
        began = time.perf_counter()
        sock = tunnel(via, host, port, until)
        phases["connect"] += time.perf_counter() - began
        return sock, ""
    began, last = time.perf_counter(), None
    for address in addresses[:3]:
        try:
            sock = socket.create_connection((address, port), min(5, remaining(until)))
        except OSError as problem:
            last = problem
            continue
        phases["connect"] += time.perf_counter() - began
        return sock, address
    raise Failed(reason(last), host=host, address=addresses[0])


def tunnel(via, host, port, until):
    if via.scheme != "http":
        raise Failed("proxy")
    try:
        sock = socket.create_connection((via.hostname, via.port or 3128), min(5, remaining(until)))  # fmt: skip
    except OSError:
        raise Failed("proxy") from None
    try:
        sock.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode())  # fmt: skip
        # Byte by byte: what follows the blank line already belongs to the server.
        head = b""
        while not head.endswith(b"\r\n\r\n"):
            sock.settimeout(remaining(until))
            piece = sock.recv(1)
            if not piece or len(head) > 16384:
                raise Failed("proxy")
            head += piece
        if head.split(b" ", 2)[1:2] != [b"200"]:
            raise Failed("proxy")
        return sock
    except (OSError, Failed):
        sock.close()
        raise Failed("proxy") from None


def reason(problem):
    if isinstance(problem, TimeoutError):
        return "timeout"
    if isinstance(problem, ConnectionRefusedError):
        return "refused"
    if isinstance(problem, ssl.SSLCertVerificationError):
        # X509_V_ERR_CERT_HAS_EXPIRED and X509_V_ERR_HOSTNAME_MISMATCH.
        names = {10: "certificate-expired", 62: "certificate-name"}
        return names.get(problem.verify_code, "certificate")
    if isinstance(problem, ssl.SSLError):
        return "tls"
    return "unreachable"


def expires(sock):
    """When the server's certificate ends, or None."""
    try:
        end = (sock.getpeercert() or {}).get("notAfter")
        if end:
            return int(ssl.cert_time_to_seconds(end))
        from cryptography import x509

        shown = x509.load_der_x509_certificate(sock.getpeercert(True))
        return int(shown.not_valid_after_utc.timestamp())
    except Exception:  # noqa: BLE001 - only an extra, never a reason to fail
        return None


def fetch(url, until, permitted, *, insecure=False, body=False):
    """One GET. {status, phases, cert, address, location, body}; Failed or OSError."""
    answer: http.client.HTTPResponse | None = None
    parts = urlsplit(url)
    host, secure = parts.hostname or "", parts.scheme == "https"
    port = parts.port or (443 if secure else 80)
    phases = dict.fromkeys(("dns", "connect", "tls", "wait"), 0.0)
    detail = {"host": host}
    sock, address = dial(host, port, until, permitted, phases)
    try:
        end = None
        if secure:
            context = web_context()
            if insecure:
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
            began = time.perf_counter()
            sock.settimeout(remaining(until))
            sock = context.wrap_socket(sock, server_hostname=host)
            phases["tls"] = time.perf_counter() - began
            end = expires(sock)
        path = (parts.path or "/") + ("?" + parts.query if parts.query else "")
        shown = host if port == (443 if secure else 80) else f"{host}:{port}"
        began = time.perf_counter()
        sock.settimeout(remaining(until))
        sock.sendall(
            f"GET {path} HTTP/1.1\r\nHost: {shown}\r\nUser-Agent: {AGENT}\r\n"
            "Accept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n".encode()
        )
        answer = http.client.HTTPResponse(Reader(sock, until), method="GET")  # type: ignore[arg-type]
        answer.begin()
        phases["wait"] = time.perf_counter() - began
        page = b""
        while body and len(page) < READ:
            block = answer.read1(READ - len(page))
            if not block:
                break
            page += block
        return {
            "status": answer.status,
            "phases": phases,
            "cert": end,
            "address": address,
            "location": answer.getheader("Location") or "",
            "body": page,
        }
    except http.client.HTTPException:
        raise Failed("answer", **detail, address=address) from None
    except OSError as problem:
        raise Failed(reason(problem), **detail, address=address) from None
    finally:
        if answer is not None:
            answer.close()
        sock.close()


def tenths(seconds):
    return round(seconds * 1e4)


def run_http(check, permitted, fetch=fetch):
    until, url = time.monotonic() + DEADLINE, check["url"]
    total = dict.fromkeys(("dns", "connect", "tls", "wait"), 0.0)
    began, first = time.perf_counter(), None
    for hop in range(REDIRECTS + 1):
        try:
            got = fetch(url, until, permitted, insecure=check["insecure"], body=True)
        except TimeoutError:
            raise Failed("timeout", host=urlsplit(url).hostname or "") from None
        for name, took in got["phases"].items():
            total[name] += took
        first = first or got
        target = got["location"]
        moved = got["status"] in (301, 302, 303, 307, 308) and target
        # A redirect that is itself the expected answer is not followed.
        if not moved or 300 <= check["status"] < 400:
            break
        if hop == REDIRECTS:
            raise Failed("redirects", status=got["status"])
        try:
            url = web(urljoin(url, target))
        except ValueError:
            raise Failed("answer", status=got["status"]) from None
    took = time.perf_counter() - began
    detail = {
        "status": got["status"],
        "phases": {k: tenths(v) for k, v in total.items()},
        "cert": first["cert"],
        "address": got["address"],
        "host": urlsplit(url).hostname or "",
    }
    wanted = check["status"]
    if got["status"] != wanted if wanted else not 200 <= got["status"] < 400:
        raise Failed("status", **detail)
    if check["contains"] and check["contains"].encode() not in got["body"]:
        raise Failed("text", **detail)
    return took, detail


def run_saas(check, permitted, fetch=fetch):
    """Every host of an application must answer. The slowest one is the figure."""
    hosts, slowest, problem = [], 0.0, ""
    for host in check["hosts"]:
        began, code = time.perf_counter(), ""
        try:
            got = fetch(f"https://{host}/", time.monotonic() + DEADLINE, permitted)
            # Sign-in pages, redirects and "not allowed" all prove it is there.
            code = "status" if got["status"] >= 500 else ""
        except TimeoutError:
            code = "timeout"
        except Failed as failed:
            code = failed.code
        took = time.perf_counter() - began
        slowest = max(slowest, took)
        problem = problem or code
        hosts.append([host, None if code else tenths(took), code])
    if problem:
        raise Failed(problem, hosts=hosts)
    return slowest, {"hosts": hosts}


# ------------------------------------------------------------------ voice


def pinger(address):
    if os.name == "nt":
        return site_probe.WindowsIcmp(address, PACKET)
    return site_probe.Icmp(address, PACKET, EF)


def stream(address, pinger=pinger, seconds=SECONDS):
    """Round trips of evenly spaced voice-sized packets, None for each one lost."""
    count = round(seconds / GAP)
    took: list[float | None] = [None] * count
    start = time.perf_counter() + 0.05

    def lane(first):
        line = pinger(address)
        try:
            for i in range(first, count, LANES):
                time.sleep(max(0, start + i * GAP - time.perf_counter()))
                with suppress(OSError):
                    took[i] = line.echo(LATE)
        finally:
            line.close()

    lanes = [
        threading.Thread(target=lane, args=(i,), daemon=True) for i in range(LANES)
    ]
    for thread in lanes:
        thread.start()
    for thread in lanes:
        thread.join(seconds + 5)
    return took


def options(address, port, timeout=1.0, tries=3):
    """(seconds, SIP status) of an OPTIONS question. Any answer proves it is there."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.connect((address, port))
        here, mine = sock.getsockname()
        branch, call = "z9hG4bK" + secrets.token_hex(8), secrets.token_hex(12)
        packet = (
            f"OPTIONS sip:{address}:{port} SIP/2.0\r\n"
            f"Via: SIP/2.0/UDP {here}:{mine};branch={branch};rport\r\nMax-Forwards: 70\r\n"
            f"From: <sip:stratum@{here}>;tag={secrets.token_hex(6)}\r\n"
            f"To: <sip:{address}:{port}>\r\nCall-ID: {call}\r\nCSeq: 1 OPTIONS\r\n"
            f"Contact: <sip:stratum@{here}:{mine}>\r\nAccept: application/sdp\r\n"
            "Content-Length: 0\r\n\r\n"
        ).encode()
        began = time.perf_counter()
        for _ in range(tries):
            with suppress(OSError):  # an earlier "port closed" shows up here
                sock.send(packet)
            until = time.monotonic() + timeout
            while (left := until - time.monotonic()) > 0:
                if not select.select([sock], [], [], left)[0]:
                    break
                try:
                    data = sock.recv(8192)
                except OSError:
                    time.sleep(min(0.2, left))
                    continue
                found = re.match(rb"SIP/2\.0 ([1-6]\d\d)", data)
                if found and call.encode() in data and int(found[1]) >= 200:
                    return time.perf_counter() - began, int(found[1])
    return None, None


def run_voice(check, permitted, pinger=pinger, options=options, seconds=SECONDS):
    address = resolve(check["host"], permitted)[0]
    detail: dict = {"address": address}
    sip = None
    if check["sip"]:
        try:
            sip, status = options(address, check["sip"])
        except OSError:
            sip, status = None, None
        detail |= {
            "sip": tenths(sip) if sip is not None else None,
            "sip_status": status,
        }
        if sip is None:
            raise Failed("sip-silent", **detail)
        if status >= 500:
            raise Failed("sip-error", **detail)
    try:
        line = pinger(address)
        try:
            heard = any(line.echo(1) is not None for _ in range(3))
        finally:
            line.close()
    except OSError:
        heard = False
    if not heard:
        if sip is not None:
            return sip, detail  # it answers calls and only drops pings
        raise Failed("no-answer", **detail)
    sent, lost, average, low, high, jitter = site_probe.figures(
        stream(address, pinger, seconds)
    )
    detail |= {"sent": sent, "lost": lost, "low": low, "high": high, "jitter": jitter}
    if average is None:
        raise Failed("no-answer", **detail)
    return average / 1e4, detail


# ------------------------------------------------------------------ running them

RUN = {"dns": run_dns, "http": run_http, "saas": run_saas, "voice": run_voice}


def perform(check, permitted):
    """One run as the hub gets it, without its time."""
    try:
        took, detail = RUN[check["kind"]](check["spec"], permitted)
        return {"ms": tenths(took), "code": "", "detail": detail}
    except Failed as failed:
        return {"ms": None, "code": failed.code, "detail": failed.detail}
    except Exception:  # noqa: BLE001 - one odd server never stops the others
        return {"ms": None, "code": "failed", "detail": {}}


class Runner:
    """Runs the checks on time and holds the results until they are delivered."""

    def __init__(self, permitted, clock=time.time, perform=perform):
        self.permitted, self.clock, self.perform = permitted, clock, perform
        self.lock = threading.Lock()
        self.checks: dict = {}
        self.due: dict = {}
        self.failing: dict = {}
        self.busy: dict = {}
        self.results: deque = deque(maxlen=KEEP)
        self.number = 0
        self.stop = None

    def configure(self, checks):
        """Apply checked settings (see settings()). Unchanged checks keep their pace."""
        with self.lock:
            wanted = {c["id"]: c for c in checks or []}
            now = self.clock()
            fresh = [i for i, c in wanted.items() if self.checks.get(i) != c]
            for uid in [i for i in self.checks if i not in wanted]:
                self.due.pop(uid, None)
                self.failing.pop(uid, None)
            for place, uid in enumerate(fresh):
                self.due[uid] = now + place * 0.25
            self.checks = wanted
            if wanted and self.stop is None:
                self.stop = threading.Event()
                self.start(self.loop, self.stop)
            elif not wanted:
                self.end()

    @staticmethod
    def start(work, *args):
        threading.Thread(target=work, args=args, daemon=True, name="synthetic").start()

    def end(self):
        if self.stop is not None:
            self.stop.set()
        self.stop = None

    def close(self):
        self.configure(None)

    def loop(self, stop):
        while not stop.wait(0.25):
            for check, at in self.ready():
                self.start(self.work, check, at)

    def following(self, check, now):
        """The next turn. Every site connector counts from the same moment, so that
        two of them at one site report the same run and not two."""
        every = check["every"]
        offset = int(check["id"][:8], 16) % every
        return (int(now) - offset) // every * every + offset + every

    def ready(self):
        """[(check, its time)] to start now, at most WORKERS at once."""
        out = []
        with self.lock:
            now = self.clock()
            for uid, at in sorted(self.due.items(), key=lambda item: item[1]):
                check = self.checks[uid]
                if at > now + check["every"] + 60:  # the clock was set back
                    self.due[uid] = self.following(check, now)
                if at > now or uid in self.busy or len(self.busy) >= WORKERS:
                    continue
                # One stream at a time, so two never disturb each other.
                if check["kind"] == "voice" and "voice" in self.busy.values():
                    continue
                self.busy[uid] = check["kind"]
                self.due[uid] = self.following(check, now)
                # A turn that had to wait long is told with the time it really ran.
                out.append((check, int(at) if now - at < 30 else int(now)))
        return out

    def work(self, check, at):
        uid = check["id"]
        try:
            result = self.perform(check, self.permitted)
        finally:
            with self.lock:
                self.busy.pop(uid, None)
        with self.lock:
            if self.checks.get(uid) != check:
                return  # changed or removed meanwhile
            failed = bool(result["code"])
            if failed and not self.failing.get(uid):
                soon = self.clock() + CONFIRM
                self.due[uid] = min(self.due[uid], soon)
            self.failing[uid] = failed
            self.number += 1
            self.results.append((self.number, {"id": uid, "at": at, **result}))

    # What the connector sends ------------------------------------------------

    def message(self):
        """The next results for the hub, or None. clock lets the hub correct ours."""
        with self.lock:
            if not self.results:
                return None
            some = [self.results[i] for i in range(min(SEND, len(self.results)))]
        return {
            "clock": int(self.clock()),
            "last": some[-1][0],
            "runs": [run for _, run in some],
        }

    def delivered(self, message):
        with self.lock:
            while self.results and self.results[0][0] <= message["last"]:
                self.results.popleft()
