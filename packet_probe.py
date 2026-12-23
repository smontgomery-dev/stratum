"""Capture packets for a short time, on this host's network card or on a switch port.

Runs in a site connector, and in the Stratum server's worker for switches the server
polls itself. packet_captures.py on the server starts captures and stores the result.

Network card (capture_card): a Linux packet socket. Opening one needs CAP_NET_RAW,
which the connector's container does not have. The optional ``capture`` service of
compose.connector.yaml has it and nothing else: it runs this file as
``python packet_probe.py helper`` on the host's network, takes requests over a Unix
socket that only the connector's volume holds, and sends the packets back. The
connector itself keeps running without any privilege. Windows needs a driver or an
administrator to capture, and the connector's service is neither.

Switch port (capture_port): Embedded Packet Capture on Catalyst IOS XE, over SSH with
the confirmed host key. The commands are fixed. They run in EXEC mode, so the running
configuration does not change, and the capture point is removed at the end. Checked
2026-12-23 against:
- Network Management Configuration Guide, Cisco IOS XE Dublin 17.12.x (Catalyst 9300
  Switches), "Configuring Packet Capture": names of up to 8 characters, one active
  capture at a time, no port channels, the ``buffer dump`` and ``buffer brief`` output.
- Cisco IOS Embedded Packet Capture Command Reference, "monitor capture": the match,
  limit and buffer keywords.
A match on the switch works in one direction (source, then destination), so only the
protocol is matched there. Address and port are filtered here, for both directions.
"""

import asyncio
import base64
import binascii
import contextlib
import ipaddress
import json
import os
import re
import socket
import struct
import sys
import threading
import time
import zlib

SECONDS = (5, 60)
PACKETS = (10, 10000)
SWITCH_PACKETS = 2000
WHOLE = 65535
# Bytes kept of each packet. 128 holds the headers up to TCP and little more.
LENGTHS = (128, 512, WHOLE)
SWITCH_WHOLE = 9500
# All packets of one capture. The report must cross a slow site link in one frame.
TOTAL = 3 * 1024 * 1024
PROTOCOLS = ("any", "tcp", "udp", "icmp", "arp")
SOCKET = "/run/stratum-capture/capture.sock"
# The connector's user in its container (Dockerfile.connector), and root.
CLIENTS = (0, 10001)
NAME = "STRATUM"
IFACE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:@-]{0,14}")
PORT = re.compile(r"[A-Za-z]{2,24}\d+(?:/\d+){0,3}")

ETHERNET = 1
HEADER = struct.Struct("<IHHiIII")
RECORD = struct.Struct("<IIII")
MAGIC = 0xA1B2C3D4


class Problem(Exception):
    """A capture that could not run. The code is one of packet_captures.FAILED."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


class Left(Problem):
    """As above, and the capture point could not be removed from the switch."""


# ------------------------------------------------------------------ what to capture


def clean_host(value):
    """An IP or MAC address in its usual form, or None. ValueError when it is neither."""
    text = str(value or "").strip()
    if not text:
        return None
    digits = re.sub(r"[.:-]", "", text).lower()
    if re.fullmatch(r"[0-9a-f]{12}", digits) and re.search(r"[:-]|\w{4}\.", text):
        return ":".join(digits[i : i + 2] for i in range(0, 12, 2))
    return str(ipaddress.ip_address(text))


def _within(value, limits):
    if type(value) is not int or not limits[0] <= value <= limits[1]:
        raise ValueError("range")
    return value


def settings(value):
    """The checked limits and filter of a request. ValueError when one is wrong."""
    if not isinstance(value, dict) or value.get("protocol", "any") not in PROTOCOLS:
        raise ValueError("protocol")
    if value.get("length") not in LENGTHS:
        raise ValueError("length")
    protocol, port = value.get("protocol", "any"), value.get("port")
    if port is not None:
        _within(port, (1, 65535))
        if protocol in ("icmp", "arp"):
            raise ValueError("port")
    return {
        "seconds": _within(value.get("seconds"), SECONDS),
        "packets": _within(value.get("packets"), PACKETS),
        "length": value["length"],
        "protocol": protocol,
        "host": clean_host(value.get("host")),
        "port": port,
    }


# ------------------------------------------------------------------ reading a packet


def mac(data):
    return data.hex(":")


ICMP = {0: "Echo reply", 3: "Unreachable", 5: "Redirect", 8: "Echo request", 11: "Time exceeded"}  # fmt: skip
ICMP6 = {1: "Unreachable", 2: "Packet too big", 3: "Time exceeded", 128: "Echo request", 129: "Echo reply", 133: "Router solicitation", 134: "Router advertisement", 135: "Neighbor solicitation", 136: "Neighbor advertisement"}  # fmt: skip
IP_NAMES = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 51: "AH", 58: "ICMPv6", 88: "EIGRP", 89: "OSPF", 103: "PIM", 112: "VRRP", 132: "SCTP"}  # fmt: skip
SERVICES = {22: "SSH", 23: "Telnet", 25: "SMTP", 49: "TACACS+", 53: "DNS", 67: "DHCP", 68: "DHCP", 69: "TFTP", 80: "HTTP", 88: "Kerberos", 123: "NTP", 137: "NetBIOS", 161: "SNMP", 162: "SNMP trap", 179: "BGP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 514: "Syslog", 546: "DHCPv6", 547: "DHCPv6", 636: "LDAPS", 1812: "RADIUS", 1813: "RADIUS", 1985: "HSRP", 2055: "NetFlow", 3389: "RDP", 4789: "VXLAN", 5060: "SIP", 5353: "mDNS", 5355: "LLMNR", 6343: "sFlow"}  # fmt: skip
FLAGS = ((0x02, "SYN"), (0x10, "ACK"), (0x01, "FIN"), (0x04, "RST"), (0x08, "PSH"))


def decode(frame):
    """Who talks to whom in an Ethernet frame, as far as it was kept.

    Never fails: what cannot be read stays out."""
    seen: dict = {
        "macs": (),
        "vlan": None,
        "src": "",
        "dst": "",
        "ip": None,
        "ports": (),
        "protocol": "Ethernet",
        "info": "",
    }
    if len(frame) < 14:
        return seen
    seen["macs"] = (mac(frame[6:12]), mac(frame[:6]))
    seen["src"], seen["dst"] = seen["macs"]
    with contextlib.suppress(struct.error, IndexError, ValueError):
        _network(frame, seen)
    return seen


def _network(frame, seen):
    at = 12
    (kind,) = struct.unpack_from("!H", frame, at)
    while kind in (0x8100, 0x88A8):
        tag, kind = struct.unpack_from("!HH", frame, at + 2)
        if seen["vlan"] is None:
            seen["vlan"] = tag & 0xFFF
        at += 4
    at += 2
    if kind == 0x0806:
        seen["protocol"] = "ARP"
        operation = struct.unpack_from("!H", frame, at + 6)[0]
        sender, target = frame[at + 14 : at + 18], frame[at + 24 : at + 28]
        if len(target) < 4:
            return
        sender, target = socket.inet_ntoa(sender), socket.inet_ntoa(target)
        seen["src"], seen["dst"] = sender, target
        seen["info"] = (
            f"Who has {target}?"
            if operation == 1
            else f"{sender} is at {mac(frame[at + 8 : at + 14])}"
        )
    elif kind == 0x0800:
        size = (frame[at] & 15) * 4
        if len(frame) < at + 20 or size < 20:
            return
        seen["src"] = socket.inet_ntoa(frame[at + 12 : at + 16])
        seen["dst"] = socket.inet_ntoa(frame[at + 16 : at + 20])
        fragment = struct.unpack_from("!H", frame, at + 6)[0] & 0x1FFF
        _transport(frame, at + size, frame[at + 9], seen, fragment)
    elif kind == 0x86DD:
        if len(frame) < at + 40:
            return
        seen["src"] = str(ipaddress.IPv6Address(frame[at + 8 : at + 24]))
        seen["dst"] = str(ipaddress.IPv6Address(frame[at + 24 : at + 40]))
        following, at = frame[at + 6], at + 40
        fragment = 0
        while following in (0, 43, 44, 60):  # extension headers
            if following == 44:
                fragment = struct.unpack_from("!H", frame, at + 2)[0] >> 3
                length = 8
            else:
                length = (frame[at + 1] + 1) * 8
            following, at = frame[at], at + length
        _transport(frame, at, following, seen, fragment)
    elif kind == 0x88CC:
        seen["protocol"] = "LLDP"
    elif kind == 0x888E:
        seen["protocol"] = "802.1X"
    elif kind == 0x8809:
        seen["protocol"] = "LACP"
    elif kind < 0x0600:
        if frame[at] == 0x42:
            seen["protocol"] = "STP"
        elif frame[at : at + 2] == b"\xaa\xaa":
            code = struct.unpack_from("!H", frame, at + 6)[0]
            seen["protocol"] = {0x2000: "CDP", 0x010B: "STP"}.get(code, "LLC")
        else:
            seen["protocol"] = "LLC"
    else:
        seen["info"] = f"Type 0x{kind:04x}"


def _transport(frame, at, number, seen, fragment):
    seen["ip"] = number
    seen["protocol"] = IP_NAMES.get(number, f"IP {number}")
    if fragment:
        seen["info"] = "Fragment"
        return
    if number in (6, 17):
        ports = struct.unpack_from("!HH", frame, at)
        seen["ports"] = ports
        name = SERVICES.get(ports[1]) or SERVICES.get(ports[0])
        if name:
            seen["protocol"] = name
        seen["info"] = f"{IP_NAMES[number]} {ports[0]} to {ports[1]}"
        if number == 6 and len(frame) > at + 13:
            flags = [word for bit, word in FLAGS if frame[at + 13] & bit]
            seen["info"] += f" [{', '.join(flags)}]" if flags else ""
    elif number == 1:
        seen["info"] = ICMP.get(frame[at], f"Type {frame[at]}")
    elif number == 58:
        seen["info"] = ICMP6.get(frame[at], f"Type {frame[at]}")


def wanted(frame, job):
    """Whether a packet passes the filter."""
    protocol, host, port = job["protocol"], job["host"], job["port"]
    if protocol == "any" and not host and not port:
        return True
    seen = decode(frame)
    if protocol == "arp" and seen["protocol"] != "ARP":
        return False
    if (
        protocol in ("tcp", "udp", "icmp")
        and seen["ip"]
        not in {
            "tcp": (6,),
            "udp": (17,),
            "icmp": (1, 58),
        }[protocol]
    ):
        return False
    if port and port not in seen["ports"]:
        return False
    return not host or host in (seen["src"], seen["dst"], *seen["macs"])


# ------------------------------------------------------------------ pcap files


def pcap(packets, length):
    """A pcap file of (time in microseconds, original size, frame) packets."""
    parts = [HEADER.pack(MAGIC, 2, 4, 0, 0, length, ETHERNET)]
    for stamp, size, frame in packets:
        head = RECORD.pack(*divmod(stamp, 1_000_000), len(frame), size)
        parts += (head, frame)
    return b"".join(parts)


def read_pcap(data):
    """The packets of a file pcap() made. ValueError for anything else."""
    if len(data) < HEADER.size:
        raise ValueError("header")
    magic, *_, kind = HEADER.unpack_from(data)
    if magic != MAGIC or kind != ETHERNET:
        raise ValueError("header")
    packets: list[tuple[int, int, bytes]] = []
    at = HEADER.size
    while at < len(data):
        if at + RECORD.size > len(data):
            raise ValueError("record")
        seconds, micro, kept, size = RECORD.unpack_from(data, at)
        at += RECORD.size
        if (
            kept > WHOLE
            or kept > size
            or micro >= 1_000_000
            or at + kept > len(data)
            or len(packets) >= PACKETS[1]
        ):
            raise ValueError("record")
        packets.append((seconds * 1_000_000 + micro, size, data[at : at + kept]))
        at += kept
    return packets


# ------------------------------------------------------------------ network cards


def cards():
    """The Ethernet interfaces of this Linux host, physical ones first."""
    found = []
    for _, name in socket.if_nameindex():
        place = f"/sys/class/net/{name}/"
        if name.startswith("veth") or not IFACE.fullmatch(name):
            continue  # one end of a container's own cable
        try:
            with open(place + "type", encoding="ascii") as kind:
                if kind.read().strip() != "1":
                    continue
            with open(place + "operstate", encoding="ascii") as state:
                up = state.read().strip() in ("up", "unknown")
        except OSError:
            continue
        physical = os.path.exists(place + "device")
        if not physical and not up:
            continue  # an unused bridge or helper interface
        found.append(
            {
                "name": name,
                "address": _address(name),
                "up": up,
                "physical": physical,
            }
        )
    return sorted(found, key=lambda c: (not c["physical"], not c["up"], c["name"]))[:32]


def _address(name):
    import fcntl

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            request = struct.pack("256s", name.encode())
            answer = fcntl.ioctl(s, 0x8915, request)  # type: ignore[attr-defined]
        except OSError:
            return None
    return socket.inet_ntoa(answer[20:24])


def _open():
    try:
        # Protocol 0: nothing arrives until the socket is bound to one interface.
        return socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
    except PermissionError:
        raise Problem("permission") from None
    except (AttributeError, OSError):
        raise Problem("system") from None


# linux/if_packet.h
SOL_PACKET, ADD_MEMBERSHIP, STATISTICS, AUXDATA, PROMISCUOUS = 263, 1, 6, 8, 1
AUX = struct.Struct("=IIIHHHH")
VLAN_VALID, TPID_VALID = 0x10, 0x40


def _tagged(frame, extra):
    """The frame with the VLAN tag the kernel took off, as it was on the wire."""
    for level, kind, data in extra:
        if (level, kind) == (SOL_PACKET, AUXDATA) and len(data) >= AUX.size:
            status, _, _, _, _, tag, protocol = AUX.unpack_from(data)
            if status & VLAN_VALID:
                protocol = protocol if status & TPID_VALID else 0x8100
                return frame[:12] + struct.pack("!HH", protocol, tag) + frame[12:]
    return frame


def record(interface, job, stop=None):
    """Capture on one interface of this host: (packets, details)."""
    if not IFACE.fullmatch(str(interface)):
        raise Problem("interface")
    packets: list[tuple[int, int, bytes]] = []
    kept, why = 0, "time"
    with _open() as s:
        with contextlib.suppress(OSError):
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
        try:
            number = socket.if_nametoindex(interface)
            s.setsockopt(SOL_PACKET, AUXDATA, 1)
            # Promiscuous, so a card on a mirror port sees traffic that is not its own.
            # The kernel turns it off again when the socket closes.
            s.setsockopt(
                SOL_PACKET,
                ADD_MEMBERSHIP,
                struct.pack("iHH8s", number, PROMISCUOUS, 0, b""),
            )
            s.bind((interface, 3))  # ETH_P_ALL
        except OSError:
            raise Problem("interface") from None
        end = time.monotonic() + job["seconds"]
        while (left := end - time.monotonic()) > 0:
            if stop is not None and stop.is_set():
                break
            s.settimeout(min(left, 0.5))
            try:
                frame, extra, _, _ = s.recvmsg(WHOLE + 1, socket.CMSG_SPACE(AUX.size))
            except TimeoutError:
                continue
            except OSError:  # the interface went down or away
                why = "interface"
                break
            stamp = time.time_ns() // 1000
            frame = _tagged(frame, extra)
            if not wanted(frame, job):
                continue
            cut = frame[: job["length"]]
            if kept + len(cut) + RECORD.size > TOTAL:
                why = "size"
                break
            kept += len(cut) + RECORD.size
            packets.append((stamp, len(frame), cut))
            if len(packets) >= job["packets"]:
                why = "packets"
                break
        dropped = 0
        with contextlib.suppress(OSError):
            dropped = struct.unpack("II", s.getsockopt(SOL_PACKET, STATISTICS, 8))[1]
    return packets, {"stopped": why, "dropped": dropped}


# ------------------------------------------------------------------ capture helper


def _receive(s, count):
    data = bytearray()
    while len(data) < count:
        block = s.recv(min(65536, count - len(data)))
        if not block:
            raise ConnectionError()
        data += block
    return bytes(data)


def _ask(request, timeout, path=None):
    """One request to the capture helper: (its answer, the capture file)."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect(path or os.getenv("CONNECTOR_CAPTURE_SOCKET", SOCKET))
        s.sendall(json.dumps(request).encode() + b"\n")
        head, size = struct.unpack("!II", _receive(s, 8))
        if head > 65536 or size > TOTAL + HEADER.size:
            raise ValueError("size")
        return json.loads(_receive(s, head)), _receive(s, size)


def _answer(s, busy, path=None):
    """Serve one request in the helper. It takes nothing but settings() fields."""
    pid_uid_gid = s.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
    if struct.unpack("3i", pid_uid_gid)[1] not in CLIENTS:
        return
    s.settimeout(5)
    line = b""
    while not line.endswith(b"\n"):
        block = s.recv(4096)
        if not block or len(line) > 4096:
            return
        line += block
    body = b""
    try:
        request = json.loads(line)
        if request.get("op") == "list":
            answer = {"interfaces": cards()}
        elif request.get("op") == "capture":
            job = settings(request)
            if not busy.acquire(blocking=False):
                raise Problem("running")
            try:
                packets, answer = record(request.get("interface"), job)
            finally:
                busy.release()
            body = pcap(packets, job["length"])
        else:
            raise Problem("failed")
    except Problem as problem:
        answer = {"code": problem.code}
    except (ValueError, TypeError, AttributeError):
        answer = {"code": "failed"}
    head = json.dumps(answer).encode()
    s.settimeout(30)
    s.sendall(struct.pack("!II", len(head), len(body)) + head + body)


def helper(path=SOCKET, ready=None):
    """Serve captures to the connector on this host until stopped."""
    with contextlib.suppress(FileNotFoundError):
        os.unlink(path)
    busy = threading.Lock()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        server.bind(path)
        # Any user may connect; _answer reads who it is from the kernel.
        os.chmod(path, 0o666)
        server.listen(4)
        if ready is not None:
            ready.set()

        def one(s):
            with s, contextlib.suppress(OSError):
                _answer(s, busy)

        while True:
            s, _ = server.accept()
            threading.Thread(target=one, args=(s,), daemon=True).start()


def sources():
    """What this host can capture on, for the console."""
    if sys.platform == "win32":
        return {"ready": False, "reason": "windows", "interfaces": []}
    if not sys.platform.startswith("linux"):
        return {"ready": False, "reason": "system", "interfaces": []}
    try:
        answer, _ = _ask({"op": "list"}, 3)
        return {"ready": True, "reason": None, "interfaces": answer["interfaces"]}
    except (OSError, ValueError, KeyError, ConnectionError):
        pass
    try:
        _open().close()
        return {"ready": True, "reason": None, "interfaces": cards()}
    except Problem as problem:
        return {"ready": False, "reason": problem.code, "interfaces": []}


def capture_card(interface, job, stop=None):
    """Capture on this host, through the helper when it runs: (file, details)."""
    if sys.platform == "win32":
        raise Problem("windows")
    try:
        answer, body = _ask(
            {"op": "capture", "interface": interface, **job}, job["seconds"] + 20
        )
    except (FileNotFoundError, ConnectionRefusedError, PermissionError):
        packets, details = record(interface, job, stop)
        return pcap(packets, job["length"]), details
    except (OSError, ValueError):
        raise Problem("failed") from None
    if "code" in answer:
        raise Problem(answer["code"])
    return body, answer


# ------------------------------------------------------------------ switch ports

PROMPT = re.compile(r"[\w.:/-]+[#>] ?")
REFUSED = re.compile(
    r"(?im)^\s*%?\s*(?:invalid|incomplete|ambiguous|unable|error|cannot|failed)\b"
)
DENIED = re.compile(r"(?i)authorization failed|permission denied|not authorized")
# "Status : Active" in "show monitor capture". Inactive ones may stay.
ACTIVE = re.compile(r"(?im)^\s*status\s*:\s*active\b")
HEX = re.compile(
    r"^([0-9a-fA-F]{4,8})\s\s((?:[0-9a-fA-F]{2} {1,2}){0,15}[0-9a-fA-F]{2})(?:\s{2,}|\s*$)"
)
BRIEF = re.compile(r"^\s*(\d+)\s+(\d+\.\d+)\s")
SIZE = re.compile(r"\s(?:->|→)\s+\S+\s+\S+\s+(\d+)\b")
ANSWER = 24 * 1024 * 1024


class Shell:
    """EXEC commands in one interactive session, as some releases allow one channel."""

    def __init__(self, proc):
        self.proc = proc

    async def read(self, timeout=20):
        """Everything up to the next prompt. The timeout is for silence."""
        parts, size, tail = [], 0, ""
        while True:
            block = await asyncio.wait_for(self.proc.stdout.read(65536), timeout)
            size += len(block)
            if not block or size > ANSWER:
                raise ConnectionError()
            parts.append(block)
            tail = (tail + block)[-300:]
            if PROMPT.fullmatch(tail.replace("\r", "").rpartition("\n")[2]):
                return "".join(parts).replace("\r", "")

    async def run(self, command, timeout=20):
        self.proc.stdin.write(command + "\n")
        text = await self.read(timeout)
        if DENIED.search(text):
            raise Problem("refused")
        # Without the echoed command, which holds the capture's name.
        return text.partition("\n")[2]


def dumped(text):
    """The frames in "show monitor capture NAME buffer dump"."""
    frames: list[bytearray] = []
    for line in text.splitlines():
        found = HEX.match(line)
        if not found:
            continue
        offset, data = int(found[1], 16), bytes.fromhex(found[2])
        if offset == 0:
            frames.append(bytearray(data))
        elif frames and offset == len(frames[-1]):
            frames[-1] += data
        else:
            # A line is missing: the packet would be wrong from here on.
            raise Problem("unread")
    return [bytes(f) for f in frames]


def listed(text):
    """{number: (seconds since the first packet, original size)} from "buffer brief"."""
    rows = {}
    for line in text.splitlines():
        if found := BRIEF.match(line):
            size = SIZE.search(line)
            rows[int(found[1])] = (float(found[2]), int(size[1]) if size else 0)
    return rows


async def _on_switch(shell, port, job, details):
    """The fixed commands of one capture. Returns the packets, fills in details."""
    if not (await shell.read()).rstrip().endswith("#"):
        raise Problem("refused")
    await shell.run("terminal length 0")
    await shell.run("terminal width 0")
    before = await shell.run("show monitor capture")
    if REFUSED.search(before):
        raise Problem("release")
    if ACTIVE.search(before):
        # Only one can run at a time, and it may be someone else's.
        raise Problem("busy")
    if NAME in before:
        await shell.run(f"no monitor capture {NAME}")
    inline = {"tcp": "ipv4 protocol tcp any any", "udp": "ipv4 protocol udp any any"}
    match = inline.get(job["protocol"], "any")
    own = bool(job["host"] or job["port"] or job["protocol"] in ("icmp", "arp"))
    limit = SWITCH_PACKETS if own else min(job["packets"], SWITCH_PACKETS)
    length = min(job["length"], SWITCH_WHOLE)
    try:
        for line in (
            f"monitor capture {NAME} interface {port} both",
            f"monitor capture {NAME} match {match}",
            f"monitor capture {NAME} buffer size 10",
            (
                f"monitor capture {NAME} limit duration {job['seconds']}"
                f" packet-length {length} packets {limit}"
            ),
        ):
            if REFUSED.search(await shell.run(line)):
                raise Problem("rejected")
        started = time.time()
        if REFUSED.search(await shell.run(f"monitor capture {NAME} start")):
            raise Problem("rejected")
        end = time.monotonic() + job["seconds"]
        while (left := end - time.monotonic()) > 0:
            await asyncio.sleep(min(left, 3))
            if not ACTIVE.search(await shell.run(f"show monitor capture {NAME}")):
                break
        # Harmless when the limit already stopped it.
        await shell.run(f"monitor capture {NAME} stop")
        rows = listed(await shell.run(f"show monitor capture {NAME} buffer brief", 60))
        frames = dumped(await shell.run(f"show monitor capture {NAME} buffer dump", 60))
        if len(frames) != len(rows):
            # Times and sizes cannot be matched to packets for certain.
            if rows and not frames:
                raise Problem("unread")
            rows = {}
            details["untimed"] = bool(frames)
        if len(frames) >= limit:
            details["stopped"] = "packets"
    finally:
        details["left"] = await _tidy(shell)
    packets, kept = [], 0
    for number, frame in enumerate(frames, 1):
        after, size = rows.get(number, (0.0, 0))
        if not wanted(frame, job):
            continue
        frame = frame[: job["length"]]
        if kept + len(frame) + RECORD.size > TOTAL:
            details["stopped"] = "size"
            break
        kept += len(frame) + RECORD.size
        packets.append(
            (int((started + after) * 1_000_000), max(size, len(frame)), frame)
        )
        if len(packets) >= job["packets"]:
            details["stopped"] = "packets"
            break
    if own:
        details["seen"] = len(frames)
    return packets


async def _tidy(shell):
    """Remove the capture point. True when the switch still has it."""
    try:
        await shell.run(f"monitor capture {NAME} stop")
        await shell.run(f"no monitor capture {NAME}")
        return NAME in await shell.run("show monitor capture")
    except Exception:  # noqa: BLE001 - reported as still there
        return True


async def capture_port(address, account, host_key, port, job):
    """Capture on a Catalyst port: (file, details)."""
    import asyncssh

    import drivers

    if not PORT.fullmatch(str(port)):
        raise Problem("interface")
    if not drivers.permitted(address):
        raise Problem("outside")
    details: dict = {"stopped": "time", "dropped": 0}
    trusted = drivers.ssh_trust(host_key)
    if trusted is None:
        raise Problem("ssh_key")
    try:
        async with (
            drivers.ssh_connect(
                address,
                port=22,
                username=account[0],
                password=account[1],
                known_hosts=trusted,
                config=None,
                agent_path=None,
                client_keys=None,
                preferred_auth="password,keyboard-interactive",
                connect_timeout=8,
                login_timeout=15,
                keepalive_interval=15,
            ) as session,
            session.create_process(
                term_type="vt100",
                term_size=(250, 48),
                encoding="utf-8",
                errors="replace",
            ) as proc,
        ):
            packets = await _on_switch(Shell(proc), port, job, details)
    except asyncssh.PermissionDenied:
        raise Problem("login") from None
    except asyncssh.HostKeyNotVerifiable:
        raise Problem("ssh_key") from None
    except (Problem, asyncssh.Error, OSError) as exc:
        kind = Left if details.get("left") else Problem
        raise kind(exc.code if isinstance(exc, Problem) else "unreachable") from None
    return pcap(packets, job["length"]), details


# ------------------------------------------------------------------ one capture

# Longest capture, plus sign-in, reading a full buffer as text and tidying up.
TIMEOUT = SECONDS[1] + 150


async def run_capture(job):
    """Run the capture the server asked for. Returns a report and never raises."""
    stop = threading.Event()
    try:
        checked = settings(job)
        if job.get("source") == "switch":
            work = capture_port(
                job["address"],
                [job["username"], job["password"]],
                job.get("host_key"),
                job["interface"],
                checked,
            )
        else:
            work = asyncio.to_thread(capture_card, job["interface"], checked, stop)
        async with asyncio.timeout(TIMEOUT):
            body, details = await work
    except Problem as problem:
        left = {"left": True} if isinstance(problem, Left) else {}
        return {"code": problem.code, **left}
    except Exception:  # noqa: BLE001 - never send device or exception text to the hub
        return {"code": "failed"}
    finally:
        stop.set()
    packed = await asyncio.to_thread(zlib.compress, body)
    return {"code": "done", "file": base64.b64encode(packed).decode(), **details}


def unpack(text):
    """The capture file in a report. ValueError when it is not one or too large."""
    try:
        reader = zlib.decompressobj()
        body = reader.decompress(
            base64.b64decode(text, validate=True), TOTAL + HEADER.size + 1
        )
    except (binascii.Error, zlib.error, TypeError):
        raise ValueError("file") from None
    if len(body) > TOTAL + HEADER.size or not reader.eof:
        raise ValueError("size")
    return body


if __name__ == "__main__":
    if sys.argv[1:] != ["helper"]:
        sys.exit("Usage: python packet_probe.py helper")
    helper()
