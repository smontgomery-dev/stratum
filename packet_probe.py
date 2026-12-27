"""Capture packets for a short time, on this host's network card or on a switch port,
and read the decrypted copy of traffic a firewall sends to a card (Observer below).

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
import collections
import contextlib
import ctypes
import hashlib
import ipaddress
import json
import os
import re
import select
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


# When a packet of a mirror last came to a card, by the number of the card. The reader
# of all cards (ALL) writes it, and cards() of the same process tells it.
COPIED: dict[int, float] = {}


def _fact(place, name):
    """One line the system keeps about a card, or ""."""
    try:
        with open(place + name, encoding="ascii") as fact:
            return fact.read(100).strip()
    except (OSError, ValueError):  # it has none while the cable is out
        return ""


def cards():
    """The Ethernet interfaces of this Linux host, physical ones first."""
    found = []
    for number, name in socket.if_nameindex():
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
                # In Mb/s. Virtual cards and those without a cable have none.
                "speed": int(rate)
                if (rate := _fact(place, "speed")).isdecimal()
                else None,
                "mac": _fact(place, "address").lower() or None,
                # Seconds since a copy of other computers' traffic arrived here.
                "copy": max(0, round(time.monotonic() - COPIED[number]))
                if number in COPIED
                else None,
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


def _listen(interface):
    """An open packet socket on one interface of this host."""
    if not IFACE.fullmatch(str(interface)):
        raise Problem("interface")
    s = _open()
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
        s.close()
        raise Problem("interface") from None
    return s


ALL = "*"  # in place of a card's name: whatever a mirror sends to this computer


def _wide():
    """(cards a mirror may use, those of them without an address of this computer)."""
    found = [c for c in cards() if c["up"]]
    # In some containers no card is a physical one.
    used = [c for c in found if c["physical"]] or found
    number = {c["name"]: socket.if_nametoindex(c["name"]) for c in used}
    return tuple(number.values()), tuple(number[c["name"]] for c in used if not c["address"])  # fmt: skip


def _only_mirrored(used, spare, calls=False):
    """A filter that the system runs before a packet costs this program anything.
    calls: only what may be a call goes through, and only the start of each packet.

    A card without an address carries nothing but the mirror. On the others it leaves
    out this computer's own traffic. What stays there: packets for somebody else, TCP
    sent to everybody (a FortiGate's decrypted copy), and mirrors that arrive packed
    for this computer (ERSPAN and GRE, VXLAN, Geneve)."""
    # (code, value, where to go when it is so, and when not). Names are resolved below.
    LOAD, BYTE, HALF, IS, TAKE = 0x20, 0x30, 0x28, 0x15, 0x06
    ANCILLARY = 0xFFFFF000  # SKF_AD_OFF
    program: list = [(LOAD, ANCILLARY + 4, None, None), (IS, 4, "drop", None)]
    program.append((LOAD, ANCILLARY + 8, None, None))  # the card
    program += [(IS, n, "take", None) for n in spare]
    program += [(IS, n, "own", None) for n in used if n not in spare]
    program += [(IS, 0, "drop", "drop"), "own"]
    program += [
        (LOAD, ANCILLARY + 4, None, None),
        (IS, 3, "take", None),  # for somebody else
        (0x02, 0, None, None),  # kept: whom it is for
        (HALF, 12, None, None),
        (IS, 0x0800, None, "drop"),
        (BYTE, 23, None, None),
        (IS, 47, "take", None),
        (IS, 6, "tcp", None),
        (IS, 17, None, "drop"),
        (0xB1, 14, None, None),  # the length of the IP header
        (0x48, 16, None, None),  # the port it goes to
        (IS, 4789, "take", None),
        (IS, 6081, "take", "drop"),
        "tcp",
        (0x60, 0, None, None),
        (IS, 1, "take", "drop"),  # to everybody
        "take",
    ]
    if calls:
        program += [
            (HALF, 12, None, None),
            (IS, 0x0800, "four", None),
            (IS, 0x86DD, None, "tagged"),
            (BYTE, 20, None, None),
            (IS, 17, "start", "drop"),
            "four",
            (BYTE, 23, None, None),
            (IS, 17, "start", None),
            (IS, 47, "start", "drop"),
            "tagged",
            (IS, 0x8100, "start", None),
            (IS, 0x88A8, "start", "drop"),
            "start",
        ]
    program += [
        (TAKE, CALL_BYTES if calls else 0x40000, None, None),
        "drop",
        (TAKE, 0, None, None),
    ]
    return _assembled(program)


def _assembled(program):
    """A socket filter from (code, value, where to go when it is so, and when not)
    lines and the names of places between them."""
    places, code = {}, []
    for line in program:
        if isinstance(line, str):
            places[line] = len(code)
        else:
            code.append(line)
    jump = lambda at, name: 0 if name is None else places[name] - at - 1
    return b"".join(
        struct.pack("=HBBI", kind, jump(at, yes), jump(at, no), value)
        for at, (kind, value, yes, no) in enumerate(code)
    )


class Wide:
    """Keeps an open packet socket on every card that a mirror may use."""

    ATTACH_FILTER = 26

    def __init__(self, s, calls=False):
        self.s, self.calls, self.known = s, calls, None
        self.look()

    def look(self):
        """Again now and then: a card can be added, or get an address."""
        try:
            found = _wide()
        except OSError:  # a card went away in between
            return
        if found == self.known:
            return
        code = _only_mirrored(*found, self.calls)
        held = ctypes.create_string_buffer(code, len(code))
        self.s.setsockopt(
            socket.SOL_SOCKET,
            self.ATTACH_FILTER,
            struct.pack("@HP", len(code) // 8, ctypes.addressof(held)),
        )
        for number in set(found[0]) - set(self.known[0] if self.known else ()):
            with contextlib.suppress(OSError):
                self.s.setsockopt(
                    SOL_PACKET,
                    ADD_MEMBERSHIP,
                    struct.pack("iHH8s", number, PROMISCUOUS, 0, b""),
                )
        self.known = found


def _listen_wide(calls=False):
    s = _open()
    with contextlib.suppress(OSError):
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
    try:
        s.setsockopt(SOL_PACKET, AUXDATA, 1)
        wide = Wide(s, calls)  # before the socket takes anything
        # Every card. socket.bind() needs the name of one.
        place = struct.pack("=H2siHBB8s", socket.AF_PACKET, b"\0\3", 0, 0, 0, 0, b"")
        if ctypes.CDLL(None).bind(s.fileno(), place, len(place)):
            raise OSError("bind")
    except OSError:
        s.close()
        raise Problem("interface") from None
    return s, wide


# ------------------------------------------------------------------ the local network
# What everybody on a network hears anyway: ARP, DHCP, and how switches announce
# themselves. lan_watch.py in the connector reads it. This part only opens the sockets,
# because it runs from the image where the capture service has the right to do so, and a
# connector update does not replace it. It can send two questions and nothing else.

LAN_KEEP = 700  # bytes of a frame: a DHCP answer or an LLDP announcement fits
LAN_BATCH = 500  # frames in one report; more in one second are counted, not sent
LAN_ASKS = 300  # questions a minute, for all cards together
# Cards of containers, virtual machines and tunnels: not the site's network.
INNER = re.compile(r"(?:docker|br-|virbr|veth|tap|tun|vnet|cni|flannel|cali|podman|tailscale|wg|zt|lxc|lxd|incus)")  # fmt: skip


def _lan_filter():
    LOAD, BYTE, HALF, IS, OVER, TAKE = 0x20, 0x30, 0x28, 0x15, 0x35, 0x06
    return _assembled(
        [
            (HALF, 12, None, None),
            (IS, 0x0806, "take", None),  # ARP
            (IS, 0x88CC, "take", None),  # LLDP
            (IS, 0x0800, "ip", None),
            (OVER, 0x0600, "drop", None),
            (LOAD, 0, None, None),  # spanning tree and CDP carry a length there
            (IS, 0x0180C200, "take", None),
            (IS, 0x01000CCC, "take", "drop"),
            "ip",
            (BYTE, 23, None, None),
            (IS, 17, None, "drop"),
            (0x28, 20, None, None),
            (0x45, 0x1FFF, "drop", None),  # a later fragment has no ports
            (0xB1, 14, None, None),
            (0x48, 16, None, None),
            (IS, 67, "take", None),
            (IS, 68, "take", "drop"),
            "take",
            (TAKE, LAN_KEEP, None, None),
            "drop",
            (TAKE, 0, None, None),
        ]
    )


def _mask(name):
    import fcntl

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            request = struct.pack("256s", name.encode())
            answer = fcntl.ioctl(s, 0x891B, request)  # type: ignore[attr-defined]
        except OSError:
            return None
    return socket.inet_ntoa(answer[20:24])


def _tagged_cards():
    """{"eth0.20": (20, "eth0")}: cards of this host that are one VLAN of another."""
    found = {}
    with (
        contextlib.suppress(OSError),
        open("/proc/net/vlan/config", encoding="ascii") as f,
    ):
        for line in f:
            parts = [x.strip() for x in line.split("|")]
            if len(parts) == 3 and parts[1].isdigit():
                found[parts[0]] = (int(parts[1]), parts[2])
    return found


def lan_cards():
    """The cards on the site's network: [{"name", "mac", "places"}]. A place is an
    address of this host there: [VLAN tag or None, address, mask]."""
    vlans, found, inner = _tagged_cards(), {}, []
    for card in cards():
        name = card["name"]
        base = f"/sys/class/net/{name}/"
        if not card["up"] or INNER.match(name):
            continue
        place = [None, card["address"], _mask(name)] if card["address"] else None
        if name in vlans:
            inner.append((*vlans[name], place))
            continue
        if os.path.exists(base + "master"):
            continue  # part of a bond or bridge, which is listed itself
        try:
            with open(base + "address", encoding="ascii") as f:
                own = f.read().strip()
        except OSError:
            continue
        found[name] = {"name": name, "mac": own, "places": [place] if place else []}
    for tag, parent, place in inner:
        if parent in found and place:
            found[parent]["places"].append([tag, *place[1:]])
    return list(found.values())[:8]


def lan_question(card, ask):
    """The frame for one question: who gives out addresses here, or who has this one.
    ValueError for anything else."""
    own = bytes.fromhex(card["mac"].replace(":", ""))
    tag = ask.get("vlan")
    if tag is not None:
        _within(tag, (1, 4094))
    if ask.get("ask") == "dhcp":
        # An offer is never accepted, so no lease comes of it. Answers go to everybody.
        body = struct.pack("!BBBB4sHH16s16s192x4s", 1, 1, 6, 0, os.urandom(4), 0, 0x8000, b"", own, b"\x63\x82\x53\x63")  # fmt: skip
        body += b"\x35\x01\x01" + b"\x37\x04\x01\x03\x06\x0f" + b"\xff"
        udp = struct.pack("!HHHH", 68, 67, 8 + len(body), 0) + body
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, bytes(4), b"\xff" * 4)  # fmt: skip
        total = sum(struct.unpack("!10H", ip))
        total = (total & 0xFFFF) + (total >> 16)
        total = (total & 0xFFFF) + (total >> 16)
        kind, data = 0x0800, ip[:10] + struct.pack("!H", ~total & 0xFFFF) + ip[12:] + udp  # fmt: skip
    elif ask.get("ask") == "arp":
        target = ipaddress.IPv4Address(ask.get("ip"))
        # From this host's address where it has one there, else from nobody (RFC 5227),
        # which changes no table on the network.
        sender = next(
            (
                p[1]
                for p in card["places"]
                if p[0] == tag
                and p[2]
                and target in ipaddress.ip_network(f"{p[1]}/{p[2]}", strict=False)
            ),
            "0.0.0.0",
        )
        kind = 0x0806
        data = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1, own, socket.inet_aton(sender), bytes(6), target.packed)  # fmt: skip
    else:
        raise ValueError("ask")
    head = b"\xff" * 6 + own
    if tag is not None:
        head += struct.pack("!HH", 0x8100, tag)
    return (head + struct.pack("!H", kind) + data).ljust(60, b"\0")


def _lan_socket(name):
    s = _open()
    try:
        code = _lan_filter()
        held = ctypes.create_string_buffer(code, len(code))
        s.setsockopt(
            socket.SOL_SOCKET,
            Wide.ATTACH_FILTER,
            struct.pack("@HP", len(code) // 8, ctypes.addressof(held)),
        )
        s.setsockopt(SOL_PACKET, AUXDATA, 1)
        number = socket.if_nametoindex(name)
        # Promiscuous: other VLANs and the switches' own announcements arrive too.
        s.setsockopt(
            SOL_PACKET,
            ADD_MEMBERSHIP,
            struct.pack("iHH8s", number, PROMISCUOUS, 0, b""),
        )
        s.bind((name, 3))
        s.setblocking(False)
    except OSError:
        s.close()
        raise Problem("interface") from None
    return s


def lan(emit, asked, stop):
    """Report what is heard on the site's network, about once a second, until told to
    stop. emit() takes {"cards", "frames": [[card, VLAN tag, hex]], "lost"}. asked()
    returns the questions to send now: {"ask", "card", "vlan", "ip"}."""
    found, open_, looked = [], {}, 0.0
    sent: collections.deque = collections.deque()
    try:
        while not stop.is_set():
            tick = time.monotonic()
            if not looked or tick - looked >= 60:
                looked, found = tick, lan_cards()
                names = {c["name"] for c in found}
                for name in set(open_) - names:
                    open_.pop(name).close()
                for name in names - set(open_):
                    open_[name] = _lan_socket(name)
                if not open_:
                    raise Problem("interface")
            frames, lost, end = [], 0, tick + 1
            while (left := end - time.monotonic()) > 0:
                ready, _, _ = select.select(list(open_.values()), [], [], left)
                for name, s in list(open_.items()):
                    if s not in ready:
                        continue
                    try:
                        frame, extra, _, place = s.recvmsg(LAN_KEEP, 256)
                    except BlockingIOError:
                        continue
                    except OSError:  # the card went away: look again
                        open_.pop(name).close()
                        looked = 0.0
                        continue
                    if place[2] == 4 or len(frame) < 14:  # sent by this computer
                        continue
                    if len(frames) >= LAN_BATCH:
                        lost += 1
                        continue
                    whole, tag = _tagged(frame, extra), None
                    if whole is not frame:
                        tag = struct.unpack_from("!H", whole, 14)[0] & 0xFFF or None
                    frames.append([name, tag, frame.hex()])
            emit({"cards": found, "frames": frames, "lost": lost})
            by_name = {c["name"]: c for c in found}
            for ask in asked():
                tick = time.monotonic()
                while sent and sent[0] < tick - 60:
                    sent.popleft()
                card = by_name.get(ask.get("card"))
                if card is None or card["name"] not in open_ or len(sent) >= LAN_ASKS:
                    continue
                with contextlib.suppress(OSError, ValueError, TypeError):
                    open_[card["name"]].send(lan_question(card, ask))
                    sent.append(tick)
    finally:
        for s in open_.values():
            s.close()


def _lan_served(s, hearing):
    """lan() for the connector on the other end of the helper's socket."""
    if not hearing.acquire(blocking=False):
        raise Problem("running")
    try:
        _open().close()
        s.sendall(struct.pack("!II", 2, 0) + b"{}")
        waiting = bytearray()

        def asked():
            s.setblocking(False)
            try:
                while block := s.recv(65536):
                    waiting.extend(block)
                    if len(waiting) > 1024 * 1024:
                        raise OSError("too much")
            except BlockingIOError:
                pass
            finally:
                s.settimeout(30)
            *lines, rest = bytes(waiting).split(b"\n")
            waiting[:] = rest
            out = []
            for line in lines:
                with contextlib.suppress(ValueError):
                    if isinstance(ask := json.loads(line), dict):
                        out.append(ask)
            return out

        try:
            lan(_framed(s.sendall), asked, threading.Event())
        except Problem as problem:
            _framed(s.sendall)({"code": problem.code})
    finally:
        hearing.release()


def record(interface, job, stop=None):
    """Capture on one interface of this host: (packets, details)."""
    packets: list[tuple[int, int, bytes]] = []
    kept, why = 0, "time"
    with _listen(interface) as s:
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


# ------------------------------------------------------------------ decrypted traffic
#
# A firewall that inspects TLS can send a decrypted copy of it out of a port (FortiGate
# "decrypted traffic mirror", Palo Alto "decryption port mirroring"). Observer reads
# that copy on a network card of its own. The copy is ordinary TCP with the addresses
# and ports of the real connections and readable HTTP/1 or HTTP/2 inside.
#
# What leaves this process is a client, a site's name, counters, and the findings of
# FINDINGS. reduce() is the only place that looks at a header's value. It turns the
# value into what is needed before anything is stored, also in the HTTP/2 tables, so
# no address path, cookie, password or page content is ever held or sent. Bodies are
# counted and skipped; the first four bytes of a download are compared, not kept.
#
# This lives here and not in a module of its own because the capture service and the
# connector's launcher take new code for this file, but no new files, without a new
# signed install.

WINDOW = 60  # seconds one report covers
STATUS = 5  # seconds between two signs of life
IDLE, IDLE_LONG = 180, 900
CONNECTIONS = 4000
ROWS, HELD_ROWS = 400, 20_000
FOUND, HELD_FOUND = 200, 5000
STREAMS = 400
HEAD = 65536
AHEAD = 256 * 1024  # bytes that arrived before a missing segment, per direction
FINDINGS = ("password_url", "basic", "program", "script", "dns", "address")
METHODS = tuple(
    m + b" "
    for m in b"GET POST PUT HEAD DELETE OPTIONS PATCH CONNECT TRACE PROPFIND PROPPATCH MKCOL COPY MOVE LOCK UNLOCK REPORT SEARCH".split()
)
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
SECRETS = frozenset(
    [
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "secret",
        "client_secret",
        "api_key",
        "apikey",
        "api-key",
        "access_token",
        "auth_token",
        "private_key",
    ]
)
PROGRAMS = frozenset(
    [
        "exe",
        "msi",
        "msix",
        "dll",
        "scr",
        "bat",
        "cmd",
        "ps1",
        "psm1",
        "vbs",
        "vbe",
        "hta",
        "jar",
        "apk",
        "dmg",
        "pkg",
        "deb",
        "rpm",
        "iso",
    ]
)
PROGRAM_TYPES = {
    "application/x-msdownload": "exe",
    "application/x-msdos-program": "exe",
    "application/x-dosexec": "exe",
    "application/vnd.microsoft.portable-executable": "exe",
    "application/x-msi": "msi",
    "application/x-ms-installer": "msi",
    "application/vnd.android.package-archive": "apk",
    "application/x-apple-diskimage": "dmg",
    "application/x-executable": "elf",
    "application/x-elf": "elf",
}
TOOLS = (
    (b"powershell", "PowerShell"),
    (b"certutil", "CertUtil"),
    (b"curl/", "curl"),
    (b"wget/", "Wget"),
    (b"python-", "Python"),
    (b"aiohttp/", "Python"),
)
FILE_NAME = re.compile(rb"""(?i)filename\*?\s*=\s*"?([^";]{1,400})""")
SITE_NAME = re.compile(r"[a-z0-9_](?:[a-z0-9_.-]{0,251}[a-z0-9_])?\.?")


def site_name(value):
    """The host of a Host or :authority header, or "" when it is not one."""
    text = value.decode("ascii", "replace").strip().lower().rpartition("@")[2]
    if text.startswith("["):
        text = text[1:].partition("]")[0]
    elif text.count(":") == 1:
        text = text.partition(":")[0]
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return text.rstrip(".") if SITE_NAME.fullmatch(text) else ""


def _ending(path):
    """The file name ending of a path, only when it is one of PROGRAMS."""
    _, dot, ending = path.rpartition(b"/")[2].rpartition(b".")
    text = ending[:8].lower().decode("ascii", "replace") if dot else ""
    return text if text in PROGRAMS else ""


def _path(value):
    """What an address says about itself: {"secret", "dns", "ending"}, never the text."""
    path, _, query = value.partition(b"?")
    found = {"ending": _ending(path), "dns": path.endswith(b"/dns-query"), "secret": ""}
    for item in query.split(b"&")[:200]:
        name, _, given = item.partition(b"=")
        word = name[:40].decode("ascii", "replace").lower()
        if given and word in SECRETS:
            found["secret"] = word
            break
    return found


def reduce(name, value):
    """What is kept of one header, or None. The value itself never is."""
    if name in ("host", ":authority"):
        return site_name(value)
    if name == ":path":
        return _path(value)
    if name == ":method":
        return value[:16].decode("ascii", "replace")
    if name in (":status", "content-length"):
        return int(value) if value.isdigit() and len(value) < 19 else None
    if name in ("authorization", "proxy-authorization"):
        return value[:6].lower() == b"basic "
    if name == "content-type":
        kind = value.partition(b";")[0].strip().lower().decode("ascii", "replace")
        if kind in PROGRAM_TYPES or kind.endswith("/dns-message"):
            return kind
        # A page or an answer to a script, whatever its address ends in.
        return "page" if kind in ("text/html", "application/json") else None
    if name == "content-disposition":
        named = FILE_NAME.search(value)
        return _ending(named[1].strip()) if named else ""
    if name == "content-encoding":
        return value.strip().lower() not in (b"", b"identity")
    if name == "transfer-encoding":
        return b"chunked" in value.lower()
    if name == "user-agent":
        low = value[:400].lower()
        return next((title for word, title in TOOLS if word in low), None)
    return None


# RFC 7541, appendix B. The code is canonical, so the lengths of the symbols say it all.
HUFFMAN = bytes.fromhex(
    "0d171c1c1c1c1c1c1c181e1c1c1e1c1c1c1c1c1c1c1c1e1c1c1c1c1c1c1c1c1c060a0a0c0d06080b"
    "0a0a080b080606060505050606060606060607080f060c0a0d060707070707070707070707070707"
    "07070707070707070807080d130d0e060f0506050605060606050707060606050607060505060707"
    "0707070f0b0e0d1c1416141416161617161717171717181718181617181717171715161716171718"
    "16151416161717151716161815161717151516151716171714161616171616171a1a141316171619"
    "1a1a1a1b1b1a181913151a1b1b1a1b1815151a1a1c1b1b1b14181415161515171616191918181a17"
    "1a1b1a1a1b1b1b1b1b1c1b1b1b1b1b1a1e"
)


def _tree():
    nodes: list[list] = [[None, None]]
    code, last = 0, 5
    for symbol in sorted(range(257), key=lambda s: (HUFFMAN[s], s)):
        size = HUFFMAN[symbol]
        code <<= size - last
        last, at = size, 0
        for bit in range(size - 1, 0, -1):
            side = code >> bit & 1
            if nodes[at][side] is None:
                nodes.append([None, None])
                nodes[at][side] = len(nodes) - 1
            at = nodes[at][side]
        nodes[at][code & 1] = -1 - symbol
        code += 1
    return nodes


TREE = _tree()
_steps: dict[int, tuple[int, bytes]] = {}


def _step(state, nibble):
    """Four more bits: (the new place in the tree, the characters they completed)."""
    at, out = state, bytearray()
    for bit in (8, 4, 2, 1):
        at = TREE[at][1 if nibble & bit else 0]
        if at is None or at == -257:
            raise ValueError("huffman")
        if at < 0:
            out.append(-1 - at)
            at = 0
    found = _steps[state << 4 | nibble] = (at, bytes(out))
    return found


def huffman(data):
    state, out = 0, bytearray()
    for byte in data:
        for nibble in (byte >> 4, byte & 15):
            state, more = _steps.get(state << 4 | nibble) or _step(state, nibble)
            out += more
    return bytes(out)


# RFC 7541, appendix A.
STATIC = tuple(
    (name, reduce(name, value.encode()))
    for name, _, value in (
        line.partition("=")
        for line in [
            ":authority",
            ":method=GET",
            ":method=POST",
            ":path=/",
            ":path=/index.html",
            ":scheme=http",
            ":scheme=https",
            ":status=200",
            ":status=204",
            ":status=206",
            ":status=304",
            ":status=400",
            ":status=404",
            ":status=500",
            "accept-charset",
            "accept-encoding=gzip, deflate",
            "accept-language",
            "accept-ranges",
            "accept",
            "access-control-allow-origin",
            "age",
            "allow",
            "authorization",
            "cache-control",
            "content-disposition",
            "content-encoding",
            "content-language",
            "content-length",
            "content-location",
            "content-range",
            "content-type",
            "cookie",
            "date",
            "etag",
            "expect",
            "expires",
            "from",
            "host",
            "if-match",
            "if-modified-since",
            "if-none-match",
            "if-range",
            "if-unmodified-since",
            "last-modified",
            "link",
            "location",
            "max-forwards",
            "proxy-authenticate",
            "proxy-authorization",
            "range",
            "referer",
            "refresh",
            "retry-after",
            "server",
            "set-cookie",
            "strict-transport-security",
            "transfer-encoding",
            "user-agent",
            "vary",
            "via",
            "www-authenticate",
        ]
    )
)


class Table:
    """HTTP/2 header decompression (RFC 7541) for one direction of a connection.

    Entries hold reduce()'s answer and the size the real value had."""

    LIMIT = 65536

    def __init__(self):
        self.entries: collections.deque = collections.deque()
        self.size, self.limit = 0, 4096

    def _number(self, data, at, bits):
        mask = (1 << bits) - 1
        value = data[at] & mask
        at += 1
        if value == mask:
            shift = 0
            while True:
                byte = data[at]
                at += 1
                value += (byte & 127) << shift
                shift += 7
                if byte < 128:
                    break
                if shift > 28:
                    raise ValueError("number")
        return value, at

    def _text(self, data, at):
        packed = data[at] & 128
        size, at = self._number(data, at, 7)
        if at + size > len(data):
            raise ValueError("text")
        text = bytes(data[at : at + size])
        return (huffman(text) if packed else text), at + size

    def _entry(self, number):
        if 0 < number <= len(STATIC):
            return STATIC[number - 1]
        if not number:
            raise ValueError("entry")
        return self.entries[number - len(STATIC) - 1][:2]

    def _shrink(self):
        while self.size > self.limit:
            self.size -= self.entries.pop()[2]

    def decode(self, data):
        """{name: what is kept}. ValueError or IndexError when it is not a block."""
        found: dict = {}
        at = 0
        while at < len(data):
            first = data[at]
            if first & 128:
                number, at = self._number(data, at, 7)
                name, kept = self._entry(number)
            elif first & 0xE0 == 0x20:
                self.limit, at = self._number(data, at, 5)
                if self.limit > self.LIMIT:
                    raise ValueError("table")
                self._shrink()
                continue
            else:
                store = bool(first & 64)
                number, at = self._number(data, at, 6 if store else 4)
                if number:
                    name = self._entry(number)[0]
                else:
                    raw, at = self._text(data, at)
                    name = raw.decode("latin-1")
                value, at = self._text(data, at)
                kept = reduce(name, value)
                if store:
                    size = len(name) + len(value) + 32
                    # Only names that reduce() knows are ever asked for.
                    self.entries.appendleft((name[:60], kept, size))
                    self.size += size
                    self._shrink()
            if kept is not None:
                found.setdefault(name, kept)
        return found


class Half:
    """One direction of a connection: puts segments in order and reads HTTP.

    mode is what comes next: "start" a message or an unknown protocol, "head" headers,
    "body" and "chunk" `left` bytes to skip, "size" and "tail" the lines around chunks,
    "frame" an HTTP/2 frame, "skip" the rest of one, "rest" nothing that is read."""

    __slots__ = ("ahead", "block", "buf", "conn", "ended", "held", "left", "mode", "next", "scan", "sniff", "stuck", "table", "up")  # fmt: skip

    def __init__(self, conn, up):
        self.conn, self.up = conn, up
        self.next = None
        self.held: dict[int, bytes] = {}
        self.ahead = 0
        self.mode, self.buf, self.left, self.scan = "start", bytearray(), 0, 0
        self.sniff = self.table = self.block = None
        self.ended = False
        self.stuck = None  # `next` at the last sweep while something was missing

    # ------------------------------------------------ segments

    def segment(self, seq, data):
        if self.next is None:
            self.next = seq
        ahead = (seq - self.next + 0x80000000 & 0xFFFFFFFF) - 0x80000000
        if ahead > 0:
            if len(data) > len(self.held.get(seq, b"")):
                self.ahead += len(data) - len(self.held.get(seq, b""))
                self.held[seq] = data
            if self.ahead > AHEAD or len(self.held) > 200:
                self._jump()
            return
        self._use(-ahead, data)
        while self.held:
            seq = min(self.held, key=lambda s: (s - self.next) + 0x80000000 & 0xFFFFFFFF)  # fmt: skip
            ahead = (seq - self.next + 0x80000000 & 0xFFFFFFFF) - 0x80000000
            if ahead > 0:
                return
            data = self.held.pop(seq)
            self.ahead -= len(data)
            self._use(-ahead, data)

    def _use(self, known, data):
        """Deliver a segment of which `known` bytes were seen before."""
        if known >= len(data):
            return
        data = data[known:]
        self.next = self.next + len(data) & 0xFFFFFFFF
        self.take(data)

    def _jump(self):
        """The missing segment is not coming: go on behind it."""
        seq = min(self.held, key=lambda s: s - self.next & 0xFFFFFFFF)
        self.gap(seq - self.next & 0xFFFFFFFF)
        self.next = seq
        data = self.held.pop(seq)
        self.ahead -= len(data)
        self._use(0, data)
        self.segment(self.next, b"")

    def gap(self, size):
        self.conn.watch.stats["gaps"] += 1
        if self.mode in ("body", "chunk", "skip") and size <= self.left:
            self._skipped(size)
        elif self.mode in ("frame", "skip"):
            self._lost()
        elif self.mode != "rest":
            self.buf.clear()
            self.mode, self.conn.whole = "start", False

    def _lost(self):
        # Header compression depends on every header before it.
        self.mode, self.table, self.block = "rest", None, None
        self.conn.unread = True
        self.buf.clear()

    # ------------------------------------------------ messages

    def take(self, data):
        self.buf += data
        try:
            while self.buf and getattr(self, "_" + self.mode)():
                pass
        except (ValueError, IndexError):
            if self.mode == "frame":
                self._lost()
            else:
                self.buf.clear()
                self.mode, self.conn.whole = "start", False
        self.conn.count(self, len(data))

    def _rest(self):
        self.buf.clear()
        return False

    def _skipped(self, size):
        self.left -= size
        if not self.left:
            self.mode = {"body": "start", "chunk": "size", "skip": "frame"}[self.mode]

    def _pass(self):
        if self.sniff is not None:
            if len(self.buf) < min(4, self.left):
                return False
            self.conn.sniffed(self.sniff, bytes(self.buf[:4]))
            self.sniff = None
        size = min(self.left, len(self.buf))
        del self.buf[:size]
        self._skipped(size)
        return True

    _body = _chunk = _skip = _pass

    def _start(self):
        conn, head = self.conn, bytes(self.buf[:24])
        if head[:2] == b"\r\n":
            del self.buf[:2]
            return True
        if PREFACE.startswith(head):
            if len(head) < 24:
                return False
            del self.buf[:24]
            conn.serves(self)
            conn.kind = "h2"
            return self._frames()
        if conn.kind == "h2":
            if not conn.whole:
                self._lost()
                return False
            return self._frames()
        if (
            len(head) >= 9
            and head[3] == 4
            and head[4:9] == bytes(5)
            and not head[0]
            and not head[1]
            and head[2] % 6 == 0
        ):  # a server's SETTINGS, which may overtake the client's preface
            conn.serves(self.other())
            conn.kind = "h2"
            return self._frames()
        if head.startswith((*METHODS, b"HTTP/1.")):
            self.mode, self.scan = "head", 0
            return True
        if len(head) < 9 and any(m.startswith(head) for m in (*METHODS, b"HTTP/1.")):
            return False
        if head[0] in (0x16, 0x17) and head[1:2] == b"\x03":
            if conn.kind is None:
                conn.kind = "encrypted"
                conn.watch.stats["encrypted"] += 1
            self.mode = "rest"
            return True
        if conn.kind is None and (conn.whole or conn.tries > 20):
            conn.kind = "other"
        if conn.kind == "other":
            self.mode = "rest"
            return True
        # In the middle of something: a later segment may begin a message.
        conn.tries += 1
        self.buf.clear()
        return False

    def other(self):
        return self.conn.halves[not self.up]

    def _frames(self):
        self.mode, self.table = "frame", Table()
        return True

    def _head(self):
        end = self.buf.find(b"\r\n\r\n", max(0, self.scan - 3))
        if end < 0:
            self.scan = len(self.buf)
            if self.scan > HEAD:
                raise ValueError("head")
            return False
        lines = bytes(self.buf[:end]).split(b"\r\n")
        del self.buf[: end + 4]
        first = lines[0].split(b" ", 2)
        given: dict = {}
        for line in lines[1:]:
            name, _, value = line.partition(b":")
            word = name.decode("latin-1").lower()
            kept = reduce(word, value.strip())
            if kept is not None:
                given.setdefault(word, kept)
        self.mode = "start"
        if first[0].startswith(b"HTTP/1."):
            self._answer(int(first[1][:3]), given)
        else:
            self._ask(first, given)
        return True

    def _ask(self, first, given):
        method, target = first[0].decode("ascii"), first[1]
        if b"://" in target[:12]:  # a request to a proxy names the whole address
            place, slash, path = target.partition(b"://")[2].partition(b"/")
            given["host"] = site_name(place) or given.get("host", "")
            target = slash + path
        elif method == "CONNECT":
            given["host"] = site_name(target)
        given[":path"], given[":method"] = _path(target), method
        self.conn.kind = "http"
        self.conn.serves(self)
        asked = self.conn.asked(given)
        self.conn.open.append(asked)
        self._length(given, given.get("content-length") or 0)

    def _answer(self, status, given):
        self.conn.kind = "http"
        self.conn.serves(self.other())
        if 100 <= status < 200 and status != 101:
            return
        asked = self.conn.open.popleft() if self.conn.open else None
        given[":status"] = status
        self.conn.answered(asked, given)
        if status == 101:  # a WebSocket from here on
            self.mode = self.other().mode = "rest"
            return
        if asked and asked["method"] == "CONNECT" and status < 300:
            return  # what follows in the tunnel is looked at like a new connection
        if status in (204, 304) or (asked and asked["method"] == "HEAD"):
            return
        self._length(given, given.get("content-length"))
        if self.mode == "body" and not given.get("content-encoding"):
            self.sniff = self.conn.unsure(asked, given)

    def _length(self, given, size):
        if given.get("transfer-encoding"):
            self.mode = "size"
        elif size is None:
            self.mode = "rest"  # until the connection closes
        elif size:
            self.mode, self.left = "body", size

    def _size(self):
        end = self.buf.find(b"\r\n")
        if end < 0:
            if len(self.buf) > 4096:
                raise ValueError("chunk")
            return False
        size = int(bytes(self.buf[:end]).partition(b";")[0].strip() or b"x", 16)
        del self.buf[: end + 2]
        if size:
            self.mode, self.left = "chunk", size + 2
        else:
            self.mode = "tail"
        return True

    def _tail(self):
        end = self.buf.find(b"\r\n")
        if end < 0:
            return False
        del self.buf[: end + 2]
        if not end:
            self.mode = "start"
        return True

    # ------------------------------------------------ HTTP/2 (RFC 9113)

    def _frame(self):
        buf, conn = self.buf, self.conn
        if len(buf) < 9:
            return False
        size, kind, flags = int.from_bytes(buf[:3], "big"), buf[3], buf[4]
        stream = int.from_bytes(buf[5:9], "big") & 0x7FFFFFFF
        if kind in (1, 5, 9):
            if size > HEAD:
                raise ValueError("frame")
            if len(buf) < 9 + size:
                return False
            body = bytes(buf[9 : 9 + size])
            del buf[: 9 + size]
            if kind == 9:
                if self.block is None or self.block[0] != stream:
                    raise ValueError("frame")
                self.block[1] += body
                if len(self.block[1]) > 4 * HEAD:
                    raise ValueError("frame")
            else:
                if flags & 8:
                    body = body[1 : len(body) - body[0]]
                if kind == 5:
                    body = body[4:]
                elif flags & 32:
                    body = body[5:]
                self.block = [stream, bytearray(body), kind, flags & 1]
            if flags & 4:
                _, block, kind, last = self.block
                self.block = None
                given = self.table.decode(block)
                if kind == 1:
                    self._headers(stream, given, last)
            return True
        if kind == 0:
            asked = conn.streams.get(stream)
            if asked and self.up is False and asked.get("sniff"):
                if len(buf) < 9 + min(size, 5):
                    return False
                at = 10 if flags & 8 else 9
                if size:
                    conn.sniffed(asked, bytes(buf[at : at + 4]))
                    asked["sniff"] = False
            conn.add(asked["host"] if asked else conn.host, self.up, size)
            if flags & 1 and self.up is False:
                conn.streams.pop(stream, None)
        del buf[:9]
        if size:
            self.mode, self.left = "skip", size
        return True

    def _headers(self, stream, given, last):
        conn = self.conn
        if ":method" in given and self.up:
            given.setdefault("host", given.get(":authority", ""))
            if given.get(":authority"):
                given["host"] = given[":authority"]
            while len(conn.streams) >= STREAMS:
                conn.streams.pop(next(iter(conn.streams)))
            conn.streams[stream] = conn.asked(given)
        elif ":status" in given and given[":status"] >= 200:
            asked = conn.streams.get(stream)
            conn.answered(asked, given)
            if asked and not given.get("content-encoding"):
                asked["sniff"] = conn.unsure(asked, given) is not None
            if last:
                conn.streams.pop(stream, None)


class Connection:
    __slots__ = ("ends", "halves", "host", "kind", "open", "port", "seen", "streams", "tries", "unread", "waiting", "watch", "whole")  # fmt: skip

    def __init__(self, watch, source, target, whole):
        """source and target: (address, port), first guess of client and server."""
        self.watch, self.ends = watch, (source, target)
        self.halves = {True: Half(self, True), False: Half(self, False)}
        self.kind, self.host = None, ""
        self.whole = whole  # seen from its first packet on
        self.tries, self.unread = 0, False
        self.waiting = [0, 0]
        self.open: collections.deque = collections.deque(maxlen=100)
        self.streams: dict[int, dict] = {}
        self.seen = 0.0

    def serves(self, half):
        """`half` turned out to come from the client."""
        if half.up:
            return
        self.ends = self.ends[::-1]
        self.halves = {True: half, False: self.halves[True]}
        half.up, self.halves[False].up = True, False
        self.waiting.reverse()

    def add(self, host, up, size, asked=0, errors=0):
        kind = "other" if self.kind == "other" else "web"
        client, server = self.ends[0][0], self.ends[1]
        self.watch.add((client, host or server[0], server[1], kind), asked, size if up else 0, 0 if up else size, errors)  # fmt: skip

    def count(self, half, size):
        if self.kind in (None, "encrypted"):
            self.waiting[not half.up] += size
            return
        if self.waiting != [0, 0]:
            sent, got = self.waiting
            self.waiting = [0, 0]
            if self.kind != "h2":
                self.add(self.host, True, sent)
                self.add(self.host, False, got)
        if self.kind != "h2" or half.mode == "rest":
            self.add(self.host, half.up, size)

    def asked(self, given):
        watch, client = self.watch, self.ends[0][0]
        host = self.host = given.get("host") or ""
        shown = host or self.ends[1][0]
        path = given.get(":path") or {}
        watch.stats["requests"] += 1
        self.add(host, True, 0, asked=1)
        if path.get("secret"):
            watch.find("password_url", client, shown, path["secret"])
        if given.get("authorization") or given.get("proxy-authorization"):
            watch.find("basic", client, shown)
        if given.get("user-agent"):
            watch.find("script", client, shown, given["user-agent"])
        if path.get("dns") or given.get("content-type", "").endswith("/dns-message"):
            watch.find("dns", client, shown)
        with contextlib.suppress(ValueError):
            if ipaddress.ip_address(host).is_global:
                watch.find("address", client, shown)
        return {
            "host": host,
            "method": given.get(":method", ""),
            "ending": path.get("ending", ""),
        }

    def _program(self, asked, given):
        if given.get(":status") not in (200, 206):
            return ""
        return (
            given.get("content-disposition")
            or PROGRAM_TYPES.get(given.get("content-type"), "")
            or (
                asked["ending"] if asked and given.get("content-type") != "page" else ""
            )
        )

    def answered(self, asked, given):
        host = asked["host"] if asked else self.host
        if given[":status"] >= 400:
            self.add(host, False, 0, errors=1)
        ending = self._program(asked, given)
        if ending and not (asked and asked["method"] == "HEAD"):
            self.program(host, ending, again=given[":status"] == 200)

    def unsure(self, asked, given):
        """The request whose download is worth a look at its first bytes, or None."""
        if given.get(":status") != 200 or self._program(asked, given):
            return None
        return asked or {"host": self.host}

    def sniffed(self, asked, start):
        ending = {b"MZ": "exe", b"\x7fE": "elf"}.get(start[:2])
        if ending:
            self.program(asked["host"], ending)

    def program(self, host, ending, again=True):
        client = self.ends[0][0]
        # A download in pieces (206) is one download.
        self.watch.find("program", client, host or self.ends[1][0], ending, again)


class Observer:
    """Adds up a decrypted copy of traffic, frame by frame."""

    def __init__(self):
        self.connections: dict[tuple, Connection] = {}
        self.rows: dict[tuple, list[int]] = {}
        self.found: dict[tuple, list[int]] = {}
        self.stats = dict.fromkeys(("frames", "bytes", "connections", "requests", "encrypted", "gaps"), 0)  # fmt: skip
        self.at = 0.0
        self.swept = 0.0

    def add(self, key, *counts):
        row = self.rows.get(key)
        if row is None:
            if len(self.rows) >= HELD_ROWS:
                key = ("", "", 0, key[3])
            row = self.rows.setdefault(key, [0, 0, 0, 0])
        asked, sent, got, errors = counts
        row[0] += asked
        row[1] += sent
        row[2] += got
        row[3] += errors

    def find(self, kind, client, host, detail="", again=True):
        entry = self.found.get(key := (kind, client, host, detail))
        if entry is None:
            if len(self.found) >= HELD_FOUND:
                return
            self.found[key] = [1, int(self.at)]
        else:
            entry[0] += again
            entry[1] = int(self.at)

    def frame(self, data, moment):
        self.stats["frames"] += 1
        self.stats["bytes"] += len(data)
        self.at = moment
        with contextlib.suppress(struct.error, IndexError, ValueError):
            self._packet(data)
        if moment - self.swept > 10 or moment < self.swept:
            self.sweep(moment)

    def _packet(self, data):
        at = 14
        kind = data[12] << 8 | data[13]
        while kind in (0x8100, 0x88A8):
            kind = data[at + 2] << 8 | data[at + 3]
            at += 4
        if kind == 0x0800:
            if data[at + 9] != 6 or (data[at + 6] << 8 | data[at + 7]) & 0x3FFF:
                return  # not TCP, or a fragment: TCP does not send those
            ends = data[at + 12 : at + 16], data[at + 16 : at + 20]
            # 0: a segment the network card put together from many.
            end = at + (data[at + 2] << 8 | data[at + 3]) if data[at + 2 : at + 4] != b"\0\0" else len(data)  # fmt: skip
            at += (data[at] & 15) * 4
        elif kind == 0x86DD:
            following, size = data[at + 6], data[at + 4] << 8 | data[at + 5]
            ends = data[at + 8 : at + 24], data[at + 24 : at + 40]
            at += 40
            end = at + size if size else len(data)
            while following in (0, 43, 60):
                following, at = data[at], at + (data[at + 1] + 1) * 8
            if following != 6:
                return
        else:
            return
        source, target, seq, _, offset, flags = struct.unpack_from("!HHIIBB", data, at)
        body = data[at + (offset >> 4) * 4 : end]
        self._segment((ends[0], source), (ends[1], target), seq, flags, body)

    def _segment(self, source, target, seq, flags, body):
        key = (source, target) if source < target else (target, source)
        conn = self.connections.pop(key, None)
        opening = flags & 0x12
        if opening == 0x02 and conn is not None:
            half = conn.halves[self._up(conn, source)]
            if half.next is not None and half.next != seq + 1 & 0xFFFFFFFF:
                self._close(conn)
                conn = None  # the ports are in use again
        if conn is None:
            if not body and not flags & 0x02:
                return
            # Without a handshake the lower port is the server's, for now.
            back = opening == 0x12 or (not flags & 0x02 and source[1] < target[1])
            ends = (target, source) if back else (source, target)
            one, other = ((self._address(a), p) for a, p in ends)
            conn = Connection(self, one, other, bool(flags & 0x02))
            self.stats["connections"] += 1
            while len(self.connections) >= CONNECTIONS:
                self._close(self.connections.pop(next(iter(self.connections))))
        conn.seen = self.at
        half = conn.halves[self._up(conn, source)]
        if flags & 0x02:
            if half.next is None:
                half.next = seq + 1 & 0xFFFFFFFF
        elif body:
            half.segment(seq, body)
        if flags & 0x01:
            half.ended = True
        if flags & 0x04 or all(h.ended and not h.held for h in conn.halves.values()):
            self._close(conn)
            return
        self.connections[key] = conn  # the newest last

    @staticmethod
    def _address(raw):
        return str(ipaddress.ip_address(raw))

    def _up(self, conn, source):
        return conn.ends[0] == (self._address(source[0]), source[1])

    def _close(self, conn):
        for half in list(conn.halves.values()):
            while half.held:
                half._jump()
        if conn.kind is None and any(conn.waiting):
            conn.kind = "other"
        if conn.kind == "other" and any(conn.waiting):
            conn.add("", True, conn.waiting[0])
            conn.add("", False, conn.waiting[1])

    def sweep(self, moment):
        self.swept = moment
        for key, conn in list(self.connections.items()):
            limit = IDLE_LONG if conn.kind == "h2" else IDLE
            if not 0 <= moment - conn.seen <= limit:
                self._close(self.connections.pop(key))
                continue
            for half in list(conn.halves.values()):
                # Nothing repeats a packet that the copy itself lost.
                if half.held and half.stuck == half.next:
                    half._jump()
                half.stuck = half.next if half.held else None

    def harvest(self, moment):
        """What was added up since the last time, or None."""
        if not self.rows and not self.found:
            return None
        rows, found, self.rows, self.found = self.rows, self.found, {}, {}
        # The busiest by requests and by traffic; the rest is summed.
        order = sorted(rows, key=lambda k: (-(rows[k][1] + rows[k][2]), k))
        keep = set(order[: ROWS // 2])
        keep.update(sorted(rows, key=lambda k: (-rows[k][0], k))[: ROWS // 2])
        out, rest = [], {}  # type: list, dict
        for key in order:
            if key in keep and key[0]:
                out.append([*key, *rows[key]])
            else:
                held = rest.setdefault(key[3], [0, 0, 0, 0])
                for i, n in enumerate(rows[key]):
                    held[i] += n
        out += [["", "", 0, kind, *counts] for kind, counts in rest.items()]
        listed = sorted(found, key=lambda k: (FINDINGS.index(k[0]), -found[k][0], k))
        return {
            "id": os.urandom(8).hex(),
            "at": int(moment),
            "rows": out,
            "found": [[*key, *found[key]] for key in listed[:FOUND]],
        }


# ------------------------------------------------------------------ voice and video calls
#
# Calls and meetings send RTP over UDP. Its header is readable even when the voice inside
# is encrypted (SRTP), and it numbers and times every packet. CallMeter reads those
# numbers in the copy of the firewall's traffic. What is missing or late there was lost or
# held up before the firewall: in packets from a client that is the site's own network, in
# packets to a client it is the internet. call_quality.py on the server draws that
# conclusion. The meter reads headers only, and keeps two addresses, two ports, and sums.
#
# Recognized: plain RTP and SRTP (RFC 3550: Teams, Meet, Webex, phones), the same inside
# TURN channel data (RFC 8656), and Zoom's own wrapping, as described in "Enabling Passive
# Measurement of Zoom Performance in Production Networks" (IMC 2022). Calls that fell
# back to TCP look like any other HTTPS and are not seen.

CALL_STEP = 60  # seconds one row covers, aligned
CALL_STREAMS = (
    4000  # streams at once, and as many that still have to prove they are RTP
)
CALL_ROWS = 600  # rows of one report; the ones with the most packets
CALL_PROOF = 12  # packets in sequence before a stream counts as a call
CALL_IDLE = 30
CALL_JUMP = 3000  # a larger step in the numbering is a new start, not loss
CALL_CUT = 0.2  # seconds without voice that a listener notices
CALL_DOUBT = 500  # one packet in this many missed by the reader spoils a minute
CALL_BYTES = 256  # of a packet: every header fits, also inside a tunnel
RATES = (8000, 16000, 24000, 32000, 44100, 48000, 90000)
# RFC 3551: payload types whose clock is fixed. Others are measured.
FIXED = {0: 8000, 3: 8000, 4: 8000, 5: 8000, 6: 16000, 7: 8000, 8: 8000, 9: 8000, 12: 8000, 15: 8000, 18: 8000, 26: 90000, 31: 90000, 32: 90000, 34: 90000}  # fmt: skip
# Zoom's kinds: where RTP starts, and what it carries.
ZOOM = {15: (19, "audio"), 16: (24, "video"), 13: (27, "video")}
ZOOM_TYPES = (98, 99, 112, 113)  # 110 is repair data with a numbering of its own


def _udp(data):
    """(sender, its port, receiver, its port, payload) of a UDP packet, also inside
    ERSPAN, GRE or VXLAN. None for anything else."""
    for _ in range(3):  # a mirror packed once, and something packed inside it
        at = 14
        kind = data[12] << 8 | data[13]
        while kind in (0x8100, 0x88A8):
            kind = data[at + 2] << 8 | data[at + 3]
            at += 4
        if kind == 0x0800:
            if (data[at + 6] << 8 | data[at + 7]) & 0x3FFF:
                return None  # a fragment. Calls do not send those.
            number, ends = data[at + 9], (data[at + 12 : at + 16], data[at + 16 : at + 20])  # fmt: skip
            at += (data[at] & 15) * 4
        elif kind == 0x86DD:
            number, ends = data[at + 6], (data[at + 8 : at + 24], data[at + 24 : at + 40])  # fmt: skip
            at += 40
        else:
            return None
        if number == 17:
            source, target = struct.unpack_from("!HH", data, at)
            if target != 4789:
                return ends[0], source, ends[1], target, data[at + 8 :]
            data = data[at + 16 :]
        elif number == 47:
            flags, inner = struct.unpack_from("!HH", data, at)
            at += 4 + sum(4 for bit in (0x8000, 0x2000, 0x1000) if flags & bit)
            if inner == 0x88BE:  # ERSPAN type II has a header, type I none
                at += 8 if flags & 0x1000 else 0
            elif inner == 0x22EB:
                at += 20 if data[at + 11] & 1 else 12
            elif inner != 0x6558:
                return None
            data = data[at:]
        else:
            return None
    return None


def _rtp(load):
    """(media or None, app, where RTP starts) in a UDP payload, or None."""
    first = load[0]
    if first >> 6 == 2:
        at, media, app = 0, None, ""
    elif 0x40 <= first < 0x80 and load[4] >> 6 == 2:
        # Channel data says its own length, which tells it from QUIC.
        if not 12 <= (load[2] << 8 | load[3]) < 1500:
            return None
        at, media, app = 4, None, "turn"
    else:
        at = 8 if first == 5 else 0
        found = ZOOM.get(load[at])
        if found is None:
            return None
        at, media, app = at + found[0], found[1], "zoom"
        if load[at] >> 6 != 2 or load[at + 1] & 127 not in ZOOM_TYPES:
            return None
    if 192 <= load[at + 1] <= 223 or len(load) < at + 12:
        return None  # RTCP, or too short
    return media, app, at


class Voice:
    """One RTP stream: a microphone, a camera or a shared screen, in one direction."""

    __slots__ = ("clock", "cuts", "gap", "got", "high", "jitter", "last", "media", "minute", "missing", "proof", "sent", "span", "start", "steps")  # fmt: skip

    def __init__(self, media, kind, seq, sent, moment):
        self.media, self.clock = media, FIXED.get(kind, 0)
        self.high, self.sent, self.last, self.proof = seq, sent, moment, 1
        self.start = (moment, sent)
        self.missing: set[int] = set()
        self.fresh(moment)

    def fresh(self, moment):
        self.minute = int(moment // CALL_STEP * CALL_STEP)
        self.span = [moment, moment]
        self.got = self.steps = self.cuts = 0
        self.jitter = self.gap = 0.0
        self.missing.clear()

    def packet(self, seq, sent, marker, moment):
        """Count one packet. False when it does not follow the ones before it."""
        step = (seq - self.high) & 0xFFFF
        if not self.got:
            self.span = [moment, moment]
        if step == 0 or step > 0xFFFF - 512:  # again, or late
            if seq in self.missing:
                self.missing.discard(seq)
                self.got += 1
            return True
        self.span[1] = moment
        if step > CALL_JUMP:
            if self.proof < CALL_PROOF:
                return False
            self.high, self.sent, self.last = seq, sent, moment
            self.start = (moment, sent)
            self.got += 1
            return True
        self.proof += 1
        self.got += 1
        passed = moment - self.last
        if step > 1:
            self.missing.update((self.high + n) & 0xFFFF for n in range(1, step))
            # A packet holds 60 ms at most, so one lost after silence is no long gap.
            self._quiet(min(passed, step * 0.06))
        ticks = (sent - self.sent + 0x80000000 & 0xFFFFFFFF) - 0x80000000
        if ticks:  # packets of one picture carry the same time
            if not self.clock:
                self._measure(sent, moment)
            elif step == 1 and not (marker and self.media != "video"):
                # Not after silence, where a voice stream starts again (marker).
                late = passed - ticks / self.clock
                if abs(late) < 10:
                    self.jitter += abs(late)
                    self.steps += 1
                    self._quiet(late)
            self.sent, self.last = sent, moment
        self.high = seq
        return True

    def _quiet(self, seconds):
        if seconds >= CALL_CUT:
            self.cuts += 1
            self.gap = max(self.gap, seconds)

    def _measure(self, sent, moment):
        """The clock of the sender, from two seconds of its own times."""
        passed = moment - self.start[0]
        if passed < 2:
            return
        ticks = sent - self.start[1] & 0xFFFFFFFF
        for rate in RATES:
            if abs(ticks / passed - rate) < 0.04 * rate:
                self.clock = rate
                if self.media is None:
                    self.media = "video" if rate == 90000 else "audio"
                return
        self.start = (moment, sent)


class CallMeter:
    """Finds the calls in a copy of traffic and adds up how well their packets came."""

    def __init__(self):
        self.streams: dict[tuple, Voice] = {}
        self.unsure: dict[tuple, Voice] = {}
        self.rows: dict[tuple, list] = {}
        self.missed: dict[int, list[int]] = {}
        self.total = 0

    def frame(self, data, moment):
        # Nearly everything on a mirror is TCP or QUIC, so what is no call leaves early.
        kind = data[12:14]
        if kind == b"\x08\0" and data[23] not in (17, 47):
            return
        with contextlib.suppress(IndexError, struct.error):
            packet = _udp(data)
            if packet and (found := _rtp(packet[4])):
                self._count(packet, *found, moment)

    def _count(self, packet, media, app, at, moment):
        load = packet[4]
        kind, seq, sent, ssrc = struct.unpack_from("!BHII", load, at + 1)
        marker, kind = kind >> 7, kind & 127
        key = (*packet[:4], ssrc, kind if app == "zoom" else -1)
        held = self.streams.get(key)
        if held is None:
            held = self.unsure.pop(key, None)
            if held is None or not held.packet(seq, sent, marker, moment):
                held = Voice(media, kind, seq, sent, moment)
                held.got = 1
            if held.proof < CALL_PROOF:
                self.unsure[key] = held
                if len(self.unsure) > CALL_STREAMS:
                    del self.unsure[next(iter(self.unsure))]
                return
            if len(self.streams) >= CALL_STREAMS:
                return
            self.streams[key] = held
            self.total += 1
            return
        if not 0 <= moment - held.minute < CALL_STEP:
            self._row(key, held)
            held.fresh(moment)
        held.packet(seq, sent, marker, moment)

    def _row(self, key, voice):
        """Add a stream's minute to its row: one per direction and kind of media."""
        if not voice.got:
            return
        media = voice.media or "audio"
        name = (voice.minute, *key[:4], media, "zoom" if key[5] >= 0 else "")
        row = self.rows.get(name)
        if row is None:
            if len(self.rows) >= CALL_STREAMS:
                return
            row = self.rows[name] = [*voice.span, 0, 0, 0.0, 0, 0, 0.0]
        row[0], row[1] = min(row[0], voice.span[0]), max(row[1], voice.span[1])
        row[2] += voice.got
        row[3] += len(voice.missing)
        row[4] += voice.jitter
        row[5] += voice.steps
        row[6] += voice.cuts
        row[7] = max(row[7], voice.gap)

    def reader(self, frames, dropped, moment):
        """What the reader got and missed since the last time. Packets that it missed
        itself look like loss, so the server does not judge such a minute."""
        for at in {int(m // CALL_STEP * CALL_STEP) for m in (moment, moment - STATUS)}:
            held = self.missed.setdefault(at, [0, 0])
            held[0] += frames
            held[1] += dropped

    def harvest(self, moment):
        """The rows of the minutes that are over."""
        until = int(moment // CALL_STEP * CALL_STEP)
        for key, voice in list(self.streams.items()):
            if voice.minute < until:
                self._row(key, voice)
                voice.fresh(moment)
            if moment - voice.last > CALL_IDLE:
                del self.streams[key]
        for key, voice in list(self.unsure.items()):
            if not 0 <= moment - voice.last <= CALL_IDLE:
                del self.unsure[key]
        done = {k: v for k, v in self.rows.items() if k[0] < until}
        self.rows = {k: v for k, v in self.rows.items() if k[0] >= until}
        text = lambda raw: str(ipaddress.ip_address(raw))
        out = []
        for name in sorted(done, key=lambda k: -done[k][2])[:CALL_ROWS]:
            at, source, port, target, to, media, app = name
            first, last, got, lost, jitter, steps, cuts, gap = done[name]
            frames, dropped = self.missed.get(at, (0, 0))
            out.append([
                at, text(source), port, text(target), to, media, app,
                int(first - at), min(CALL_STEP, int(last - at) + 1), got, lost,
                round(jitter / steps * 100_000) if steps else None,
                cuts, round(gap * 1000), int(dropped * CALL_DOUBT > frames),
            ])  # fmt: skip
        self.missed = {k: v for k, v in self.missed.items() if k >= until - CALL_STEP}
        return out

    def status(self):
        return {"code": "reading", "streams": len(self.streams), "heard": self.total}


# ------------------------------------------------------------------ intrusion detection
#
# Suricata compares the same decrypted copy with detection rules. It runs in a container
# of its own (compose.connector.yaml, "ids") without a network, without rights and with a
# read-only file system. The capture helper writes the rules and the packets into a shared
# folder and reads the matches back; nothing else goes in or out:
#
#   go       a pipe: one line starts a run
#   traffic  a pipe: the packets, as a pcap stream. Closing it ends the run
#   log      a pipe: what the engine says while it loads the rules
#   matches  a socket: one JSON line per match
#
# A match holds page addresses and headers. _match() is the only place that sees them, and
# it keeps a rule number, addresses, a site name and a port.

ENGINE = "/run/stratum-ids"
RULES = 16 * 1024 * 1024  # the packed rules
UNPACKED = 128 * 1024 * 1024
CUSTOM = 256 * 1024
WAITING = 32 * 1024 * 1024  # packets the engine has not taken yet
ROOMY = (4, 7000)  # processors and MB of memory from which the reader takes more
RING = 128  # MB the system may fill with packets that were not read yet
LOADING = 600  # seconds the engine may take to read its rules
CHECK = 999_999  # the number of the rule that the self-check has to match
CHECK_EVERY = 60  # seconds between two self-checks
CHECK_LATE = 200  # without an answer for this long, the engine is started again
SPAN = 600  # seconds that "seen" and "lost" cover
MATCHES = 1000  # different matches in one report
HELD = 10_000  # and that wait for the next ones
ENGINE_CODES = ("absent", "starting", "running", "failed")
# Why it failed: it ended, the system ended it for its memory, it did not take the
# rules, or it runs and does not find the self-check.
ENGINE_WHYS = ("ended", "memory", "rules", "silent")
CHECK_RULE = f'alert http 192.0.2.1 any -> 192.0.2.2 any (msg:"Self-check"; http.host; content:"check.invalid"; sid:{CHECK}; rev:1;)\n'  # fmt: skip
# A person opens https://example.com/stratum-detection-test behind the firewall, and the
# match shows that everything from the firewall to the page works.
TRIAL = 999_998
# install-site.sh writes how many MB the engine's container may use (IDS_MEMORY).
MEMORY_FILE = "/updater/engine-memory"
MEMORY = 2048  # without that file: what compose.connector.yaml gives it
# How much the engine may hold, by the memory it has: connections, their packets, web
# pages in progress, how far into a page or upload it looks over HTTP/1, and how much of
# one it collects before it compares (with less, more pages fit at the same time).
SIZED = ("FLOWS", "STREAMS", "PACKETS", "PAGES", "DEPTH", "ASKED", "ASKING", "SENT", "SENDING")  # fmt: skip
SIZES = {
    7500: ("1gb", "512mb", "2gb", "2gb", "10mb", "32kb", "4kb", "40kb", "16kb"),
    3500: ("512mb", "256mb", "1gb", "1gb", "10mb", "8kb", "4kb", "16kb", "8kb"),
    0: ("128mb", "64mb", "256mb", "512mb", "1mb", "8kb", "4kb", "16kb", "8kb"),
}
TRIAL_RULE = f'alert http any any -> any any (msg:"Stratum test page"; http.uri; content:"/stratum-detection-test"; startswith; sid:{TRIAL}; rev:1;)\n'
# The same for traffic that is not decrypted, and for a firewall's logs: a person looks up
# this name, which does not exist.
TRIAL_NAME = "stratum-detection-test.example.com"
TRIAL_DNS = 999_997
TRIAL_RULE += f'alert dns any any -> any any (msg:"Stratum test name"; dns.query; content:"{TRIAL_NAME}"; nocase; sid:{TRIAL_DNS}; rev:1;)\n'
SETTINGS = """%YAML 1.1
---
vars:
  address-groups:
    HOME_NET: "[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12,100.64.0.0/10,fc00::/7]"
    EXTERNAL_NET: "!$HOME_NET"
    HTTP_SERVERS: "$HOME_NET"
    SMTP_SERVERS: "$HOME_NET"
    SQL_SERVERS: "$HOME_NET"
    DNS_SERVERS: "$HOME_NET"
    TELNET_SERVERS: "$HOME_NET"
    AIM_SERVERS: "$EXTERNAL_NET"
    DC_SERVERS: "$HOME_NET"
    DNP3_SERVER: "$HOME_NET"
    DNP3_CLIENT: "$HOME_NET"
    MODBUS_CLIENT: "$HOME_NET"
    MODBUS_SERVER: "$HOME_NET"
    ENIP_CLIENT: "$HOME_NET"
    ENIP_SERVER: "$HOME_NET"
  port-groups:
    HTTP_PORTS: "[80,443,8080,8443]"
    SHELLCODE_PORTS: "!80"
    ORACLE_PORTS: 1521
    SSH_PORTS: 22
    DNP3_PORTS: 20000
    MODBUS_PORTS: 502
    FILE_DATA_PORTS: "[$HTTP_PORTS,110,143]"
    FTP_PORTS: 21
    GENEVE_PORTS: 6081
    VXLAN_PORTS: 4789
    TEREDO_PORTS: 3544
    SIP_PORTS: "[5060,5061]"
default-log-dir: /tmp
stats:
  enabled: yes
  interval: 5
logging:
  default-log-level: info
  outputs:
    - console:
        enabled: yes
outputs:
  - eve-log:
      enabled: yes
      filetype: unix_stream
      filename: FOLDER/matches
      types:
        - stats:
            totals: yes
            threads: no
            deltas: no
        - alert:
            metadata:
              app-layer: true
              flow: true
              rule:
                metadata: false
                raw: false
flow:
  memcap: FLOWS
  hash-size: 262144
  prealloc: 10000
stream:
  midstream: true
  memcap: STREAMS
  reassembly:
    memcap: PACKETS
    depth: 0
app-layer:
  protocols:
    http:
      memcap: PAGES
      libhtp:
        default-config:
          personality: IDS
          request-body-limit: DEPTH
          response-body-limit: DEPTH
          request-body-minimal-inspect-size: ASKED
          request-body-inspect-window: ASKING
          response-body-minimal-inspect-size: SENT
          response-body-inspect-window: SENDING
classification-file: FOLDER/empty
reference-config-file: FOLDER/empty
threshold-file: FOLDER/empty
default-rule-path: FOLDER
rule-files:
  - check.rules
  - base.rules
  - custom.rules
"""


def settings_for(memory):
    """The engine's settings when it may use this many MB."""
    values = dict(zip(SIZED, next(v for k, v in SIZES.items() if memory >= k)))
    values["FOLDER"] = ENGINE
    return re.sub(r"\b(" + "|".join(values) + r")\b", lambda m: values[m[1]], SETTINGS)


def _memory(value):
    """MB the engine may use. An odd value counts as none."""
    return value if type(value) is int and 1024 <= value <= 1024 * 1024 else MEMORY


def roomy():
    """This computer has processors and memory to read packets in two processes."""
    try:
        with open("/proc/meminfo", encoding="ascii") as f:
            total = int(f.readline().split()[1]) // 1024
        return len(os.sched_getaffinity(0)) >= ROOMY[0] and total >= ROOMY[1]
    except (OSError, ValueError, IndexError, AttributeError):
        return False


def check_frames(number):
    """One small web request between two addresses that exist nowhere (RFC 5737). The
    engine has to match it with CHECK_RULE, or it is not detecting anything."""
    ends = (bytes([192, 0, 2, 1]), 20000 + number % 40000), (bytes([192, 0, 2, 2]), 443)
    at, frames = [1000, 5000], []

    def send(side, flags, data=b""):
        (source, sport), (target, dport) = ends[side], ends[1 - side]
        tcp = struct.pack("!HHIIBBHHH", sport, dport, at[side], 0 if flags == 2 else at[1 - side], 0x50, flags, 65000, 0, 0)  # fmt: skip
        ip = struct.pack("!BBHHHBBH", 0x45, 0, 40 + len(data), 1, 0, 64, 6, 0)
        frames.append(bytes(12) + b"\x08\0" + ip + source + target + tcp + data)
        at[side] += len(data) + (1 if flags & 3 else 0)

    for step in (
        (0, 0x02), (1, 0x12), (0, 0x10),
        (0, 0x18, b"GET / HTTP/1.1\r\nHost: check.invalid\r\n\r\n"), (1, 0x10),
        (1, 0x18, b"HTTP/1.1 204 No Content\r\n\r\n"), (0, 0x10),
        (0, 0x11), (1, 0x11), (0, 0x10),
    ):  # fmt: skip
        send(*step)
    return frames


def unzipped(data):
    """The rules out of their gzip file. ValueError when it is not one or too large."""
    reader = zlib.decompressobj(31)
    try:
        text = reader.decompress(data, UNPACKED)
    except zlib.error:
        raise ValueError("rules") from None
    if not reader.eof:
        raise ValueError("rules")
    return text


def _statistics(line, checks=0):
    """(packets the engine took and did not compare because its memory was full, what it
    looked at without this many self-checks), both since it started. None when the line
    says something else."""
    try:
        event = json.loads(line)
        if event.get("event_type") != "stats":
            return None
        stats, total = event["stats"], 0
        for part, name in (
            ("tcp", "ssn_memcap_drop"), ("tcp", "segment_memcap_drop"),
            ("flow", "memcap"), ("http", "memcap"),
        ):  # fmt: skip
            total += int(stats.get(part, {}).get(name, 0))
        taken = _taken(event)
        # One more self-check can be in these numbers than was noticed, and the first
        # packet of a run is one of ours, too (_traffic).
        ours = {"packets": 10 * checks + 11, "flows": checks + 2, "web": checks + 1}
        return total, {k: max(0, v - ours.get(k, 0)) for k, v in taken.items()}
    except (ValueError, TypeError, KeyError, AttributeError):
        return None


def _asked(event):
    """The name in a TLS greeting or a DNS question, or None."""
    for part in ("tls", "quic"):
        if name := (event.get(part) or {}).get("sni"):
            return name
    questions = (event.get("dns") or {}).get("queries") or [{}]
    return questions[0].get("rrname")


def _taken(event):
    """What the engine has looked at since it started: packets, connections, and those
    of each kind."""
    stats = event["stats"]
    seen = stats.get("app_layer", {}).get("flow", {})
    many = lambda *names: sum(int(seen.get(n, 0)) for n in names)
    packets = stats.get("decoder", {})
    return {
        "packets": int(packets.get("tcp", 0)) + int(packets.get("udp", 0)),
        "amount": int(packets.get("bytes", 0)),
        "flows": int(stats.get("flow", {}).get("tcp", 0)) + int(stats.get("flow", {}).get("udp", 0)),
        "web": many("http", "http2"),
        "tls": many("tls", "quic"),
        "names": many("dns_udp", "dns_tcp"),
    }  # fmt: skip


def _match(line):
    """(rule, client, site name, port) of one match, or None. All else is dropped."""
    try:
        event = json.loads(line)
        if event.get("event_type") != "alert":
            return None
        flow = event.get("flow") or {}
        source = flow.get("src_ip") or event["src_ip"]
        target = flow.get("dest_ip") or event["dest_ip"]
        ports = [flow.get("src_port") or event.get("src_port") or 0]
        ports.append(flow.get("dest_port") or event.get("dest_port") or 0)
        if 0 < ports[0] < 1024 <= ports[1]:
            # Seen from the middle, a connection can look turned around.
            source, target = target, source
            ports.reverse()
        rule = event["alert"]["signature_id"]
        if type(rule) is not int or not 0 < rule < 2**32 or type(ports[1]) is not int:
            return None
        rule = TRIAL if rule == TRIAL_DNS else rule
        client = str(ipaddress.ip_address(source))
        server = str(ipaddress.ip_address(target))
        name = (event.get("http") or {}).get("hostname") or _asked(event)
    except (ValueError, TypeError, KeyError, AttributeError):
        return None
    host = site_name(name.encode("utf-8", "replace")) if isinstance(name, str) else ""
    return rule, client, host or server, ports[1]


class Engine:
    """The capture helper's side of the container with Suricata."""

    LOADED = re.compile(r"(\d+) rules successfully loaded, (\d+) rules failed")
    WRONG = re.compile(r"error parsing signature .* from file \S*?(\w+)\.rules at line (\d+)$")  # fmt: skip
    ENDED = re.compile(r"^engine ended (\d+)$")
    REASON = re.compile(r"^(?:\w+: )?Error: (?!detect: )[\w-]+: (.{1,300})")
    RETRY = 20
    ABSENT = 60  # seconds to wait for the container

    def __init__(self, rules, custom, folder=None, memory=MEMORY):
        self.folder = folder or os.getenv("CONNECTOR_IDS", ENGINE)
        self.memory = memory
        self.room = WAITING * (8 if roomy() else 1)
        self.due = 0  # write again when this much waits
        self.rules, self.custom = rules, custom
        self.lock, self.writing = threading.Lock(), threading.Lock()
        self.code, self.why = "starting", ""
        self.loaded = self.failed = self.missed = 0
        self.taken: dict = {}  # what the engine looked at (_taken)
        self.full = 0  # packets the engine had no memory for
        self.more = 0  # matches that found no place
        self.tries = 0  # starts in a row that never passed a self-check
        self.checks = 0
        self.since = self.proved = self.asked = 0.0
        self.problems: list = []
        self.found: dict = {}
        self.pipe = None
        self.waiting = bytearray()
        self.stop = threading.Event()
        self.broken = threading.Event()
        threading.Thread(target=self._run, daemon=True).start()

    def close(self):
        self.stop.set()
        self.broken.set()

    # -------------------------------------------- called by the reader of the card

    def frame(self, frame, moment):
        """Hand a packet to the engine. It is dropped while the engine is not ready."""
        if self.pipe is None:
            return
        if len(self.waiting) > self.room:
            self.missed += 1
        else:
            self._add(frame, moment)
        if len(self.waiting) >= self.due:
            self.pump()
            # A full pipe is not tried again for every packet.
            self.due = len(self.waiting) + 65536

    def _add(self, frame, moment):
        seconds, size = int(moment), len(frame)
        self.waiting += struct.pack("<IIII", seconds, int((moment - seconds) * 1e6), size, size)  # fmt: skip
        self.waiting += frame

    def check(self, moment):
        """Send the self-check when it is time. Called about once a second."""
        tick = time.monotonic()
        every = CHECK_EVERY if self.proved else min(5, CHECK_EVERY)
        if self.pipe is None or tick - self.asked < every:
            return
        self.asked = tick
        self.checks += 1
        # Also when packets are being skipped: it goes behind the ones that wait.
        for frame in check_frames(self.checks):
            self._add(frame, moment)
        self.pump()

    def pump(self):
        """Write what the engine takes right now. Never waits."""
        # The lock: the pipe must not be closed, and its number used for something else,
        # in the middle of a write.
        with self.writing:
            if self.pipe is None or not self.waiting:
                return
            try:
                while self.waiting:
                    done = os.write(self.pipe, bytes(self.waiting[: 1 << 18]))
                    del self.waiting[:done]
            except BlockingIOError:
                pass
            except OSError:
                self.pipe = None
                self.waiting.clear()
                self.broken.set()

    def status(self):
        with self.lock:
            return {
                "code": self.code,
                "why": self.why,
                "tries": self.tries,
                # Seconds it has been running without a break, and since the last check.
                "up": int(time.monotonic() - self.since)
                if self.code == "running"
                else 0,
                "checked": int(time.monotonic() - self.proved) if self.proved else 0,
                "loaded": self.loaded,
                "failed": self.failed,
                "missed": self.missed + self.full,
                "more": self.more,
                "problems": list(self.problems),
                "memory": self.memory,
                **self.taken,
            }

    def harvest(self):
        """[rule, client, site name, port, times, last] since the last time, as many as
        one report takes. The others wait: crowded()."""
        with self.lock:
            keys = list(self.found)[:MATCHES]
            return [[*key, *self.found.pop(key)] for key in keys]

    def crowded(self):
        return len(self.found) >= MATCHES // 2

    # -------------------------------------------- a thread of its own

    def _path(self, name):
        return os.path.join(self.folder, name)

    def _run(self):
        while not self.stop.is_set():
            try:
                self._session()
            except (OSError, ValueError):
                self._set("failed", "ended")
            if self.stop.wait(self.RETRY):
                return

    def _set(self, code, why=""):
        with self.lock:
            self.code, self.why = code, why
            if code == "failed":
                self.tries += 1
                if why == "memory":
                    # It has less than install-site.sh said. Smaller works, too.
                    self.memory = min(self.memory, MEMORY)

    def _session(self):
        self._write()
        # Both ends, so the engine never waits for a reader and this never sees an end.
        log = os.open(self._path("log"), os.O_RDWR | os.O_NONBLOCK)
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        pipe = None
        try:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(self._path("matches"))
            server.bind(self._path("matches"))
            os.chmod(self._path("matches"), 0o666)
            server.listen(1)
            server.settimeout(5)
            self._drain(log)
            if not self._go():
                self._set("absent")
                return
            self._drain(log)  # the end of the run before
            self._set("starting")
            with self.lock:
                self.loaded, self.failed, self.problems = 0, 0, []
                self.taken = {}
            self.ended, self.proved, self.asked = None, 0.0, 0.0
            threading.Thread(target=self._listen, args=(server,), daemon=True).start()
            pipe = self._loaded(log)
            if pipe is None or self.loaded <= self.failed:
                if not self.stop.is_set():
                    self._set("failed", self._reason(log, "rules"))
                return
            self.broken.clear()
            self.waiting, self.due = bytearray(), 0
            self.pipe, opened = pipe, time.monotonic()
            why = "ended"
            # "starting" until the first self-check comes back (_count).
            gone = select.poll()
            gone.register(pipe, 0)  # only that nobody reads it any more
            while not self.stop.is_set() and not self.broken.wait(1):
                self._drain(log)
                if self.ended is not None or gone.poll(0):
                    break
                if time.monotonic() - (self.proved or opened) > CHECK_LATE:
                    why = "silent"
                    break
            if not self.stop.is_set():
                self._set("failed", why if why == "silent" else self._reason(log, why))
        finally:
            with self.writing:
                self.pipe = None
            for held in (pipe, log):
                if held is not None:
                    os.close(held)
            server.close()

    def _reason(self, log, otherwise):
        """Why the engine ended. Its container says so a moment later."""
        for _ in range(20):
            self._drain(log)
            if self.ended is not None or self.stop.wait(0.1):
                break
        return "memory" if self.ended == 137 else otherwise

    def _write(self):
        """The rules, the settings and the pipes. The pipes stay: the engine's side
        already waits on them."""
        files = {
            "check.rules": (CHECK_RULE + TRIAL_RULE).encode(),
            "base.rules": unzipped(self.rules),
            "custom.rules": self.custom.encode(),
            "suricata.yaml": settings_for(self.memory).encode(),
            "empty": b"",
        }
        os.chmod(self.folder, 0o755)
        for name, data in files.items():
            with open(self._path(name + ".new"), "wb") as out:
                out.write(data)
            os.chmod(self._path(name + ".new"), 0o644)
            os.replace(self._path(name + ".new"), self._path(name))
        for name in ("go", "traffic", "log"):
            if not os.path.exists(self._path(name)):
                os.mkfifo(self._path(name))
            os.chmod(self._path(name), 0o666)

    def _go(self):
        """Tell the engine to start. False when nobody listens: it is not installed."""
        end = time.monotonic() + self.ABSENT
        while time.monotonic() < end:
            try:
                pipe = os.open(self._path("go"), os.O_WRONLY | os.O_NONBLOCK)
            except OSError:  # nobody reads
                # A run from before may still be loading, and then waits for packets.
                # An empty stream ends it.
                with contextlib.suppress(OSError):
                    os.close(self._traffic())
                if self.stop.wait(0.5):
                    return False
                continue
            try:
                os.write(pipe, b"go\n")
            finally:
                os.close(pipe)
            return True
        return False

    def _traffic(self):
        """The open pipe for packets. OSError while the engine is not reading it. A
        header and a packet go first: a stream without them blocks it for a minute."""
        frame = check_frames(0)[0]
        start = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1)
        start += struct.pack("<IIII", int(time.time()), 0, len(frame), len(frame))
        pipe = os.open(self._path("traffic"), os.O_WRONLY | os.O_NONBLOCK)
        with contextlib.suppress(OSError, AttributeError):
            import fcntl

            fcntl.fcntl(pipe, fcntl.F_SETPIPE_SZ, 1 << 20)
        try:
            os.write(pipe, start + frame)
        except OSError:
            os.close(pipe)
            raise
        return pipe

    def _loaded(self, log):
        """The open pipe for packets once the engine has read its rules, or None."""
        end, began = time.monotonic() + LOADING, time.monotonic()
        while time.monotonic() < end and not self.stop.is_set():
            self._drain(log)
            try:
                pipe = self._traffic()
                self._drain(log)
                return pipe
            except OSError:
                pass
            if time.monotonic() - began > 3:
                # It waits for the next start already, so this one ended early.
                try:
                    os.close(os.open(self._path("go"), os.O_WRONLY | os.O_NONBLOCK))
                    return None
                except OSError:
                    pass
            self.stop.wait(0.3)
        return None

    def _drain(self, log):
        """Read what the engine says about its rules."""
        text = getattr(self, "_rest", "")
        with contextlib.suppress(BlockingIOError):
            while block := os.read(log, 65536):
                text += block.decode("utf-8", "replace")
        *lines, self._rest = text[-1048576:].split("\n")
        for line in lines:
            if counted := self.LOADED.search(line):
                with self.lock:
                    # Without the three of check.rules.
                    self.loaded = max(0, int(counted[1]) - 3)
                    self.failed = int(counted[2])
            elif ended := self.ENDED.match(line):
                self.ended = int(ended[1])
            elif wrong := self.WRONG.search(line):
                rule = self._custom_rule(int(wrong[2])) if wrong[1] == "custom" else 0
                if rule and len(self.problems) < 50:
                    with self.lock:
                        self.problems.append([rule, getattr(self, "_why", "")])
                self._why = ""
            elif reason := self.REASON.match(line):
                self._why = reason[1]

    def _custom_rule(self, line):
        """The number of the custom rule on this line."""
        found = re.search(r"\bsid:(\d{1,9});", ([""] + self.custom.split("\n"))[line])
        return int(found[1]) if found else 0

    def _listen(self, server):
        skipped = checks = 0
        with contextlib.suppress(OSError, ValueError):
            while True:
                try:
                    s, _ = server.accept()
                except TimeoutError:  # look whether the session closed it
                    continue
                with s, s.makefile("rb") as lines:
                    while line := lines.readline(1 << 20):
                        if key := _match(line):
                            checks += key[0] == CHECK
                            self._count(key)
                        elif about := _statistics(line, checks):
                            self.full += about[0] - skipped
                            skipped = about[0]
                            # Never less than before: the hub reads that as a new start.
                            self.taken = {k: max(v, self.taken.get(k, 0)) for k, v in about[1].items()}  # fmt: skip

    def _count(self, key):
        with self.lock:
            if key[0] == CHECK:
                self.proved = time.monotonic()
                if self.code == "starting":
                    self.code, self.since, self.tries = "running", self.proved, 0
                return
            seen = self.found.get(key)
            if seen is None:
                if len(self.found) >= HELD:
                    self.more += 1
                    return
                seen = self.found[key] = [0, 0]
            seen[0] += 1
            seen[1] = int(time.time())


class Ring:
    """Packets from a card through memory that the system fills by itself (packet_mmap,
    TPACKET_V3). A short pause of this process then loses nothing, and there is no
    system call for each packet. OSError when the system cannot do it."""

    BLOCK = 1024 * 1024
    VERSION, RX_RING = 10, 5  # linux/if_packet.h
    HEAD = struct.Struct("=III")  # status, packets, where the first one is
    PACKET = struct.Struct("=IIIIIIH")  # next, seconds, ns, kept, length, status, start

    def __init__(self, s, size):
        import mmap

        self.s, self.blocks, self.at = s, size, 0
        self.others = 0  # where the card of a packet for somebody else is
        s.setsockopt(SOL_PACKET, self.VERSION, 2)
        frame = 2048
        # A block that is not full is handed over after 20 ms.
        ask = (self.BLOCK, size, frame, self.BLOCK // frame * size, 20, 0, 0)
        s.setsockopt(SOL_PACKET, self.RX_RING, struct.pack("=7I", *ask))
        self.memory = mmap.mmap(s.fileno(), self.BLOCK * size)
        self.poll = select.poll()
        self.poll.register(s, select.POLLIN)

    def read(self, wait):
        """(packet, time) of each packet in the next block. Nothing after `wait`
        seconds without one. OSError when the card is gone."""
        memory, start = self.memory, self.at * self.BLOCK
        status, count, first = self.HEAD.unpack_from(memory, start + 8)
        if not status & 1:
            if any(e & ~select.POLLIN for _, e in self.poll.poll(wait * 1000)):
                raise OSError("card")
            status, count, first = self.HEAD.unpack_from(memory, start + 8)
            if not status & 1:
                return
        at, unpack = start + first, self.PACKET.unpack_from
        for _ in range(count):
            ahead, seconds, ns, kept, _, _, begin = unpack(memory, at)
            # The address of the packet follows its header: the number of the card at
            # 52, and at 58 whom it is for. 3: somebody else. 4: sent by this host.
            kind = memory[at + 58]
            if kind == 3:
                self.others = at + 52
            if kind != 4:
                yield memory[at + begin : at + begin + kept], seconds + ns / 1e9
            at += ahead
        if self.others:
            COPIED[int.from_bytes(memory[self.others : self.others + 4], "little")] = time.monotonic()  # fmt: skip
            self.others = 0
        memory[start + 8 : start + 12] = bytes(4)
        self.at = (self.at + 1) % self.blocks

    def close(self):
        self.memory.close()


class Calls:
    """The same with one system call for each packet, for a small computer."""

    STAMP = 35  # SO_TIMESTAMPNS: when the system got the packet, not when it was read

    def __init__(self, s):
        self.s = s
        with contextlib.suppress(OSError):
            s.setsockopt(socket.SOL_SOCKET, self.STAMP, 1)
        s.setblocking(False)
        self.poll = select.poll()
        self.poll.register(s, select.POLLIN)

    def read(self, wait):
        for i in range(256):
            try:
                frame, extra, _, place = self.s.recvmsg(WHOLE + 1, 64)
            except BlockingIOError:
                if i or not self.poll.poll(wait * 1000):
                    return
                continue
            if place[2] == 3 and i % 64 == 0:  # for somebody else (PACKET_OTHERHOST)
                with contextlib.suppress(OSError):
                    COPIED[socket.if_nametoindex(place[0])] = time.monotonic()
            # 4: sent by this host itself (PACKET_OUTGOING).
            if place[2] != 4:
                yield frame, self._time(extra)

    def _time(self, extra):
        for level, kind, data in extra:
            if level == socket.SOL_SOCKET and kind == self.STAMP and len(data) == 16:
                seconds, ns = struct.unpack("=qq", data)
                return seconds + ns / 1e9
        return time.time()

    def close(self):
        pass


def _source(s):
    if roomy():
        with contextlib.suppress(OSError, ValueError):
            return Ring(s, RING)
        with contextlib.suppress(OSError):
            s.setsockopt(SOL_PACKET, Ring.RX_RING, bytes(28))  # give it back
    return Calls(s)


class Apart:
    """An Observer in a process of its own, so that following every connection does not
    slow down what feeds the engine. Used in place of an Observer."""

    def __init__(self, interface):
        import subprocess

        command = [sys.executable, "-I", os.path.abspath(__file__), "observe", interface]  # fmt: skip
        self.process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)  # fmt: skip
        self.stats = {**Observer().stats, "dropped": 0}
        self.batches: collections.deque = collections.deque(maxlen=60)
        self.code = ""
        threading.Thread(target=self._follow, daemon=True).start()

    def _follow(self):
        out, code = self.process.stdout, "failed"
        with contextlib.suppress(OSError, ValueError, struct.error):
            while True:
                (size,) = struct.unpack("!I", out.read(4))
                report = json.loads(out.read(size))
                if "code" in report:
                    code = report["code"]
                    break
                self.stats = report.get("status", self.stats)
                if "batch" in report:
                    self.batches.append(report["batch"])
        self.code = code

    def frame(self, frame, moment):
        pass

    def sweep(self, moment):
        if self.code:
            raise Problem(self.code)

    def harvest(self, moment):
        return self.batches.popleft() if self.batches else None

    def close(self):
        self.process.kill()
        self.process.wait()


class Nobody:
    """In place of an Observer where only the engine looks at the traffic."""

    batches = ()

    def __init__(self):
        self.stats = {"frames": 0}

    def frame(self, frame, moment):
        # Broadcasts reach every card. They are no sign of a mirror, unless it is a
        # FortiGate's decrypted copy, which is TCP sent to everybody.
        if not frame[0] & 1 or frame[12:14] == b"\x08\x00" and frame[23:24] == b"\6":
            self.stats["frames"] += 1

    def sweep(self, moment):
        pass

    def harvest(self, moment):
        return None


def observe(interface, emit, stop, engine=None, calls=False):
    """Read the copy on one card until told to stop. emit() takes each report."""
    meter = CallMeter() if calls else None
    before_told = (0, 0)
    dropped, recent, wide = 0, collections.deque(), None
    apart = None
    if interface == ALL:
        # For the engine and the calls. Who uses which site is only read from a card that
        # an administrator named for it.
        opened, wide = _listen_wide(calls and engine is None)
        watch = Nobody()
    else:
        opened = _listen(interface)
        if engine is not None and roomy():
            apart = Apart(interface)
        watch = apart or Observer()
    frames = 0
    try:
        with opened as s, contextlib.closing(_source(s)) as source:
            told = sent = time.monotonic()
            status = _status(watch, 0, engine, recent, frames)
            emit({"status": status | ({"calls": meter.status()} if meter else {})})
            wait = 1 if engine is None else 0.2
            while not stop.is_set():
                before = frames
                try:
                    # Soon again while the engine still has to take something.
                    behind = engine is not None and engine.waiting
                    for frame, moment in source.read(0.002 if behind else wait):
                        frames += 1
                        if apart is None:
                            watch.frame(frame, moment)
                        if engine is not None:
                            engine.frame(frame, moment)
                        if meter is not None:
                            meter.frame(frame, moment)
                except OSError:
                    raise Problem("interface") from None
                if frames == before:
                    if not behind:
                        watch.sweep(time.time())
                    if engine is not None:
                        engine.pump()
                tick = time.monotonic()
                if tick - told < STATUS:
                    continue
                told = tick
                if apart is not None:
                    apart.sweep(tick)
                if wide is not None:
                    wide.look()
                if engine is not None:
                    engine.check(time.time())
                    engine.pump()
                with contextlib.suppress(OSError):
                    dropped += struct.unpack("II", s.getsockopt(SOL_PACKET, STATISTICS, 8))[1]  # fmt: skip
                status = _status(watch, dropped, engine, recent, frames)
                if meter is not None:
                    status["calls"] = meter.status()
                    got, gone = (a - b for a, b in zip((frames, dropped), before_told, strict=True))  # fmt: skip
                    meter.reader(got, gone, time.time())
                    before_told = (frames, dropped)
                emit({"status": status})
                full = engine is not None and engine.crowded()
                if tick - sent >= WINDOW or full or (apart and apart.batches):
                    batch = watch.harvest(time.time())
                    if tick - sent >= WINDOW or full:
                        sent = tick
                        if engine is not None and (matches := engine.harvest()):
                            batch = batch or {"id": os.urandom(8).hex(), "at": int(time.time()), "rows": [], "found": []}  # fmt: skip
                            batch["matches"] = matches
                        if meter is not None and (heard := meter.harvest(time.time())):
                            batch = batch or {"id": os.urandom(8).hex(), "at": int(time.time()), "rows": [], "found": []}  # fmt: skip
                            batch["calls"] = heard
                    if batch:
                        emit({"batch": batch})
    finally:
        if apart is not None:
            apart.close()


def _status(watch, dropped, engine, recent, frames=0):
    # A reader apart counts its own losses.
    out = {"dropped": dropped, "frames": frames, **watch.stats}
    if engine is None:
        return out
    # Packets of the last minutes, and how many of them the engine never got or never
    # compared: dropped by the system before they were read, skipped because the engine
    # was behind, or left out by the engine because its memory was full.
    now, about = time.monotonic(), engine.status()
    recent.append((now, frames + dropped, dropped + about["missed"]))
    while recent[0][0] < now - SPAN:
        recent.popleft()
    seen, lost = (recent[-1][i] - recent[0][i] for i in (1, 2))
    return {**out, "engine": {**about, "seen": seen, "lost": lost}}


def _framed(write):
    """An emit() that writes each report with its length in front."""

    def emit(report):
        body = json.dumps(report).encode()
        write(struct.pack("!I", len(body)) + body)

    return emit


def child(interface, calls=False):
    """`python packet_probe.py observe CARD [calls]`: reports on standard output. A process of
    its own, so a busy mirror never holds up the connector's other work."""
    emit = _framed(lambda data: (sys.stdout.buffer.write(data), sys.stdout.flush()))
    try:
        observe(interface, emit, threading.Event(), calls=calls)
    except Problem as problem:
        emit({"code": problem.code})
    except (BrokenPipeError, KeyboardInterrupt):
        sys.stdout = None  # type: ignore[assignment]


class Mirror:
    """The connector's side: keeps a reader running and hands its reports to the hub."""

    QUEUE = 180
    EVERY = 15
    RETRY = 30

    def __init__(self):
        self.lock = threading.Lock()
        self.wanted = None
        self.queue: collections.deque = collections.deque(maxlen=self.QUEUE)
        self.state: dict = {}
        self.told = 0.0
        self.stop = threading.Event()
        # Detection rules: {"sha256", "size", "custom"}, and the folder they are kept in.
        self.rules: dict | None = None
        self.calls = False  # whether calls are measured in the copy (CallMeter)
        self.folder: str | None = None
        self.using = ""  # the checksum of the rules the engine got
        self.refused = ""  # rules it could not start with

    @staticmethod
    def detection(value):
        """The rules the hub names, or None for off. ValueError for anything else."""
        rules = value.get("intrusion") if isinstance(value, dict) else None
        if rules is None:
            return None
        rules = rules if isinstance(rules, dict) else {}
        sha, size, custom = (rules.get(k) for k in ("sha256", "size", "custom"))
        if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{64}", sha):
            raise ValueError("intrusion")
        if type(size) is not int or not 0 < size <= RULES:
            raise ValueError("intrusion")
        if not isinstance(custom, str) or len(custom.encode()) > CUSTOM:
            raise ValueError("intrusion")
        return {"sha256": sha, "size": size, "custom": custom}

    @staticmethod
    def settings(value):
        """The card the hub names, or None for off. ValueError for anything else."""
        if value is None:
            return None
        name = value.get("interface") if isinstance(value, dict) else None
        if name != ALL and (not isinstance(name, str) or not IFACE.fullmatch(name)):
            raise ValueError("decrypted")
        return name

    def missing(self):
        """The rules to download from the hub, or None."""
        with self.lock:
            rules = self.rules
            if rules is None or self.wanted is None or self.folder is None:
                return None
        return None if self._packed(rules) else rules

    def store(self, rules, data):
        """Keep downloaded rules and start again with them. ValueError when damaged."""
        if hashlib.sha256(data).hexdigest() != rules["sha256"]:
            raise ValueError("rules")
        unzipped(data)
        assert self.folder is not None
        os.makedirs(self.folder, exist_ok=True)
        path = os.path.join(self.folder, rules["sha256"] + ".gz")
        with open(path + ".new", "wb") as out:
            out.write(data)
        os.replace(path + ".new", path)
        keep = {self._good(), rules["sha256"]}
        for name in os.listdir(self.folder):
            if name.endswith((".gz", ".new")) and name.partition(".")[0] not in keep:
                with contextlib.suppress(OSError):
                    os.unlink(os.path.join(self.folder, name))
        with self.lock:
            interface, same = self.wanted, self.rules == rules
        if same and interface is not None:
            self.configure(interface, rules, again=True, calls=self.calls)

    def _good(self):
        """The checksum of the last rules that passed a self-check, or an empty text."""
        try:
            with open(os.path.join(self.folder or "", "good"), encoding="ascii") as f:
                sha = f.read(65).strip()
        except (OSError, ValueError):
            return ""
        return sha if re.fullmatch(r"[0-9a-f]{64}", sha) else ""

    def _packed(self, rules):
        if self.folder is None:
            return None
        try:
            with open(os.path.join(self.folder, rules["sha256"] + ".gz"), "rb") as f:
                data = f.read(RULES + 1)
        except OSError:
            return None
        return data if hashlib.sha256(data).hexdigest() == rules["sha256"] else None

    def _choose(self, rules):
        """The packed rules to run: the ones the hub names, or the last good ones while
        those are not here yet or did not start."""
        good = {"sha256": self._good()}
        order = [good, rules] if rules["sha256"] == self.refused else [rules, good]
        for one in order:
            if one["sha256"] and (packed := self._packed(one)):
                self.using = one["sha256"]
                return packed
        return None

    def _judge(self, engine):
        """Remember rules that work. Go back to them when newer ones do not start."""
        good = self._good()
        if engine.get("code") == "running" and self.using != good:
            path = os.path.join(self.folder or "", "good")
            with contextlib.suppress(OSError):
                with open(path + ".new", "w", encoding="ascii") as out:
                    out.write(self.using)
                os.replace(path + ".new", path)
        elif engine.get("tries", 0) >= 2 and good and self.using != good:
            self.refused = self.using
            raise Problem("rules")

    def configure(self, interface, rules=None, again=False, calls=False):
        with self.lock:
            same = (interface, rules, calls) == (self.wanted, self.rules, self.calls)
            if same and not again:
                return
            self.rules, self.calls = rules, calls
            self.stop.set()
            self.wanted, self.told = interface, 0.0
            self.state = {"code": "starting"}
            if interface is None:
                self.queue.clear()
                return
            self.stop = threading.Event()
            threading.Thread(target=self._run, args=(interface, self.stop), daemon=True).start()  # fmt: skip

    def _run(self, interface, stop):
        soon = time.monotonic() + 60
        while not stop.is_set():
            try:
                self._session(interface, stop)
                code = "failed"
            except Problem as problem:
                code = problem.code
                if code == "rules":
                    continue  # at once, with the last good ones
            except Exception:  # noqa: BLE001 - said as "failed", tried again
                code = "failed"
            with self.lock:
                if stop.is_set():
                    return
                if self.state.get("code") != code:
                    self.told = 0.0
                self.state = {"code": code}
            # "running": the reader of a moment ago has not let go of the card yet.
            stop.wait(min(2, self.RETRY) if code == "running" and time.monotonic() < soon else self.RETRY)  # fmt: skip

    def _session(self, interface, stop):
        if not sys.platform.startswith("linux"):
            raise Problem("windows" if sys.platform == "win32" else "system")
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(STATUS * 6)
                s.connect(os.getenv("CONNECTOR_CAPTURE_SOCKET", SOCKET))
                ask = {"op": "observe", "interface": interface, "calls": self.calls}
                rules = self.rules
                packed = self._choose(rules) if rules else None
                memory = self._engine_memory()
                if rules and packed:
                    custom = rules["custom"].encode()
                    ask |= {
                        "rules": len(packed),
                        "custom": len(custom),
                        "memory": memory,
                    }
                s.sendall(json.dumps(ask).encode() + b"\n")
                head, _ = struct.unpack("!II", _receive(s, 8))
                answer = json.loads(_receive(s, min(head, 65536)))
                if answer.get("code") == "interface" and interface == ALL:
                    raise Problem("old")  # a helper from before this name
                if "code" in answer:
                    # A helper from before this feature does not know the request.
                    raise Problem("old" if answer["code"] == "failed" else answer["code"])  # fmt: skip
                if packed and answer.get("rules"):
                    s.sendall(packed + custom)
                self._follow(lambda n: _receive(s, n), stop)
                return
        except (FileNotFoundError, ConnectionRefusedError, PermissionError):
            pass
        except (OSError, ValueError):
            raise Problem("failed") from None
        self._child(interface, stop)

    @staticmethod
    def _engine_memory():
        try:
            with open(os.getenv("CONNECTOR_IDS_MEMORY", MEMORY_FILE), encoding="ascii") as f:  # fmt: skip
                return _memory(int(f.read(20)))
        except (OSError, ValueError):
            return MEMORY

    def _child(self, interface, stop):
        import subprocess

        command = [sys.executable, "-I", os.path.abspath(__file__), "observe", interface, *(["calls"] if self.calls else [])]  # fmt: skip
        with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as p:  # fmt: skip

            def read(count):
                data = p.stdout.read(count)
                if len(data) < count:
                    raise Problem("failed")
                return data

            try:
                self._follow(read, stop)
            finally:
                p.kill()

    def _follow(self, read, stop):
        while not stop.is_set():
            (size,) = struct.unpack("!I", read(4))
            if size > TOTAL:
                raise Problem("failed")
            report = json.loads(read(size))
            if "code" in report:
                raise Problem(str(report["code"]))
            with self.lock:
                if stop.is_set():
                    return
                if "batch" in report:
                    self.queue.append(report["batch"])
                if "status" in report:
                    if self.state.get("code") != "reading":
                        self.told = 0.0
                    self.state = {"code": "reading", **report["status"]}
                    if self.calls and "calls" not in self.state:
                        # A helper from before calls were measured.
                        self.state["calls"] = {"code": "old"}
                    if self.rules and "engine" in self.state:
                        self.state["engine"]["rules"] = self.using
                        self._judge(self.state["engine"])

    def message(self):
        """What the next exchange carries, or None. A batch stays until delivered()."""
        with self.lock:
            if self.wanted is None:
                return None
            out: dict = {}
            if self.queue:
                out = {"batch": self.queue[0], "clock": int(time.time())}
            if not self.told or time.monotonic() - self.told >= self.EVERY:
                out["status"] = {**self.state, "interface": self.wanted}
            return out or None

    def delivered(self, sent):
        with self.lock:
            if "batch" in sent and self.queue and self.queue[0] is sent["batch"]:
                self.queue.popleft()
            if "status" in sent:
                self.told = time.monotonic()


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


def _answer(s, busy, reading, hearing):
    """Serve one request in the helper. It takes nothing but settings() fields and
    the name of a card."""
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
        elif request.get("op") == "observe":
            _observed(s, request, reading)
            return
        elif request.get("op") == "lan":
            _lan_served(s, hearing)
            return
        else:
            raise Problem("failed")
    except Problem as problem:
        answer = {"code": problem.code}
    except (ValueError, TypeError, AttributeError):
        answer = {"code": "failed"}
    head = json.dumps(answer).encode()
    s.settimeout(30)
    s.sendall(struct.pack("!II", len(head), len(body)) + head + body)


def _observed(s, request, reading):
    """Read a decrypted copy for as long as the connector stays on the line. With
    "rules" it sends detection rules after the answer (Engine)."""
    interface, engine = request.get("interface"), None
    sizes = [request.get("rules", 0), request.get("custom", 0)]
    if any(type(n) is not int or n < 0 for n in sizes) or sizes[0] > RULES or sizes[1] > CUSTOM:  # fmt: skip
        raise Problem("failed")
    if not reading.acquire(blocking=False):
        raise Problem("running")
    try:
        # A wrong card is an answer, not a broken line.
        (_listen_wide()[0] if interface == ALL else _listen(interface)).close()
        head = json.dumps({"rules": True} if sizes[0] else {}).encode()
        s.settimeout(30)
        s.sendall(struct.pack("!II", len(head), 0) + head)
        if sizes[0]:
            rules, custom = _receive(s, sizes[0]), _receive(s, sizes[1])
            engine = Engine(rules, custom.decode("utf-8", "replace"), memory=_memory(request.get("memory")))  # fmt: skip
        try:
            observe(interface, _framed(s.sendall), threading.Event(), engine, request.get("calls") is True)  # fmt: skip
        except Problem as problem:
            _framed(s.sendall)({"code": problem.code})
    finally:
        if engine is not None:
            engine.close()
        reading.release()


def helper(path=SOCKET, ready=None):
    """Serve captures to the connector on this host until stopped."""
    with contextlib.suppress(FileNotFoundError):
        os.unlink(path)
    busy, reading, hearing = (threading.Lock() for _ in range(3))
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        server.bind(path)
        # Any user may connect; _answer reads who it is from the kernel.
        os.chmod(path, 0o666)
        server.listen(8)
        if ready is not None:
            ready.set()

        def one(s):
            with s, contextlib.suppress(OSError):
                _answer(s, busy, reading, hearing)

        while True:
            s, _ = server.accept()
            threading.Thread(target=one, args=(s,), daemon=True).start()


def sources():
    """What this host can capture on, for the console. wide: it knows ALL."""
    if sys.platform == "win32":
        return {"ready": False, "reason": "windows", "interfaces": []}
    if not sys.platform.startswith("linux"):
        return {"ready": False, "reason": "system", "interfaces": []}
    try:
        answer, _ = _ask({"op": "list"}, 3)
        return {"ready": True, "reason": None, "wide": True, "interfaces": answer["interfaces"]}  # fmt: skip
    except (OSError, ValueError, KeyError, ConnectionError):
        pass
    try:
        _open().close()
        return {"ready": True, "reason": None, "wide": True, "interfaces": cards()}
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
    if sys.argv[1:] == ["helper"]:
        helper()
    elif sys.argv[1:2] == ["observe"] and sys.argv[3:] in ([], ["calls"]):
        child(sys.argv[2], sys.argv[3:] == ["calls"])
    else:
        sys.exit("Usage: python packet_probe.py helper | observe CARD [calls]")
