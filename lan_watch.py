"""What the connector's computer hears on its own network port: DHCP servers, who
answers for which address, and switches. Security › DHCP and ARP shows it.

packet_probe.lan opens the sockets, in the capture service or in this process, and hands
over raw frames. Everything that reads them is here, so a connector update brings it.

- DHCP servers: every ten minutes one question "who gives out addresses?" goes out in
  each VLAN this computer can reach. No offer is accepted. Requests of other clients name
  the server they chose.
- ARP: who says that it has which address, and the answers to questions about the
  addresses the server names (gateways, managed devices, DHCP and DNS servers).
- Switches: LLDP, CDP and spanning tree of whatever is at the other end of the cable.

A switch passes on what is meant for everybody and nothing else, so two clients that only
talk to each other are not heard here. Nothing is written to disk. No password is used.
"""

import contextlib
import ipaddress
import json
import os
import socket
import struct
import sys
import threading
import time

import packet_probe

ASK_DHCP = 600  # seconds between two questions for DHCP servers
ASK_ARP = 60
REPORT = 60  # seconds between two reports with news
CALM = 300  # and without
RETRY = 60
KEEP = 900  # seconds an answer counts as current
SERVERS, PAIRS, SWITCHES, VLANS = 100, 2000, 50, 200
ADDRESSES = 256
CLIENTS = 50
ANSWERS = {2: "offer", 5: "ack"}


def settings(value):
    """What the server asks for: {"ask": bool, "addresses": [[ip, VLAN tag or None]]},
    or None for off. ValueError for anything else."""
    if value is None:
        return None
    if not isinstance(value, dict) or type(value.get("ask")) is not bool:
        raise ValueError("watch")
    rows = value.get("addresses")
    if not isinstance(rows, list) or len(rows) > ADDRESSES:
        raise ValueError("watch")
    out = []
    for row in rows:
        if not isinstance(row, list) or len(row) != 2:
            raise ValueError("watch")
        ip, tag = row
        if tag is not None and (type(tag) is not int or not 1 <= tag <= 4094):
            raise ValueError("watch")
        out.append([str(ipaddress.IPv4Address(ip)), tag])
    return {"ask": value["ask"], "addresses": out}


def words(value, limit=100):
    text = value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)
    return "".join(ch for ch in text if ch.isprintable()).strip()[:limit] or None


def _mac(data):
    return data.hex(":") if len(data) == 6 and any(data) and not data[0] & 1 else None


def _ip(data):
    return socket.inet_ntoa(data) if len(data) == 4 and any(data) else None


# ------------------------------------------------------------------ reading frames


def read_arp(frame):
    """(address, MAC address) that the sender of an ARP packet says it has."""
    if len(frame) < 42 or frame[14:20] != b"\0\1\x08\0\6\4":
        return None
    mac, ip = _mac(frame[22:28]), _ip(frame[28:32])
    return (ip, mac) if ip and mac else None


def read_dhcp(frame):
    """What a DHCP message says about its server, or None.

    "mac" only when the server itself sent the frame: an answer that a relay passed on
    comes from the relay."""
    size = (frame[14] & 15) * 4
    at = 14 + size + 8
    if len(frame) < at + 240 or frame[at + 236 : at + 240] != b"\x63\x82\x53\x63":
        return None
    options: dict[int, bytes] = {}
    place = at + 240
    while place + 1 < len(frame) and frame[place] != 255:
        if frame[place] == 0:
            place += 1
            continue
        code, length = frame[place], frame[place + 1]
        options.setdefault(code, frame[place + 2 : place + 2 + length])
        place += 2 + length
    server, kind = _ip(options.get(54, b"")), options.get(53, b"\0")[:1]
    if not server or not kind:
        return None
    if frame[at] == 1:
        client = _mac(frame[at + 28 : at + 34])
        return {"server": server, "client": client} if kind[0] == 3 and client else None
    if frame[at] != 2 or kind[0] not in ANSWERS:
        return None
    direct = frame[at + 24 : at + 28] == bytes(4) and _ip(frame[26:30]) == server
    return {
        "server": server,
        "mac": _mac(frame[6:12]) if direct else None,
        "router": _ip(options.get(3, b"")[:4]),
        "dns": [x for i in (0, 4, 8) if (x := _ip(options.get(6, b"")[i : i + 4]))],
    }


LLDP_ROLES = {0x04: "bridge", 0x08: "access-point", 0x10: "router", 0x20: "telephone", 0x80: "station"}  # fmt: skip
CDP_ROLES = {0x01: "router", 0x02: "bridge", 0x08: "bridge", 0x10: "station", 0x80: "telephone"}  # fmt: skip


def read_lldp(frame):
    found: dict = {"via": "LLDP", "mac": _mac(frame[6:12]), "roles": []}
    at = 14
    while at + 2 <= len(frame):
        (head,) = struct.unpack_from("!H", frame, at)
        kind, size = head >> 9, head & 511
        data = frame[at + 2 : at + 2 + size]
        at += 2 + size
        if kind == 0 or len(data) < size:
            break
        if kind == 1 and data[:1] == b"\4":
            found["mac"] = _mac(data[1:7]) or found["mac"]
        elif kind == 2:
            port = data[1:]
            found["port"] = _mac(port) if data[:1] == b"\3" else words(port)
        elif kind == 5:
            found["name"] = words(data)
        elif kind == 6:
            found["model"] = words(data)
        elif kind == 7 and size >= 4:
            (enabled,) = struct.unpack_from("!H", data, 2)
            found["roles"] = [name for bit, name in LLDP_ROLES.items() if enabled & bit]
        elif kind == 8 and data[:2] == b"\5\1":
            found["ip"] = _ip(data[2:6])
        elif kind == 127 and data[:4] == b"\x00\x80\xc2\x01" and size == 6:
            found["vlan"] = struct.unpack_from("!H", data, 4)[0] or None
    return found


def read_cdp(data, source):
    found: dict = {"via": "CDP", "mac": source, "roles": []}
    at = 4
    while at + 4 <= len(data):
        kind, size = struct.unpack_from("!HH", data, at)
        value = data[at + 4 : at + size]
        if size < 4 or len(value) < size - 4:
            break
        at += size
        if kind == 1:
            found["name"] = words(value)
        elif kind == 2 and value[4:9] == b"\1\1\xcc\0\4":
            found["ip"] = _ip(value[9:13])
        elif kind == 3:
            found["port"] = words(value)
        elif kind == 4 and len(value) == 4:
            (bits,) = struct.unpack("!I", value)
            roles = {name for bit, name in CDP_ROLES.items() if bits & bit}
            found["roles"] = sorted(roles)
        elif kind == 6:
            found["model"] = words(value)
        elif kind == 10 and len(value) == 2:
            found["vlan"] = struct.unpack("!H", value)[0] or None
    return found


def read_tree(data):
    """{"root", "mac"} of a spanning tree message: the switch that leads the tree, and
    the one that sent this."""
    if len(data) < 35 or data[:2] != b"\0\0" or data[3] not in (0, 2):
        return None
    root, sender = _mac(data[7:13]), _mac(data[19:25])
    return {"via": "STP", "root": root, "mac": sender} if root and sender else None


def read_switch(frame):
    """What a switch says about itself in this frame, or None."""
    (kind,) = struct.unpack_from("!H", frame, 12)
    if kind == 0x88CC:
        return read_lldp(frame)
    if kind >= 0x0600:
        return None
    data = frame[14 : 14 + kind]
    if data[:3] == b"\x42\x42\x03":
        return read_tree(data[3:])
    if data[:6] != b"\xaa\xaa\x03\x00\x00\x0c" or len(data) < 8:
        return None
    code = struct.unpack_from("!H", data, 6)[0]
    if code == 0x2000:
        return read_cdp(data[8:], _mac(frame[6:12]))
    return read_tree(data[8:]) if code == 0x010B else None


# ------------------------------------------------------------------ the watcher


def _put(held, key, value, limit):
    """Keep the newest ``limit``: whoever forges packets cannot fill the memory."""
    held.pop(key, None)
    held[key] = value
    while len(held) > limit:
        held.pop(next(iter(held)))


class Heard:
    """What was heard lately."""

    def __init__(self):
        self.cards: list = []
        self.vlans: dict = {}  # (card, tag) -> last
        self.servers: dict = {}  # (server, MAC, card, tag) -> facts
        self.pairs: dict = {}  # (ip, MAC) -> (last, card, tag)
        self.switches: dict = {}  # (card, via, name or MAC) -> facts
        self.lost = 0

    def frame(self, card, tag, frame, t):
        (kind,) = struct.unpack_from("!H", frame, 12)
        if kind in (0x0800, 0x0806):
            _put(self.vlans, (card, tag), t, VLANS)
        if kind == 0x0806:
            if pair := read_arp(frame):
                _put(self.pairs, pair, (t, card, tag), PAIRS)
        elif kind == 0x0800:
            if said := read_dhcp(frame):
                self._server(card, tag, said, t)
        elif said := read_switch(frame):
            key = (card, said["via"], said.get("name") or said["mac"])
            _put(self.switches, key, {**said, "card": card, "tag": tag, "at": t}, SWITCHES)  # fmt: skip

    def _server(self, card, tag, said, t):
        if client := said.get("client"):
            # A client names the server but not where it is.
            key = (said["server"], None, card, tag)
            old = self.servers.get(key, {})
            clients = {**old.get("clients", {}), client: t}
            newest = sorted(clients.items(), key=lambda x: -x[1])[:CLIENTS]
            _put(self.servers, key, {**old, "at": t, "clients": dict(newest)}, SERVERS)
            return
        key = (said["server"], said["mac"], card, tag)
        old = self.servers.get(key, {})
        facts = {"at": t, "answered": t, "router": said["router"], "dns": said["dns"]}
        _put(self.servers, key, {**old, **facts}, SERVERS)

    def report(self, t):
        for held, when in (
            (self.vlans, lambda x: x),
            (self.servers, lambda x: x["at"]),
            (self.pairs, lambda x: x[0]),
            (self.switches, lambda x: x["at"]),
        ):
            for key in [k for k, v in held.items() if when(v) < t - KEEP]:
                del held[key]
        return {
            "at": int(t),
            "cards": self.cards,
            "vlans": [[card, tag] for card, tag in self.vlans],
            "servers": [
                {
                    "ip": ip,
                    "mac": mac,
                    "vlan": tag,
                    "at": int(x["at"]),
                    "answered": bool(x.get("answered")),
                    "router": x.get("router"),
                    "dns": x.get("dns") or [],
                    "clients": [
                        m for m, at in x.get("clients", {}).items() if at >= t - KEEP
                    ],
                }
                for (ip, mac, _, tag), x in self.servers.items()
            ],
            "pairs": [[ip, mac, tag] for (ip, mac), (_, _, tag) in self.pairs.items()],
            "switches": [
                {k: v for k, v in x.items() if k != "at"}
                for x in self.switches.values()
            ],
            "lost": self.lost,
        }


def questions(cards, vlans, addresses):
    """(places to look for DHCP servers, ARP questions). A place is where this computer
    has an address, or a VLAN that was heard on the same cable."""
    places = [(c["name"], p[0]) for c in cards for p in c["places"]]
    trunks = {c["name"] for c in cards if c["places"]}
    places += [(card, tag) for card, tag in vlans if card in trunks and tag]
    dhcp = [{"ask": "dhcp", "card": n, "vlan": v} for n, v in dict.fromkeys(places)]
    arp = []
    for ip, tag in addresses:
        near = [
            (c["name"], p[0])
            for c in cards
            for p in c["places"]
            if p[1] != ip
            and p[2]
            and ipaddress.ip_address(ip)
            in ipaddress.ip_network(f"{p[1]}/{p[2]}", strict=False)
        ]
        if not near and tag:
            near = [(card, tag) for card, seen in vlans if seen == tag and card in trunks]  # fmt: skip
        arp += [{"ask": "arp", "card": n, "vlan": v, "ip": ip} for n, v in near[:2]]
    return dhcp[:40], arp


class Watch:
    """Listens in a thread and hands its reports to the hub."""

    def __init__(self):
        self.lock = threading.Lock()
        self.wanted = None
        self.stop = threading.Event()
        self.heard = Heard()
        self.code = "off"
        self.told = 0.0
        self.last: dict = {}
        self.due = {"dhcp": 0.0, "arp": 0.0}

    def configure(self, wanted):
        with self.lock:
            before, self.wanted = self.wanted, wanted
            if (before is None) == (wanted is None):
                return
            self.stop.set()
            self.told = 0.0
            if wanted is None:
                self.code, self.heard = "off", Heard()
                return
            self.code, self.stop = "starting", threading.Event()
            self.due = {"dhcp": 0.0, "arp": 0.0}
            threading.Thread(target=self._run, args=(self.stop,), daemon=True).start()

    def _run(self, stop):
        while not stop.is_set():
            try:
                self._session(stop)
                code = "failed"
            except packet_probe.Problem as problem:
                code = problem.code
            except Exception:  # noqa: BLE001 - said as "failed", tried again
                code = "failed"
            with self.lock:
                if stop.is_set():
                    return
                if self.code != code:
                    self.told = 0.0
                self.code = code
            stop.wait(RETRY)

    def _session(self, stop):
        if not sys.platform.startswith("linux"):
            raise packet_probe.Problem("windows" if sys.platform == "win32" else "system")  # fmt: skip
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(30)
            s.connect(os.getenv("CONNECTOR_CAPTURE_SOCKET", packet_probe.SOCKET))
        except OSError:  # no capture service: with the right to it, listen from here
            s.close()
            packet_probe.lan(lambda r: self._take(r, stop), self._questions, stop)
            return
        with s:
            try:
                s.sendall(b'{"op":"lan"}\n')
                head, _ = struct.unpack("!II", packet_probe._receive(s, 8))
                answer = json.loads(packet_probe._receive(s, min(head, 65536)))
                if "code" in answer:
                    # A capture service from before this feature does not know the word.
                    code = answer["code"]
                    raise packet_probe.Problem("old" if code == "failed" else code)
                while not stop.is_set():
                    (size,) = struct.unpack("!I", packet_probe._receive(s, 4))
                    if size > packet_probe.TOTAL:
                        raise packet_probe.Problem("failed")
                    report = json.loads(packet_probe._receive(s, size))
                    if "code" in report:
                        raise packet_probe.Problem(str(report["code"]))
                    self._take(report, stop)
                    for ask in self._questions():
                        s.sendall(json.dumps(ask).encode() + b"\n")
            except (OSError, ValueError):
                raise packet_probe.Problem("failed") from None

    def _take(self, report, stop):
        t = time.time()
        with self.lock:
            if stop.is_set():
                return
            if self.code != "listening":
                self.code, self.told = "listening", 0.0
            self.heard.cards = report["cards"]
            self.heard.lost += report["lost"]
            for card, tag, data in report["frames"]:
                with contextlib.suppress(struct.error, IndexError, ValueError):
                    self.heard.frame(card, tag, bytes.fromhex(data), t)

    def _questions(self):
        with self.lock:
            wanted = self.wanted
            if not wanted or not wanted["ask"]:
                return []
            dhcp, arp = questions(
                self.heard.cards, list(self.heard.vlans), wanted["addresses"]
            )
            out, tick = [], time.monotonic()
            for kind, asks, every in (("dhcp", dhcp, ASK_DHCP), ("arp", arp, ASK_ARP)):
                if asks and tick >= self.due[kind]:
                    self.due[kind] = tick + every
                    out += asks
            return out

    def message(self):
        """What the next exchange carries, or None."""
        with self.lock:
            tick = time.monotonic()
            if self.code == "off" or (self.told and tick - self.told < REPORT):
                return None
            out = {"code": self.code}
            if self.code == "listening":
                out |= self.heard.report(time.time())
            # ARP answers alone can wait: the server compares them every five minutes.
            if (
                self.told
                and tick - self.told < CALM
                and self._news(out) == self._news(self.last)
            ):
                return None
            return out

    @staticmethod
    def _news(report):
        return (
            report.get("code"),
            {(x["ip"], x["mac"], x["vlan"]) for x in report.get("servers", [])},
            {(x["via"], x["mac"], x.get("name")) for x in report.get("switches", [])},
        )

    def delivered(self, sent):
        with self.lock:
            self.told, self.last = time.monotonic(), sent
