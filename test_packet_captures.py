"""Troubleshooting > Packet capture: reading packets, the Linux capture and its helper,
Embedded Packet Capture on a simulated Catalyst, and the path from the console through
a connector's exchange. No real device is involved."""

import asyncio
import contextlib
import json
import socket
import struct
import sys
import threading
import time

import pytest

import packet_captures
import packet_probe as probe
import site_jobs
from conftest import site_exchange
from test_app import device, login
from test_connectors import EMPTY, SITE
from test_receiver_ports import paired

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ1Ck1fSx0XbQ1n8gkM7ZKUUNF8hO1mM0lDkL3Yk2v5L"
JOB = {"seconds": 5, "packets": 100, "length": 128, "protocol": "any"}
linux = pytest.mark.skipif(sys.platform != "linux", reason="Linux packet sockets")


def ethernet(kind, body, tag=None):
    head = bytes.fromhex("02000000000b02000000000a")
    if tag is not None:
        head += struct.pack("!HH", 0x8100, tag)
    return head + struct.pack("!H", kind) + body


def ipv4(number, body, src="192.0.2.10", dst="192.0.2.20"):
    size = 20 + len(body)
    head = struct.pack("!BBHHHBBH", 0x45, 0, size, 1, 0, 64, number, 0)
    return head + socket.inet_aton(src) + socket.inet_aton(dst) + body


def udp(source, target, data=b"x" * 40, **ends):
    head = struct.pack("!HHHH", source, target, 8 + len(data), 0)
    return ethernet(0x0800, ipv4(17, head + data, **ends))


SYN = ethernet(
    0x0800, ipv4(6, struct.pack("!HHIIBBHHH", 50000, 443, 1, 0, 0x50, 2, 0, 0, 0))
)
ARP = ethernet(
    0x0806,
    struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1)
    + bytes.fromhex("02000000000a")
    + socket.inet_aton("192.0.2.10")
    + bytes(6)
    + socket.inet_aton("192.0.2.1"),
)


def sql(text, **values):
    import db

    with db.engine.begin() as c:
        r = db.run(c, text, **values)
        return r.mappings().all() if r.returns_rows else r.rowcount


# ------------------------------------------------------------------ packets


def test_reads_the_usual_packets():
    seen = probe.decode(udp(50000, 53))
    assert (seen["src"], seen["dst"]) == ("192.0.2.10", "192.0.2.20")
    assert seen["protocol"] == "DNS" and seen["info"] == "UDP 50000 to 53"
    assert probe.decode(SYN)["info"] == "TCP 50000 to 443 [SYN]"
    assert probe.decode(ARP)["info"] == "Who has 192.0.2.1?"
    tagged = probe.decode(ethernet(0x0800, ipv4(1, b"\x08" + bytes(7)), tag=30))
    assert tagged["vlan"] == 30 and tagged["info"] == "Echo request"
    six = bytes.fromhex("6000000000203aff") + bytes(15) + b"\x01" + bytes(15) + b"\x02"
    assert probe.decode(ethernet(0x86DD, six + b"\x87" + bytes(31)))["info"] == (
        "Neighbor solicitation"
    )


def test_a_cut_or_strange_packet_never_fails():
    for whole in (SYN, ARP, udp(68, 67), ethernet(0x86DD, bytes(60)), bytes(80)):
        for size in range(len(whole)):
            assert isinstance(probe.decode(whole[:size])["protocol"], str)


@pytest.mark.parametrize(
    ("more", "passing"),
    [
        ({}, {"dns", "syn", "arp"}),
        ({"protocol": "udp"}, {"dns"}),
        ({"protocol": "arp"}, {"arp"}),
        ({"protocol": "icmp"}, set()),
        ({"port": 443}, {"syn"}),
        ({"host": "192.0.2.20"}, {"dns", "syn"}),
        ({"host": "192.0.2.1"}, {"arp"}),
        ({"host": "0200.0000.000A"}, {"dns", "syn", "arp"}),
        ({"host": "192.0.2.20", "port": 53}, {"dns"}),
    ],
)
def test_filter_matches_both_directions(more, passing):
    job = probe.settings(JOB | more)
    frames = {"dns": udp(50000, 53), "syn": SYN, "arp": ARP}
    assert {n for n, f in frames.items() if probe.wanted(f, job)} == passing
    if more.get("host") == "192.0.2.20":
        back = udp(53, 50000, src="192.0.2.20", dst="192.0.2.10")
        assert probe.wanted(back, job)


@pytest.mark.parametrize(
    "wrong",
    [
        {"seconds": 61},
        {"seconds": True},
        {"packets": 0},
        {"length": 100},
        {"protocol": "tcp any any"},
        {"port": 0},
        {"port": 53, "protocol": "arp"},
        {"host": "any\nreload"},
        {"host": "192.0.2.0/24"},
    ],
)
def test_settings_are_checked(wrong):
    with pytest.raises(ValueError):
        probe.settings(JOB | wrong)


def test_file_round_trip_and_damage():
    packets = [(1_700_000_000_123_456, 1500, SYN), (1_700_000_001_000_000, 82, ARP)]
    body = probe.pcap(packets, 128)
    assert body[:4] == bytes.fromhex("d4c3b2a1") and probe.read_pcap(body) == packets
    for bad in (b"", b"x" * 40, body[:-1], body + b"1234"):
        with pytest.raises(ValueError):
            probe.read_pcap(bad)


# ------------------------------------------------------------------ network card


@linux
def test_captures_real_traffic_through_the_helper(tmp_path, monkeypatch):
    import os

    try:
        probe._open().close()
    except probe.Problem:
        pytest.skip("needs CAP_NET_RAW")
    path, ready = str(tmp_path / "c.sock"), threading.Event()
    monkeypatch.setenv("CONNECTOR_CAPTURE_SOCKET", path)
    monkeypatch.setattr(probe, "CLIENTS", (os.getuid(),))
    threading.Thread(target=probe.helper, args=(path, ready), daemon=True).start()
    assert ready.wait(5)
    assert probe.sources()["ready"]
    stop = threading.Event()

    def talk():
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            while not stop.wait(0.02):
                s.sendto(b"x" * 300, ("127.0.0.1", 40053))
                s.sendto(b"y", ("127.0.0.1", 40054))

    threading.Thread(target=talk, daemon=True).start()
    try:
        job = probe.settings(JOB | {"packets": 10, "port": 40053})
        body, details = probe.capture_card("lo", job)
        with pytest.raises(probe.Problem) as gone:
            probe.capture_card("none0", job)
        assert gone.value.code == "interface"
        # Somebody else on the host gets no answer.
        monkeypatch.setattr(probe, "CLIENTS", (4242,))
        with pytest.raises(probe.Problem):
            probe.capture_card("lo", job)
    finally:
        stop.set()
    packets = probe.read_pcap(body)
    assert len(packets) == 10 and details["stopped"] == "packets"
    assert all(size == 342 and len(frame) == 128 for _, size, frame in packets)
    assert abs(packets[0][0] / 1e6 - time.time()) < 30


@linux
def test_without_permission(monkeypatch, tmp_path):
    monkeypatch.setenv("CONNECTOR_CAPTURE_SOCKET", str(tmp_path / "none"))

    def refuse(*a):
        raise probe.Problem("permission")

    monkeypatch.setattr(probe, "_open", refuse)
    assert probe.sources() == {
        "ready": False,
        "reason": "permission",
        "interfaces": [],
    }
    job = JOB | {"source": "connector", "interface": "eth0"}
    assert asyncio.run(probe.run_capture(job)) == {"code": "permission"}


# ------------------------------------------------------------------ Catalyst


def dump(frame):
    """As in the "show monitor capture file ... dump" example of Cisco's guide."""
    lines = []
    for at in range(0, len(frame), 16):
        part = frame[at : at + 16]
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in part)
        lines.append(f"{at:04x}  {part.hex(' '):<47}   {text}")
    return "\n".join(lines) + "\n\n"


class Catalyst:
    """EXEC mode of a Catalyst 9000, as far as a capture needs it."""

    def __init__(self, frames=(), other="", refuse="", keep=False, privileged=True):
        self.frames, self.other, self.refuse = frames, other, refuse
        self.keep, self.mark = keep, "#" if privileged else ">"
        self.sent, self.exists, self.running = [], False, False
        self.waiting = asyncio.Queue()
        self.stdin = self.stdout = self
        self.answer("\r\nWelcome\r\n")

    def answer(self, text):
        whole = text.replace("\n", "\r\n") + f"dc1-core.9300{self.mark}"
        for at in range(0, len(whole), 1000):
            self.waiting.put_nowait(whole[at : at + 1000])

    async def read(self, size):
        return await self.waiting.get()

    def write(self, text):
        line = text.strip()
        self.sent.append(line)
        self.answer(line + "\n" + self.reply(line))

    def reply(self, line):
        if self.refuse and self.refuse in line:
            return "Unable to activate Capture.\n"
        if line == "show monitor capture":
            state = "Active" if self.running else "Inactive"
            own = f"Status Information for Capture STRATUM\n   Status : {state}\n"
            return self.other + (own if self.exists else "")
        if line == "no monitor capture STRATUM":
            self.exists = self.exists and self.keep
        elif line.endswith(" both"):
            self.exists = True
        elif line.endswith(" start"):
            self.running = True
        elif line.endswith(" stop"):
            if not self.running:
                return "Unable to stop Capture. Capture is not active.\n"
            self.running = False
        elif line.endswith("buffer brief"):
            head = "\nStarting the packet display ........ Press Ctrl + Shift + 6 to exit\n\n"
            return head + "".join(
                f"{i:3} {i * 0.25:.6f}   192.0.2.10 -> 192.0.2.20   UDP {len(f) + 900} 50000 -> 53\n"
                for i, f in enumerate(self.frames, 1)
            )
        elif line.endswith("buffer dump"):
            head = "\nStarting the packet display ........ Press Ctrl + Shift + 6 to exit\n\n"
            return head + "".join(map(dump, self.frames))
        elif line == "show monitor capture STRATUM":
            self.running = False
            return "   Status : Inactive\n"
        return ""


def on_switch(monkeypatch, switch, **job):
    import drivers

    monkeypatch.setattr(
        drivers, "ssh_trust", lambda line: ([], [], []) if line else None
    )
    real = asyncio.sleep
    monkeypatch.setattr(probe.asyncio, "sleep", lambda s: real(0))

    async def go():
        made = switch()

        @contextlib.asynccontextmanager
        async def connect(address, **options):
            assert options["known_hosts"] is not None

            class Session:
                @contextlib.asynccontextmanager
                async def create_process(self, **more):
                    yield made

            yield Session()

        monkeypatch.setattr(drivers, "ssh_connect", connect)
        base = {
            "source": "switch",
            "address": "192.0.2.10",
            "username": "u",
            "password": "p",
            "host_key": KEY,
            "interface": "GigabitEthernet1/0/5",
        }
        return made, await probe.run_capture(JOB | base | job)

    return asyncio.run(go())


FRAMES = (udp(50000, 53), SYN, ARP)


def test_catalyst_capture_and_cleanup(client, monkeypatch):
    switch, done = on_switch(monkeypatch, lambda: Catalyst(FRAMES))
    assert done["code"] == "done" and done["left"] is False
    packets = probe.read_pcap(probe.unpack(done["file"]))
    assert [frame for _, _, frame in packets] == [f[:128] for f in FRAMES]
    assert packets[0][1] == len(FRAMES[0]) + 900
    assert packets[1][0] - packets[0][0] == pytest.approx(250_000, abs=2)
    # Only these commands, none of them in configuration mode.
    assert [c for c in switch.sent if not c.startswith(("show", "terminal"))] == [
        "monitor capture STRATUM interface GigabitEthernet1/0/5 both",
        "monitor capture STRATUM match any",
        "monitor capture STRATUM buffer size 10",
        "monitor capture STRATUM limit duration 5 packet-length 128 packets 100",
        "monitor capture STRATUM start",
        "monitor capture STRATUM stop",
        "monitor capture STRATUM stop",
        "no monitor capture STRATUM",
    ]
    assert not switch.exists


def test_catalyst_filters_here_what_the_switch_cannot(client, monkeypatch):
    switch, done = on_switch(
        monkeypatch, lambda: Catalyst(FRAMES), protocol="udp", port=53, packets=10
    )
    assert "monitor capture STRATUM match ipv4 protocol udp any any" in switch.sent
    # The switch gets room for packets the filter drops afterwards.
    assert any(c.endswith("packets 2000") for c in switch.sent)
    assert len(probe.read_pcap(probe.unpack(done["file"]))) == 1 and done["seen"] == 3


@pytest.mark.parametrize(
    ("build", "code", "left"),
    [
        (lambda: Catalyst(privileged=False), "refused", False),
        (lambda: Catalyst(other="Capture mycap\n   Status : Active\n"), "busy", False),
        (lambda: Catalyst(refuse="start"), "rejected", False),
        (lambda: Catalyst(refuse="interface", keep=True), "rejected", False),
        (lambda: Catalyst(refuse="start", keep=True), "rejected", True),
    ],
)
def test_catalyst_problems(client, monkeypatch, build, code, left):
    switch, done = on_switch(monkeypatch, build)
    assert done["code"] == code and done.get("left", False) == left
    if code in ("busy", "refused"):
        # Someone else's capture is never touched.
        assert not any(c.startswith(("monitor", "no ")) for c in switch.sent)


def test_a_dump_with_a_missing_line_is_not_kept():
    text = dump(udp(1, 2)).splitlines()
    with pytest.raises(probe.Problem):
        probe.dumped("\n".join(text[:1] + text[2:]))


def test_switch_port_names_are_checked(client):
    job = JOB | {
        "source": "switch",
        "address": "192.0.2.10",
        "username": "u",
        "password": "p",
        "host_key": KEY,
        "interface": "Gi1/0/1\nreload",
    }
    assert asyncio.run(probe.run_capture(job)) == {"code": "interface"}


# ------------------------------------------------------------------ console and hub

CARDS = {
    "ready": True,
    "reason": None,
    "interfaces": [
        {"name": "eth0", "address": "192.0.2.5", "up": True, "physical": True}
    ],
}


def exchange(identity, **more):

    return site_exchange(identity, EMPTY | more)


def ask(client, target, source="connector", interface="eth0", **more):
    body = {"source": source, "target": target, "interface": interface}
    return client.post("/packet-captures", json=body | more)


def packed(frames=FRAMES):
    import base64
    import zlib

    body = probe.pcap([(10**15 + i, 1500, f) for i, f in enumerate(frames)], 128)
    return base64.b64encode(zlib.compress(body)).decode()


@pytest.fixture
def site(client):
    """(client, connector id, its identity) with a card that can capture."""
    uid, identity = paired(client, kind="docker")
    exchange(identity, capture_sources=CARDS)
    return client, uid, identity


def newest(client):
    return client.get("/packet-captures?site=" + SITE).json()["captures"][0]


def test_through_a_connector(site):
    client, uid, identity = site
    listed = client.get("/packet-captures?site=" + SITE).json()
    (card,) = listed["connectors"]
    assert card["ready"] and card["interfaces"][0]["name"] == "eth0"
    made = ask(client, uid, host="192.0.2.10", seconds=10)
    assert made.status_code == 201, made.text
    assert ask(client, uid).status_code == 409
    # A connector from before captures sends no slot and gets none.
    assert "capture" not in exchange(identity)
    job = exchange(identity, capture=None)["capture"]
    assert job["interface"] == "eth0" and job["host"] == "192.0.2.10"
    assert not {"username", "password", "address"} & job.keys()
    assert newest(client)["state"] == "running"
    report = {"code": "done", "file": packed(), "stopped": "time", "dropped": 2}
    exchange(identity, capture={"id": job["id"], "result": report})
    row = newest(client)
    assert row["state"] == "done" and row["summary"]["packets"] == 3
    assert row["summary"]["dropped"] == 2 and row["summary"]["cut"]
    shown = client.get("/packet-captures/" + job["id"]).json()["packets"]
    assert [p["protocol"] for p in shown] == ["DNS", "HTTPS", "ARP"]
    file = client.get(f"/packet-captures/{job['id']}/file")
    assert file.headers["cache-control"] == "no-store"
    assert file.headers["content-disposition"].endswith('.pcap"')
    assert [f for _, _, f in probe.read_pcap(file.content)] == list(FRAMES)
    # Stored encrypted, and who looked is on record.
    assert "192.0.2.10" not in sql("SELECT content FROM packet_files")[0]["content"]
    actions = {a["action"] for a in client.get("/audit").json()}
    assert {
        "packet capture started on eth0",
        "packet capture opened",
        "packet capture downloaded",
    } <= actions
    assert client.post(f"/packet-captures/{job['id']}/remove", json={}).is_success
    assert not sql("SELECT 1 FROM packet_files")


def test_a_standby_connector_captures_only_on_its_own_card(site, monkeypatch):
    import connectors

    client, uid, identity = site
    assert ask(client, uid).is_success
    real = connectors.heartbeat
    monkeypatch.setattr(
        connectors, "heartbeat", lambda c, i: real(c, i) | {"role": "standby"}
    )
    assert exchange(identity, capture=None, hold=True).get("capture") is None
    assert exchange(identity, capture=None)["capture"]["interface"] == "eth0"


@pytest.mark.parametrize(
    "result",
    [
        None,
        {"code": "done"},
        {"code": "done", "file": "AAAA"},
        {"code": "done", "file": "not base64 <script>"},
        {"code": "done", "file": packed(), "stopped": "<b>"},
        {"code": "done", "file": packed(), "extra": 1},
    ],
)
def test_a_damaged_report_is_not_kept(site, result):
    client, uid, identity = site
    ask(client, uid)
    job = exchange(identity, capture=None)["capture"]
    exchange(identity, capture={"id": job["id"], "result": result})
    row = newest(client)
    assert (row["state"], row["reason"]) == (
        "failed",
        packet_captures.FAILED["malformed"],
    )
    assert not sql("SELECT 1 FROM packet_files")


def test_only_the_connector_that_was_asked(site):
    import db

    client, uid, identity = site
    ask(client, uid)
    job = exchange(identity, capture=None)["capture"]
    with db.engine.begin() as c:
        report = {"code": "done", "file": packed()}
        packet_captures.finish(c, job["id"], report, owner="another")
        packet_captures.finish(c, job["id"], report)
    assert newest(client)["state"] == "running"


def test_a_connector_that_cannot_capture(site):
    client, uid, identity = site
    no = {"ready": False, "reason": "windows", "interfaces": []}
    exchange(identity, capture_sources=no)
    assert "Windows" in ask(client, uid).json()["detail"]
    # Nonsense changes nothing.
    exchange(identity, capture_sources={"ready": "yes", "interfaces": [{"name": "<"}]})
    listed = client.get("/packet-captures?site=" + SITE).json()["connectors"]
    assert listed[0]["reason"] == "windows"


def add_switch(client, **more):
    r = client.post(
        "/devices",
        json=device
        | {"platform": "iosxe", "name": "sw1", "address": "192.0.2.50"}
        | more,
    )
    assert r.is_success, r.text
    uid = r.json()["id"]
    latest = {
        "ports": [{"name": "Gi1/0/5"}, {"name": "Po1"}, {"name": "Vlan10"}],
        "stamp": 1,
    }
    sql("UPDATE devices SET latest=:l WHERE id=:i", l=json.dumps(latest), i=uid)
    return uid


def allow(client, on=True):
    body = {"name": "capture", "enabled": on}
    assert client.post("/settings/device-writes", json=body).is_success


def test_a_switch_the_server_polls(client, monkeypatch):
    login(client)
    uid = add_switch(client)
    port = {"source": "switch", "interface": "Gi1/0/5"}
    off = ask(client, uid, **port)
    assert off.status_code == 409 and "Device writes" in off.json()["detail"]
    allow(client)
    assert "SSH key" in ask(client, uid, **port).json()["detail"]
    sql("UPDATE devices SET ssh_key=:k WHERE id=:i", k=KEY, i=uid)
    (listed,) = client.get("/packet-captures?site=" + SITE).json()["switches"]
    assert listed["ports"] == ["Gi1/0/5"] and listed["trusted"]
    assert ask(client, uid, "switch", "Po1").status_code == 422
    assert ask(client, uid, "switch", "Gi1/0/6").status_code == 422
    assert ask(client, uid, packets=10000, **port).is_success
    seen = []

    async def pretend(job):
        seen.append(job)
        return {"code": "rejected", "left": True}

    monkeypatch.setattr(probe, "run_capture", pretend)
    assert asyncio.run(packet_captures.once("local"))
    assert seen[0]["interface"] == "GigabitEthernet1/0/5" and seen[0]["packets"] == 2000
    row = newest(client)
    assert row["state"] == "failed" and "no monitor capture STRATUM" in row["reason"]
    # Turned off between the click and the start: nothing is sent.
    assert ask(client, uid, **port).is_success
    allow(client, False)
    assert not asyncio.run(packet_captures.once("local"))
    # Both were asked for in the same second, so their order is not fixed.
    rows = client.get("/packet-captures?site=" + SITE).json()["captures"]
    assert packet_captures.FAILED["off"] in [r["reason"] for r in rows]
    assert len(seen) == 1


def test_a_switch_at_a_connector_site(site):
    client, _, identity = site
    uid = add_switch(client)
    sql("UPDATE devices SET ssh_key=:k WHERE id=:i", k=KEY, i=uid)
    allow(client)
    assert ask(client, uid, "switch", "Gi1/0/5").is_success
    # The central worker leaves it to the connector.
    assert not asyncio.run(packet_captures.once("local"))
    job = exchange(identity, capture=None)["capture"]
    assert job["source"] == "switch" and job["host_key"] == KEY


def test_only_administrators_of_the_organization(site):
    client, uid, identity = site
    ask(client, uid)
    job = exchange(identity, capture=None)["capture"]
    done = {"id": job["id"], "result": {"code": "done", "file": packed()}}
    exchange(identity, capture=done)
    place = "/packet-captures/" + job["id"]
    login(client, "viewer")
    for path in ("/packet-captures?site=" + SITE, place, place + "/file"):
        assert client.get(path).status_code == 403
    assert client.post(place + "/remove", json={}).status_code == 403
    assert ask(client, uid).status_code == 403
    login(client)
    who = {"username": "bravo-admin", "password": "only-for-testing"}
    new = {"name": "Bravo", "collector": "bravo", "administrator": who}
    assert client.post("/organizations", json=new).status_code == 201
    login(client, "bravo-admin")
    listed = client.get("/packet-captures?site=" + SITE).json()
    assert not listed["captures"] and not listed["connectors"]
    assert (
        client.get(place).status_code == client.get(place + "/file").status_code == 404
    )
    assert client.post(place + "/remove", json={}).status_code == 404
    assert ask(client, uid).status_code == 404


def test_expiry(site):
    client, uid, identity = site
    ask(client, uid)
    sql("UPDATE packet_captures SET requested=requested-:s", s=packet_captures.WAIT)
    assert newest(client)["reason"] == packet_captures.FAILED["waiting"]
    ask(client, uid)
    exchange(identity, capture=None)
    sql("UPDATE packet_captures SET started=started-:s", s=packet_captures.LEASE)
    assert newest(client)["reason"] == packet_captures.FAILED["lost"]
    sql("UPDATE packet_captures SET requested=requested-:s", s=packet_captures.KEEP)
    assert not client.get("/packet-captures?site=" + SITE).json()["captures"]


def test_the_connector_runs_it(monkeypatch):
    import connector

    monkeypatch.setattr(connector, "packet_probe", None)
    done = asyncio.run(connector.capture({"id": "1", "source": "connector"}))
    assert done == {"id": "1", "result": {"code": "unsupported"}}
    # Only its own network card: a switch port takes a sign-in, which runs on the server.
    monkeypatch.setattr(connector, "packet_probe", probe)
    done = asyncio.run(connector.capture({"id": "2", "source": "switch"}))
    assert done == {"id": "2", "result": {"code": "unsupported"}}
    # The connector waits longer than a capture takes, and the server longer still.
    assert (
        probe.TIMEOUT
        < connector.CAPTURE_LIMIT
        == site_jobs.LIMITS["capture"]
        < packet_captures.LEASE
    )
