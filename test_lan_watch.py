"""The site connector as a listener on its own network port: lan_watch.py and the lan
part of packet_probe.py at the site, lan_box.py and lan_switches.py on the server.
Addresses are documentation ranges only."""

import json
import socket
import struct
import sys
import threading

import pytest

import connector
import db
import ipam
import lan_box
import lan_switches
import lan_threats
import lan_watch
import packet_probe as probe
from test_app import device, login
from test_connectors import EMPTY, SITE
from test_lan_threats import GW, GW_MAC, look
from test_receiver_ports import paired

EVIL, SW = "00:11:22:00:00:ee", "00:aa:bb:00:10:00"
CARD = {"name": "eth0", "mac": "00:11:22:00:00:99", "places": [[None, "198.51.100.10", "255.255.255.0"]]}  # fmt: skip


def gateway(client):
    body = {"site": SITE, "prefix": "198.51.100.0/24", "name": "Users", "gateway": GW}
    assert client.post("/ipam/subnets", json=body).is_success


def raw(mac):
    return bytes.fromhex(mac.replace(":", ""))


def arp(ip, mac=GW_MAC):
    body = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 2, raw(mac), socket.inet_aton(ip), bytes(6), bytes(4))  # fmt: skip
    return b"\xff" * 6 + raw(mac) + b"\x08\x06" + body


def dhcp(kind=2, server="198.51.100.66", mac=EVIL, relay="0.0.0.0", client=None):
    ip = socket.inet_aton
    options = bytes([53, 1, kind, 54, 4]) + ip(server)
    if not client:
        options += b"\3\4" + ip(server) + b"\6\x08" + ip("203.0.113.53") + ip("203.0.113.54")  # fmt: skip
    body = struct.pack("!BBBB4sHH12s4s16s192x4s", 1 if client else 2, 1, 6, 0, b"abcd", 0, 0, b"", ip(relay), raw(client or "00:11:22:00:00:55"), b"\x63\x82\x53\x63") + options + b"\xff"  # fmt: skip
    udp = struct.pack("!HHHH", 67, 68, 8 + len(body), 0) + body
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, ip(server), b"\xff" * 4)  # fmt: skip
    return b"\xff" * 6 + raw(client or mac) + b"\x08\0" + head + udp


def tlv(kind, value):
    return struct.pack("!H", kind << 9 | len(value)) + value


def lldp(name="lobby-switch", mac=SW, roles=0x04):
    return (
        bytes.fromhex("0180c200000e") + raw(mac) + b"\x88\xcc"
        + tlv(1, b"\4" + raw(mac)) + tlv(2, b"\5ge-0/0/1") + tlv(3, b"\0\x78")
        + tlv(5, name.encode()) + tlv(6, b"Example 8-port switch")
        + tlv(7, struct.pack("!HH", roles, roles))
        + tlv(8, b"\5\1" + socket.inet_aton("198.51.100.77") + bytes(6))
        + tlv(127, b"\x00\x80\xc2\x01\x00\x14") + tlv(0, b"")
    )  # fmt: skip


def cdp():
    def part(kind, value):
        return struct.pack("!HH", kind, len(value) + 4) + value

    address = b"\0\0\0\1\1\1\xcc\0\4" + socket.inet_aton("198.51.100.78")
    body = b"\2\xb4\0\0" + part(1, b"old-switch") + part(2, address)
    body += part(3, b"Gi0/1") + part(4, struct.pack("!I", 0x28)) + part(10, b"\0\x14")
    data = b"\xaa\xaa\x03\x00\x00\x0c\x20\x00" + body
    return bytes.fromhex("01000ccccccc") + raw(SW) + struct.pack("!H", len(data)) + data


def tree(root, sender, pvst=False):
    body = bytes(5) + b"\x80\0" + raw(root) + bytes(4) + b"\x80\0" + raw(sender) + bytes(10)  # fmt: skip
    data = (b"\xaa\xaa\x03\x00\x00\x0c\x01\x0b" if pvst else b"\x42\x42\x03") + body
    return bytes.fromhex("0180c2000000") + raw(sender) + struct.pack("!H", len(data)) + data  # fmt: skip


# ------------------------------------------------------------------ reading frames


def test_arp_names_the_sender_only():
    assert lan_watch.read_arp(arp(GW)) == (GW, GW_MAC)
    assert lan_watch.read_arp(arp("0.0.0.0")) is None
    assert lan_watch.read_arp(arp(GW)[:30]) is None


def test_dhcp_servers():
    said = lan_watch.read_dhcp(dhcp())
    assert said == {
        "server": "198.51.100.66",
        "mac": EVIL,
        "router": "198.51.100.66",
        "dns": ["203.0.113.53", "203.0.113.54"],
    }
    # Passed on by a relay: the frame's MAC address is the relay's.
    assert lan_watch.read_dhcp(dhcp(relay="198.51.100.1"))["mac"] is None
    asked = lan_watch.read_dhcp(dhcp(3, client="00:11:22:00:00:0a"))
    assert asked == {"server": "198.51.100.66", "client": "00:11:22:00:00:0a"}
    assert lan_watch.read_dhcp(dhcp(6)) is None  # a refusal


def test_switches_introduce_themselves():
    said = lan_watch.read_switch(lldp())
    assert said == {
        "via": "LLDP", "mac": SW, "roles": ["bridge"], "port": "ge-0/0/1",
        "name": "lobby-switch", "model": "Example 8-port switch",
        "ip": "198.51.100.77", "vlan": 20,
    }  # fmt: skip
    said = lan_watch.read_switch(cdp())
    assert (said["name"], said["ip"], said["port"], said["vlan"]) == ("old-switch", "198.51.100.78", "Gi0/1", 20)  # fmt: skip
    assert "bridge" in said["roles"]
    for pvst in (False, True):
        said = lan_watch.read_switch(tree(SW, EVIL, pvst))
        assert (said["root"], said["mac"]) == (SW, EVIL)


def test_damaged_frames_change_nothing():
    heard = lan_watch.Heard()
    for frame in (arp(GW), dhcp(), lldp(), cdp(), tree(SW, SW)):
        for size in range(14, len(frame)):
            try:
                heard.frame("eth0", None, frame[:size], 1000)
            except (struct.error, IndexError, ValueError):
                continue  # Watch._take ignores these
        for at in range(14, len(frame)):
            spoiled = frame[:at] + b"\xff" + frame[at + 1 :]
            try:
                heard.frame("eth0", None, spoiled, 1000)
            except (struct.error, IndexError, ValueError):
                continue
    json.dumps(heard.report(1000))


def test_forged_packets_do_not_fill_the_memory():
    heard = lan_watch.Heard()
    for n in range(lan_watch.PAIRS + 50):
        heard.frame("eth0", None, arp(f"10.0.{n >> 8}.{n & 255}"), 1000)
    for n in range(300):
        heard.frame("eth0", n + 1, dhcp(server=f"10.1.{n >> 8}.{n & 255}"), 1000)
        heard.frame("eth0", None, lldp(f"sw{n}"), 1000)
    report = heard.report(1000)
    assert len(report["pairs"]) == lan_watch.PAIRS
    assert len(report["servers"]) == lan_watch.SERVERS
    assert len(report["switches"]) == lan_watch.SWITCHES
    assert len(report["vlans"]) == lan_watch.VLANS
    lan_box.Report.model_validate_json(json.dumps({"code": "listening", **report}))
    later = heard.report(1001 + lan_watch.KEEP)
    assert not later["pairs"] and not later["servers"] and not later["vlans"]


# ------------------------------------------------------------------ questions


def test_only_two_questions_can_be_sent():
    frame = probe.lan_question(CARD, {"ask": "dhcp", "vlan": None})
    assert frame[:12] == b"\xff" * 6 + raw(CARD["mac"]) and frame[12:14] == b"\x08\0"
    assert frame[282:285] == b"\x35\x01\x01"  # DISCOVER, so no lease comes of it
    words = struct.unpack("!10H", frame[14:34])
    total = sum(words)
    assert (total & 0xFFFF) + (total >> 16) == 0xFFFF
    frame = probe.lan_question(CARD, {"ask": "arp", "vlan": None, "ip": GW})
    assert frame[28:32] == socket.inet_aton("198.51.100.10")
    # Without an address in that network the question comes from nobody.
    frame = probe.lan_question(CARD, {"ask": "arp", "vlan": 30, "ip": "203.0.113.1"})
    assert frame[12:16] == b"\x81\x00\x00\x1e" and frame[32:36] == bytes(4)
    for bad in (
        {"ask": "request"},
        {"ask": "arp", "ip": "198.51.100.0/24"},
        {"ask": "arp", "ip": GW, "vlan": 5000},
        {},
    ):
        with pytest.raises(ValueError):
            probe.lan_question(CARD, bad)


def test_where_it_asks():
    mirror = {"name": "eth1", "mac": SW, "places": []}
    heard = [("eth0", None), ("eth0", 30), ("eth1", 40)]
    asks, arps = lan_watch.questions([CARD, mirror], heard, [[GW, 20], ["203.0.113.1", 30], ["192.0.2.1", 99]])  # fmt: skip
    # Not on a card without an address: that is where a copy of traffic arrives.
    assert [(a["card"], a["vlan"]) for a in asks] == [("eth0", None), ("eth0", 30)]
    assert [(a["ip"], a["vlan"]) for a in arps] == [(GW, None), ("203.0.113.1", 30)]


@pytest.mark.parametrize(
    "bad",
    [[], {"ask": 1, "addresses": []}, {"ask": True, "addresses": [["x", None]]},
     {"ask": True, "addresses": [[GW, 0]]}, {"ask": True, "addresses": [[GW, None]] * 300}],
)  # fmt: skip
def test_settings_are_checked(bad):
    with pytest.raises(ValueError):
        lan_watch.settings(bad)


# ------------------------------------------------------------------ the session


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux only")
def test_real_frames_through_the_helper(tmp_path, monkeypatch):
    """Two raw sockets on the loopback card, one of them in the capture service."""
    import os

    try:
        probe._open().close()
    except probe.Problem:
        pytest.skip("needs CAP_NET_RAW")
    path, ready = str(tmp_path / "c.sock"), threading.Event()
    monkeypatch.setenv("CONNECTOR_CAPTURE_SOCKET", path)
    monkeypatch.setattr(probe, "CLIENTS", (os.getuid(),))
    monkeypatch.setattr(probe, "lan_cards", lambda: [dict(CARD, name="lo")])
    threading.Thread(target=probe.helper, args=(path, ready), daemon=True).start()
    assert ready.wait(5)
    watch = lan_watch.Watch()
    watch.configure({"ask": True, "addresses": [[GW, None]]})
    import time

    end = time.monotonic() + 15
    try:
        with probe._open() as s:
            s.bind(("lo", 3))
            # The loopback card brings back its own ARP question and DISCOVER, too.
            while time.monotonic() < end:
                for frame in (arp(GW), dhcp(), lldp(), tree(SW, SW)):
                    s.send(frame)
                time.sleep(0.2)
                message = watch.message()
                if message and message["code"] == "listening" and message["switches"]:
                    break
    finally:
        watch.configure(None)
    assert [GW, GW_MAC, None] in message["pairs"]
    assert message["servers"][0]["mac"] == EVIL
    assert {x["via"] for x in message["switches"]} == {"LLDP", "STP"}
    assert watch.message() is None


def test_an_old_capture_service_is_named(tmp_path, monkeypatch):
    path = str(tmp_path / "old.sock")
    monkeypatch.setenv("CONNECTOR_CAPTURE_SOCKET", path)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        server.bind(path)
        server.listen(1)

        def answer():
            s, _ = server.accept()
            with s:
                s.recv(100)
                body = b'{"code":"failed"}'
                s.sendall(struct.pack("!II", len(body), 0) + body)

        threading.Thread(target=answer, daemon=True).start()
        with pytest.raises(probe.Problem) as old:
            lan_watch.Watch()._session(threading.Event())
    assert old.value.code == "old"


def test_reports_wait_until_there_is_news(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(lan_watch.time, "monotonic", lambda: clock[0])
    watch = lan_watch.Watch()
    watch.code = "listening"
    watch.delivered(watch.message())
    clock[0] += lan_watch.REPORT + 1
    watch.heard.frame("eth0", None, arp(GW), lan_watch.time.time())
    assert watch.message() is None  # an ARP answer is no news
    watch.heard.frame("eth0", None, dhcp(), lan_watch.time.time())
    assert watch.message()["servers"]
    clock[0] += lan_watch.CALM
    assert watch.message()


# ------------------------------------------------------------------ the server


@pytest.fixture
def box(client):
    uid, identity = paired(client, kind="native")

    def say(*frames, at=None, code="listening", cards=(CARD,)):
        import connector_hub as hub

        heard, t = lan_watch.Heard(), at or db.now()
        heard.cards = list(cards)
        for tag, frame in frames:
            heard.frame("eth0", tag, frame, t)
        message = {"code": code} | (heard.report(t) if code == "listening" else {})
        return hub.exchange(identity, EMPTY | {"config": None, "watch": message})

    say.client, say.uid = client, uid
    return say


def alerts():
    with db.engine.connect() as c:
        return {label: down for _, label, down, _ in lan_threats.alerts(c, "default", SITE)}  # fmt: skip


def test_the_connector_is_told_what_to_watch(box, tmp_path, monkeypatch):
    client = box.client
    client.post("/ipam/subnets", json={"site": SITE, "prefix": "198.51.100.0/24", "name": "Users", "gateway": GW, "vlan": 20})  # fmt: skip
    config = box((None, arp(GW)))["config"]
    assert config["watch"] == {
        "ask": True,
        "addresses": [[GW, 20], ["192.0.2.20", None]],
    }
    seen = []
    monkeypatch.setattr(connector.WATCH, "configure", seen.append)
    monkeypatch.setitem(connector.STATE, "path", None)
    assert connector.apply_config(config)
    assert connector.apply_config({**config, "watch": {"ask": "yes"}})
    assert seen == [config["watch"], None]
    assert client.post("/lan-threats/box", json={"site": SITE, "ask": False}).is_success
    assert box((None, arp(GW)))["config"]["watch"]["ask"] is False
    assert look(client)["quiet"] == [SITE]


def test_a_second_dhcp_server_is_reported_at_once(box):
    gateway(box.client)
    box((None, dhcp()), (None, dhcp(server=GW, mac=GW_MAC)))
    data = look(box.client)
    found = {s["ip"]: s for s in data["servers"]}
    assert found["198.51.100.66"]["status"] == "unknown"
    assert found["198.51.100.66"]["mac"] == EVIL
    assert found["198.51.100.66"]["offers"]["dns"] == ["203.0.113.53", "203.0.113.54"]
    assert found[GW]["status"] == "known"  # the gateway of a subnet may do it
    assert data["counts"]["servers"] == 1 and data["coverage"]["boxes"] == 1
    assert alerts()["Unknown DHCP server 198.51.100.66"]
    box((None, dhcp()))
    assert len(look(box.client)["servers"]) == 2


def test_a_wrong_clock_at_the_site_does_not_matter(box):
    box((None, dhcp()), at=db.now() - 90 * 86400)
    assert look(box.client)["counts"]["servers"] == 1


def test_a_false_gateway_without_any_switch(box):
    gateway(box.client)
    t = db.now()
    box((None, arp(GW)))
    ipam.work(t - 600)
    assert [p["mac"] for p in look(box.client)["protected"]] == [GW_MAC]
    box((None, arp(GW)), (None, arp(GW, EVIL)))
    ipam.work(t)
    (x,) = look(box.client)["threats"]
    assert (x["kind"], x["severity"], x["mac"], x["both"]) == ("claim", "high", EVIL, True)  # fmt: skip
    # It ends when the connector no longer hears it.
    box((None, arp(GW)))
    with db.engine.begin() as c:
        db.run(c, "UPDATE lan_watch SET updated=:t", t=t + 3000)
    ipam.work(t + 3000)
    assert not look(box.client)["threats"]


def test_bad_reports_are_dropped(box):
    import connector_hub as hub  # noqa: F401 - the exchange itself must go on

    with db.engine.begin() as c:
        remote = {"id": box.uid, "tenant": "default", "site": SITE, "name": "x"}
        for bad in ([], "x", {}, {"code": "<b>"}, {"code": "listening", "pairs": [["a"]]},
                    {"code": "listening", "switches": [{"via": "X", "card": "e"}]}):  # fmt: skip
            lan_box.accept_from_site(c, remote, bad)
        assert not db.run(c, "SELECT COUNT(*) FROM lan_watch").scalar()


def test_what_it_cannot_hear_is_said(box):
    for prefix, name, vlan in (
        ("198.51.100.0/24", "Users", 20),
        ("203.0.113.0/25", "Cameras", 30),
        ("203.0.113.128/25", "Guests", 40),
    ):
        box.client.post("/ipam/subnets", json={"site": SITE, "prefix": prefix, "name": name, "vlan": vlan})  # fmt: skip
    assert look(box.client)["vlans"] == []  # no connector listens yet
    box((None, arp(GW)), (30, arp("203.0.113.9")))
    with db.engine.begin() as c:
        db.run(c, "INSERT INTO ip_sightings(tenant,site,ip,mac,source,since,last_seen) VALUES('default',:s,'203.0.113.200',:m,'wired',:t,:t)", s=SITE, m=EVIL, t=db.now())  # fmt: skip
    sees = {v["name"]: v["sees"] for v in look(box.client)["vlans"]}
    assert sees == {"Users": "box", "Cameras": "box", "Guests": "tables"}
    box(code="permission")
    data = look(box.client)
    assert data["boxes"][0]["code"] == "permission" and data["vlans"] == []


# ------------------------------------------------------------------ switches


def switches(client):
    return {s["name"] or s["mac"] or s["how"]: s for s in look(client)["switches"]}


def test_switches_at_the_box(box):
    t = db.now()
    box((None, lldp("first-switch", "00:aa:bb:00:90:00")))
    ipam.work(t - 7200)
    assert switches(box.client)["first-switch"]["status"] == "before"
    assert not any(alerts().values())
    box((None, lldp()), (None, tree(SW, SW)), (None, lldp("phone", EVIL, 0x24)))
    ipam.work(t)
    found = switches(box.client)
    # One entry, although it also leads the spanning tree. A phone is no switch.
    assert set(found) == {"first-switch", "lobby-switch"}
    assert found["lobby-switch"]["status"] == "unknown"
    assert found["lobby-switch"]["port"] == "ge-0/0/1"
    assert alerts()["Unknown switch lobby-switch"]
    with db.engine.connect() as c:
        assert {SW, "198.51.100.77"} <= lan_switches.listed(c, "default", SITE)
    uid = found["lobby-switch"]["id"]
    assert box.client.post(f"/lan-threats/switches/{uid}", json={"known": True, "note": "Lobby"}).is_success  # fmt: skip
    assert switches(box.client)["lobby-switch"]["status"] == "known"
    assert not alerts()["Unknown switch lobby-switch"]
    assert "mark switch as known" in [a["action"] for a in box.client.get("/audit").json()]  # fmt: skip


def test_a_new_leader_of_the_spanning_tree(box):
    t = db.now()
    box((None, tree(SW, SW)))
    ipam.work(t - 7200)
    box((None, tree(EVIL, SW)))
    ipam.work(t)
    found = switches(box.client)
    assert found[EVIL]["leads"] and found[EVIL]["status"] == "unknown"
    assert found[SW]["status"] == "before"


def test_one_alert_with_the_site_scan(box, monkeypatch):
    from types import SimpleNamespace

    t = db.now()
    ipam.work(t - 7200)
    box(at=t)
    ipam.work(t - 7200)
    box((None, lldp()))
    ipam.work(t)
    assert alerts()["Unknown switch lobby-switch"]
    scans = SimpleNamespace(alerted=lambda c, tenant, site: {SW})
    monkeypatch.setitem(sys.modules, "site_scans", scans)
    assert not alerts()["Unknown switch lobby-switch"]


def managed(client, neighbors=(), clients=0, vlan="20", name="core", **port):
    """A managed switch with these neighbors and clients on Gi1/0/5."""
    from drivers import arp_addresses

    with db.engine.connect() as c:
        uid = db.run(c, "SELECT id FROM devices WHERE name=:n", n=name).scalar()
    uid = uid or client.post("/devices", json=dict(device, name=name, site=SITE)).json()["id"]  # fmt: skip
    entries = [
        {"port": "Gi1/0/5", "mac": f"00:11:22:33:00:{n:02x}", "vlan": 20, "name": None, **arp_addresses({f"198.51.100.{50 + n}"})}
        for n in range(clients)
    ]  # fmt: skip
    latest = {
        "status": "online",
        "ports": [{"port": "Gi1/0/5", "vlan": vlan, **port}],
        "neighbors": list(neighbors),
    }
    t = db.now()
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET due=:d,latest=:l WHERE id=:i", d=t + 10**6, l=json.dumps(latest), i=uid)  # fmt: skip
        db.run(c, "DELETE FROM wired_reports WHERE device=:i", i=uid)
        body = db.vault().encrypt(json.dumps({"entries": entries}).encode()).decode()
        db.run(c, "INSERT INTO wired_reports(device,stamp,expires,encrypted) VALUES(:i,:t,:e,:b)", i=uid, t=t, e=t + 10**6, b=body)  # fmt: skip
    return uid


@pytest.fixture
def net(client):
    login(client)
    client.post("/sites", json={"name": SITE})
    return client


def neighbor(name, *roles, port="Gi1/0/5", ip=None):
    return {"port": port, "remote_name": name, "remote_address": ip, "platform": "Example", "capabilities": list(roles)}  # fmt: skip


def test_neighbors_of_managed_switches(net):
    t = db.now()
    old = neighbor("closet", "bridge", port="Gi1/0/1")
    managed(net, [old])
    ipam.work(t - 7200)
    new = [old, neighbor("under-desk", "bridge"), neighbor("ap", "bridge", "access-point"), neighbor("phone", "bridge", "telephone")]  # fmt: skip
    managed(net, new)
    ipam.work(t)
    found = switches(net)
    assert {k: v["status"] for k, v in found.items()} == {"closet": "before", "under-desk": "unknown"}  # fmt: skip
    assert found["under-desk"]["place"]["port"] == "Gi1/0/5"
    # Once it is added to Stratum it is no longer a stranger.
    net.post("/devices", json=dict(device, name="under-desk", site=SITE, address="192.0.2.77"))  # fmt: skip
    ipam.work(t)
    assert set(switches(net)) == {"closet"}


def test_a_cheap_switch_shows_through_its_clients(net):
    t = db.now()
    managed(net, clients=2)
    ipam.work(t - 2 * 86400)
    ipam.work(t - 900)
    managed(net, clients=5)
    ipam.work(t - 700)
    assert not look(net)["switches"]  # it has to last
    ipam.work(t)
    (s,) = look(net)["switches"]
    assert (s["how"], s["status"], s["clients"]) == ("crowd", "unknown", 5)
    assert s["place"]["port"] == "Gi1/0/5" and alerts()["Possible unknown switch"]


@pytest.mark.parametrize("more", [{"vlan": "trunk"}, {"uplink": True}, {"neighbors": [neighbor("ap", "access-point")]}])  # fmt: skip
def test_ports_that_carry_many_on_purpose(net, more):
    t = db.now()
    managed(net, clients=0, **more)
    ipam.work(t - 2 * 86400)
    managed(net, clients=6, **more)
    ipam.work(t - 700)
    ipam.work(t)
    assert not look(net)["switches"]


def test_only_administrators_decide(box):
    t = db.now()
    box((None, lldp()))
    ipam.work(t)
    uid = switches(box.client)["lobby-switch"]["id"]
    login(box.client, "viewer")
    assert switches(box.client)["lobby-switch"]["mac"].startswith("••")
    assert box.client.post(f"/lan-threats/switches/{uid}", json={"known": True}).status_code == 403  # fmt: skip
    assert box.client.post("/lan-threats/box", json={"site": SITE, "ask": False}).status_code == 403  # fmt: skip


def test_old_launchers_still_get_a_release():
    import connector_release

    assert "lan_watch.py" in connector_release.files(2)
    assert "lan_watch.py" not in connector_release.files(1)
