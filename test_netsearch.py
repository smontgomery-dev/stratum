"""Network › Search (netsearch.py): where a client is and was, on simulated reports.
Addresses are documentation ranges only."""

import json

import pytest

import db
import history
import netsearch
from test_app import device, login

PC, PHONE, LAPTOP, VM = (
    "00:11:22:00:00:0a",
    "00:11:22:00:00:0b",
    "00:11:22:00:00:0c",
    "00:50:56:00:00:01",
)
UPLINK = {"port": "Te1/1/1", "remote_name": "core.example.net", "capabilities": []}


class Net:
    """Two sites: HQ with a core, an access switch, a controller and a host; Lab with a switch."""

    def __init__(self, client):
        self.client, self.start, self.ids = client, db.now() - 10**6, {}
        for site in ("HQ", "Lab"):
            assert client.post("/sites", json={"name": site}).is_success
        for i, (name, site) in enumerate(
            (
                ("core", "HQ"),
                ("access", "HQ"),
                ("wlc", "HQ"),
                ("host", "HQ"),
                ("lab", "Lab"),
            )
        ):
            body = dict(device, name=name, site=site, address=f"192.0.2.{10 + i}")
            self.ids[name] = client.post("/devices", json=body).json()["id"]
        self.latest(
            "core",
            ports=[{"port": "Te1/0/1", "vlan": "trunk", "mac_count": 9}],
            neighbors=[
                {"port": "Te1/0/1", "remote_name": "access", "capabilities": ["bridge"]}
            ],
        )
        self.latest(
            "access",
            ports=[
                {"port": "Gi1/0/1", "vlan": "20", "mac_count": 1},
                {"port": "Gi1/0/2", "vlan": "20", "mac_count": 2},
                {"port": "Gi1/0/3", "vlan": "30", "mac_count": 1},
                {"port": "Te1/1/1", "vlan": "trunk", "mac_count": 40},
            ],
            neighbors=[UPLINK],
        )
        self.latest("wlc", access_points=[{"id": "ap1", "name": "AP-Lobby"}])
        self.latest("lab", ports=[{"port": "1", "vlan": "20", "mac_count": 1}])

    def latest(self, name, **values):
        with db.engine.begin() as c:
            db.run(
                c,
                "UPDATE devices SET latest=:l WHERE id=:i",
                l=json.dumps({"status": "online", **values}),
                i=self.ids[name],
            )

    def put(self, table, name, report, t, **extra):
        row = {
            "device": self.ids[name],
            "stamp": t,
            **extra,
            "encrypted": db.vault().encrypt(json.dumps(report).encode()).decode(),
        }
        with db.engine.begin() as c:
            db.run(c, f"DELETE FROM {table} WHERE device=:d", d=row["device"])
            db.run(
                c,
                f"INSERT INTO {table}({','.join(row)}) VALUES({','.join(':' + k for k in row)})",
                **row,
            )
            db.run(
                c, "UPDATE devices SET due=:t WHERE id=:d", t=t + 60, d=row["device"]
            )

    def wired(self, name, t, *entries):
        rows = [
            dict(zip(("port", "mac", "ip", "vlan", "name"), e, strict=False))
            for e in entries
        ]
        self.put("wired_reports", name, {"entries": rows}, t, expires=t + 120)

    def wifi(self, t, *clients):
        rows = [
            dict(zip(("mac", "ip", "hostname", "ssid"), x, strict=True))
            for x in clients
        ]
        self.put("ap_reports", "wlc", {"clients": rows}, t, ap_id="ap1")

    def work(self, after=0):
        netsearch.work(self.start + after)

    def ask(self, q, **more):
        r = self.client.post("/search", json={"q": q, **more})
        assert r.is_success, r.text
        return r.json()

    def one(self, q):
        (found,) = self.ask(q)["clients"]
        return found


@pytest.fixture
def net(client, monkeypatch):
    login(client)
    net = Net(client)
    monkeypatch.setattr(netsearch, "now", lambda: net.start + net.clock)
    net.clock = 0
    return net


def test_reading_the_question():
    def kind(q):
        return netsearch.parse(q)["kind"]

    for q in ("20", "vlan 20", "VLAN20", "vl 20", "Vlan-4094"):
        assert kind(q) == "vlan", q
    assert kind("4095") == "name" and kind("0") == "name"
    for q in (
        "00:11:22:AA:bb:cc",
        "0011.22aa.bbcc",
        "00-11-22-aa-bb-cc",
        "001122aabbcc",
    ):
        assert netsearch.parse(q)["mac"] == "00:11:22:aa:bb:cc", q
    # Twelve digits in an IP address are not a MAC.
    assert netsearch.parse("192.168.100.200") == {
        "kind": "ip",
        "text": "192.168.100.200",
        "ip": "192.168.100.200",
    }
    assert netsearch.parse("2001:DB8::1")["ip"] == "2001:db8::1"
    assert netsearch.parse("198.51.100.7/24")["text"] == "198.51.100.0/24"
    assert kind("198.51.") == "network" and kind("198.51.100") == "network"
    assert kind("aa:bb") == "part" and kind("aabbcc") == "part"
    assert kind("decade-1") == "part" and kind("printer") == "name"


def test_the_place_nearest_the_client(net):
    """An uplink learns every MAC; the access port is the answer. The core knows the IP."""
    net.wired("core", net.start, ("Te1/0/1", PC, "198.51.100.10", 20))
    net.wired(
        "access", net.start, ("Gi1/0/1", PC, None, 20), ("Te1/1/1", LAPTOP, None, 20)
    )
    net.work()
    pc = net.one(PC)
    assert pc["current"] and pc["ip"] == "198.51.100.10" and pc["site"] == "HQ"
    (stay,) = pc["stays"]
    assert (stay["device_name"], stay["port"], stay["vlan"]) == (
        "access",
        "Gi1/0/1",
        20,
    )
    assert stay["how"] == "learned" and stay["current"]
    # Nothing closer than an uplink: say so instead of naming it as the port.
    assert net.one(LAPTOP)["stays"][0]["how"] == "uplink"
    # Every spelling and the IP address find the same client.
    for q in (
        "0011.2200.000a",
        "001122-00000a",
        "198.51.100.10",
        "198.51.100.0/24",
        "198.51.100.",
    ):
        assert net.one(q)["mac"] == PC, q
    assert net.ask("198.51.100.99")["clients"] == []
    assert net.ask("198.51.100.128/25")["clients"] == []


def test_moves_and_addresses_over_time(net):
    net.wired("access", net.start, ("Gi1/0/1", PC, "198.51.100.10", 20, "pc-1"))
    net.work()
    for later in (120, 240, 900):
        net.wired(
            "access", net.start + later, ("Gi1/0/1", PC, "198.51.100.10", 20, "pc-1")
        )
        net.work(later)
    assert [(s["since"], s["last_seen"]) for s in net.one(PC)["stays"]] == [
        (net.start, net.start + 900)
    ]
    # Another port, then another address there.
    net.wired("access", net.start + 1800, ("Gi1/0/3", PC, "203.0.113.10", 30, "pc-1"))
    net.work(1800)
    net.wired("access", net.start + 2000, ("Gi1/0/3", PC, "203.0.113.11", 30, "pc-1"))
    net.work(2000)
    net.clock = 2000
    pc = net.one(PC)
    assert [(s["port"], s["ip"], s["current"]) for s in pc["stays"]] == [
        ("Gi1/0/3", "203.0.113.11", True),
        ("Gi1/0/3", "203.0.113.10", False),
        ("Gi1/0/1", "198.51.100.10", False),
    ]
    # Another client takes the old address: it comes first, the earlier user after it.
    net.wired(
        "access",
        net.start + 2100,
        ("Gi1/0/2", PHONE, "198.51.100.10", 20),
        ("Gi1/0/3", PC, "203.0.113.11", 30, "pc-1"),
    )
    net.work(2100)
    net.clock = 2100
    found = net.ask("198.51.100.10")["clients"]
    assert [(x["mac"], x["match_now"]) for x in found] == [(PHONE, True), (PC, False)]
    assert [s["match"] for s in found[1]["stays"]] == [False, False, True]
    # Gone from every report: last seen, not now.
    net.clock = 2100 + netsearch.LIVE + 1
    assert not net.one(PC)["current"]
    # Back after days: a new stay.
    back = 2100 + 3 * 86400
    net.wired("access", net.start + back, ("Gi1/0/3", PC, "203.0.113.11", 30))
    net.work(back)
    assert len(net.one(PC)["stays"]) == 4


def test_a_silent_switch_does_not_move_its_clients(net):
    net.wired("access", net.start, ("Gi1/0/1", PC, None, 20))
    net.work()
    net.wired("core", net.start + 600, ("Te1/0/1", PC, None, 20))
    net.work(600)
    assert [s["port"] for s in net.one(PC)["stays"]] == ["Gi1/0/1"]
    net.wired("core", net.start + 3700, ("Te1/0/1", PC, None, 20))
    net.work(3700)
    assert [s["how"] for s in net.one(PC)["stays"]] == ["uplink", "learned"]


def test_wireless_and_virtual(net):
    net.wired(
        "access", net.start, ("Gi1/0/2", LAPTOP, None, 20), ("Gi1/0/3", VM, None, 30)
    )
    net.wifi(net.start, (LAPTOP, "198.51.100.40", "maria-laptop", "Staff"))
    net.put(
        "esxi_hosts",
        "host",
        {
            "vms": [
                {
                    "power": "on",
                    "name": "web-01",
                    "nics": [
                        {
                            "mac": VM,
                            "connected": True,
                            "ips": ["2001:db8::5", "203.0.113.5"],
                            "switch": "vSwitch0",
                            "portgroup": "DMZ",
                            "vlan": 30,
                        }
                    ],
                }
            ]
        },
        net.start,
        sampled=0,
    )
    net.work()
    laptop = net.one("maria")
    stay = laptop["stays"][0]
    assert (stay["kind"], stay["port"], stay["detail"]) == (
        "wireless",
        "AP-Lobby",
        "Staff",
    )
    assert stay["vlan"] == 20, "the switch port of the access point knows the VLAN"
    web = net.one("WEB-01")
    assert (web["ip"], web["stays"][0]["device_name"], web["stays"][0]["port"]) == (
        "203.0.113.5",
        "host",
        "vSwitch0",
    )


def test_a_vlan(net):
    net.wired(
        "access", net.start, ("Gi1/0/1", PC, None, 20), ("Gi1/0/3", PHONE, None, 30)
    )
    net.wired("lab", net.start, ("1", LAPTOP, None, 20))
    net.work()
    save = {"site": "HQ", "prefix": "198.51.100.0/24", "name": "Users", "vlan": 20}
    assert net.client.post("/ipam/subnets", json=save).is_success
    found = net.ask("vlan 20")
    assert {x["mac"] for x in found["clients"]} == {PC, LAPTOP} and found["total"] == 2
    hq, lab = found["vlans"]
    assert (hq["site"], hq["clients"], lab["site"], lab["clients"]) == (
        "HQ",
        1,
        "Lab",
        1,
    )
    assert [(d["name"], d["ports"]) for d in hq["devices"]] == [("access", 2)]
    assert [s["prefix"] for s in found["subnets"]] == ["198.51.100.0/24"]
    assert net.ask("198.51.100.9")["subnets"][0]["name"] == "Users"
    assert len(net.ask("20", limit=1)["clients"]) == 1


def test_names_from_dhcp_dns_notes_and_nicknames(net):
    net.wired("access", net.start, ("Gi1/0/1", PC, "198.51.100.10", 20))
    net.work()
    with db.engine.begin() as c:
        db.run(
            c,
            """INSERT INTO client_dns_names(tenant,site,ip,name,server,last_seen)
            VALUES('default','HQ','198.51.100.10','till-3.example.net','x',1)""",
        )
        db.run(
            c,
            """INSERT INTO client_identities(tenant,site,mac,ip,hostname,source,first_seen,last_seen)
            VALUES('default','HQ',:m,'198.51.100.77','badge_reader','x',1,1)""",
            m=PHONE,
        )
    assert net.client.post(
        "/clients/nickname", json={"site": "HQ", "mac": PC, "name": "Front till"}
    ).is_success
    assert net.client.post(
        "/ipam/addresses",
        json={"site": "HQ", "ip": "198.51.100.10", "name": "Checkout"},
    ).is_success
    for q in ("till-3", "front TILL", "checkout"):
        assert net.one(q)["mac"] == PC, q
    # Known to DHCP only: no place, and the wildcard in the name is a plain character.
    badge = net.one("badge_")
    assert (
        badge["stays"] == [] and badge["ip"] == "198.51.100.77" and not badge["current"]
    )
    assert net.ask("till_3")["clients"] == [] and net.ask("100%")["clients"] == []
    assert net.ask("198.51.100.10")["notes"][0]["name"] == "Checkout"
    # Managed devices answer too.
    assert [d["name"] for d in net.ask("192.0.2.11")["devices"]] == ["access"]
    assert [d["name"] for d in net.ask("acc")["devices"]] == ["access"]
    assert net.ask("x")["short"]


def test_who_may_search(net):
    c = net.client
    net.wired("access", net.start, ("Gi1/0/1", PC, "198.51.100.10", 20, "pc-1"))
    net.wired("lab", net.start, ("1", LAPTOP, "198.51.100.20", 20, "pc-2"))
    net.work()
    for name, body in {
        "reader": {"access": "read"},
        "labadmin": {"access": "none", "sites": [{"site": "Lab", "privilege": "full"}]},
        "watcher": {
            "access": "none",
            "sites": [{"site": "HQ", "privilege": "monitor"}],
        },
    }.items():
        r = c.post(
            "/members", json={"username": name, "password": "only-for-testing", **body}
        )
        assert r.is_success, r.text
    other = c.post(
        "/organizations",
        json={
            "name": "Bravo",
            "collector": "bravo",
            "administrator": {
                "username": "bravo-admin",
                "password": "only-for-testing",
            },
        },
    )
    assert other.is_success
    login(c, "reader")
    found = net.ask("pc-")
    assert found["clients"] is None and net.ask(PC)["clients"] is None
    assert net.ask("access")["devices"], "devices stay visible to viewers"
    login(c, "watcher")
    assert c.post("/search", json={"q": "pc-"}).status_code == 403
    login(c, "labadmin")
    assert [x["mac"] for x in net.ask("pc-")["clients"]] == [LAPTOP]
    assert (
        net.ask("198.51.100.10")["clients"] == [] and net.ask("access")["devices"] == []
    )
    assert [v["site"] for v in net.ask("20")["vlans"]] == ["Lab"]
    login(c, "bravo-admin")
    for q in (PC, "pc-", "198.51.100.10", "20", "core"):
        found = net.ask(q)
        assert not (found["clients"] or found["devices"] or found["vlans"]), q


def test_history_is_pruned_and_goes_with_the_device(net, monkeypatch):
    net.wired("access", net.start, ("Gi1/0/1", PC, None, 20))
    net.work()
    net.work(history.seconds("places") - 10)
    assert net.one(PC)["stays"]
    net.work(history.seconds("places") + 10)
    assert net.ask(PC)["clients"] == []
    net.wired("access", net.start, ("Gi1/0/1", PC, None, 20))
    net.work()
    import dbfailover
    import offboard

    net.wired("access", net.start, ("Gi1/0/3", PC, None, 30))
    with monkeypatch.context() as m:
        m.setattr(dbfailover, "mode", lambda: "fallback")
        net.work(120)
    assert [s["port"] for s in net.one(PC)["stays"]] == ["Gi1/0/1"]
    with db.engine.begin() as c:
        offboard.purge(c, net.ids["access"])
    assert net.ask(PC)["clients"] == []
