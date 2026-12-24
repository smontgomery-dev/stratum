"""What a change would disconnect (impact.py), on simulated networks. Documentation
addresses only, and nothing is ever sent to a device."""

import json

import pytest
from fastapi import HTTPException

import approvals
import db
import impact
from test_app import device, login


class Net:
    """HQ: fw - core - (access, spare), access - spare as a second path, access - far."""

    def __init__(self, client):
        self.client, self.ids, self.t = client, {}, db.now()
        self.ports, self.near = {}, {}
        self.macs = 0

    def site(self, name):
        assert self.client.post("/sites", json={"name": name}).is_success

    def add(self, name, site="HQ", platform="iosxe", **latest):
        n = len(self.ids) + 10
        body = dict(device, name=name, site=site, address=f"192.0.2.{n}")
        uid = self.client.post("/devices", json=body).json()["id"]
        self.ids[name] = uid
        self.ports[name], self.near[name] = {}, []
        with db.engine.begin() as c:
            db.run(c, "UPDATE devices SET platform=:p WHERE id=:i", p=platform, i=uid)
        self.write(name, **latest)
        return uid

    def write(self, name, due=None, **latest):
        body = {
            "status": "online",
            "stamp": self.t,
            "ports": list(self.ports[name].values()),
            "neighbors": self.near[name],
            **latest,
        }
        with db.engine.begin() as c:
            db.run(
                c,
                "UPDATE devices SET latest=:l,due=:d WHERE id=:i",
                l=json.dumps(body),
                d=self.t + 60 if due is None else due,
                i=self.ids[name],
            )

    def port(self, name, port, state="connected"):
        self.ports[name][port] = {"port": port, "state": state, "vlan": "trunk"}
        self.write(name)

    def hears(self, name, port, remote, remote_port=None, *roles, address=None):
        self.port(name, port)
        self.near[name].append(
            {
                "port": port,
                "remote_name": remote,
                "remote_address": address,
                "remote_port": remote_port,
                "protocol": "LLDP",
                "capabilities": list(roles),
            }
        )
        self.write(name)

    def cable(self, a, pa, b, pb):
        self.port(a, pa)
        self.port(b, pb)
        self.hears(a, pa, b + ".example.net", pb, "bridge")
        self.hears(b, pb, a, pa, "bridge")

    def client_at(self, at, port, how="learned", kind="wired", **more):
        self.macs += 1
        with db.engine.begin() as c:
            row = {
                "tenant": "default",
                "site": db.run(
                    c, "SELECT site FROM devices WHERE id=:i", i=self.ids[at]
                ).scalar(),
                "mac": f"00:11:22:00:{self.macs // 256:02x}:{self.macs % 256:02x}",
                "since": self.t - 100,
                "last_seen": self.t,
                "device": self.ids[at],
                "kind": kind,
                "port": port,
                "how": how,
                "ip": None,
                "name": None,
                **more,
            }
            db.run(
                c,
                f"INSERT INTO client_places({','.join(row)}) VALUES({','.join(':' + k for k in row)})",
                **row,
            )

    def wan(self, name, **more):
        row = {
            "device": self.ids[name],
            "name": "wan1",
            "position": 0,
            "status": "up",
            "since": 1,
            "first_seen": 1,
            "last_seen": self.t,
            **more,
        }
        with db.engine.begin() as c:
            db.run(
                c,
                f"INSERT INTO wan_links({','.join(row)}) VALUES({','.join(':' + k for k in row)})",
                **row,
            )

    def ask(self, *targets, effect="restart"):
        rows = [
            {"device": self.ids[t]}
            if isinstance(t, str)
            else {"device": self.ids[t[0]], "port": t[1]}
            for t in targets
        ]
        r = self.client.post("/impact", json={"targets": rows, "effect": effect})
        assert r.status_code == 200, r.text
        return r.json()


def names(answer, group="devices"):
    return sorted(i["name"] for i in answer[group]["items"])


@pytest.fixture
def net(client, monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    login(client)
    n = Net(client)
    n.site("HQ")
    for name in ("fw", "core", "access", "spare", "far"):
        n.add(name, platform="fortigate" if name == "fw" else "iosxe")
    n.cable("fw", "port1", "core", "Te1/0/1")
    n.cable("core", "Te1/0/2", "access", "Te1/1/1")
    n.cable("core", "Te1/0/3", "spare", "Te1/1/1")
    n.cable("access", "Gi1/0/48", "far", "Gi0/1")
    n.wan("fw")
    return n


def test_a_restart_cuts_off_what_is_behind(net):
    net.client_at("access", "Gi1/0/1", name="pc")
    net.client_at("far", "Gi0/2")
    net.client_at("spare", "Gi1/0/1")
    found = net.ask("access")
    assert names(found) == ["far"] and found["clients"]["total"] == 2
    assert found["level"] == "high" and found["alerts"] == []
    assert (
        found["summary"]
        == "1 switch and 2 clients lose their connection while it restarts."
    )
    assert {i["where"] for i in found["clients"]["items"]} == {
        "access · Gi1/0/1",
        "far · Gi0/2",
    }
    # Nothing hangs on the far switch but its own client.
    found = net.ask("far")
    assert found["level"] == "some" and found["devices"]["total"] == 0
    assert found["summary"] == "1 client loses its connection while it restarts."


def test_a_second_path_keeps_a_switch(net):
    net.cable("spare", "Te1/1/2", "access", "Te1/1/2")
    found = net.ask(("access", "Te1/1/1"), effect="shut")
    assert found["level"] == "none" and found["kept"] == ["access"]
    assert net.ask("spare")["devices"]["total"] == 0
    # The second path is down, so it does not count.
    net.port("spare", "Te1/1/2", "notconnect")
    found = net.ask(("access", "Te1/1/1"), effect="shut")
    assert names(found) == ["access", "far"] and found["kept"] == []


def test_a_second_path_through_a_silent_device_does_not_count(net):
    net.cable("spare", "Te1/1/2", "access", "Te1/1/2")
    net.write("spare", status="error")
    found = net.ask(("access", "Te1/1/1"), effect="shut")
    assert names(found) == ["access", "far"]
    # A silent switch on the only path does not make everything look cut off already.
    net.write("spare")
    net.write("core", status="error")
    assert names(net.ask("access")) == ["far"]


def test_one_of_two_cables(net):
    net.cable("core", "Te1/0/4", "access", "Te1/1/4")
    one = ("core", "TenGigabitEthernet1/0/2")
    assert net.ask(one, effect="shut")["devices"]["total"] == 0
    both = net.ask(one, ("core", "Te1/0/4"), effect="shut")
    assert names(both) == ["access", "far"]
    assert "until the ports are turned on again" in both["summary"]


def test_shutting_the_own_uplink_locks_stratum_out(net):
    found = net.ask(("access", "Te1/1/1"), effect="shut")
    assert found["alerts"] == [
        "Stratum reaches access through this port. It may not be able to turn it back on."
    ]
    # From the other end the core stays reachable.
    assert net.ask(("core", "Te1/0/2"), effect="shut")["alerts"] == []


def test_the_connectors_place_decides(net):
    with db.engine.begin() as c:
        db.run(
            c,
            """INSERT INTO site_connectors(id,tenant,site,name,expires,session_id,lan_address)
            VALUES('k','default','HQ','hq-connector',:e,'s','192.0.2.200')""",
            e=net.t + 999,
        )
    net.client_at("far", "Gi0/9", ip="192.0.2.200")
    found = net.ask(("access", "Te1/1/1"), effect="shut")
    # The connector sits behind this switch, so it still reaches it, but not the core.
    assert not any("Stratum reaches" in a for a in found["alerts"])
    found = net.ask(("access", "Gi1/0/48"), effect="shut")
    assert "hq-connector" in found["alerts"][0]
    assert "cannot undo" in found["alerts"][0]


def test_the_firewall_takes_the_internet(net):
    net.site("Branch")
    net.add("bfw", site="Branch", platform="fortigate")
    net.wan("bfw", public_ip="198.51.100.9")
    with db.engine.begin() as c:
        for i, peer in enumerate(("198.51.100.9", "203.0.113.5")):
            db.run(
                c,
                """INSERT INTO firewall_tunnels(device,name,tenant,site,peer,kind,status,since,first_seen,last_seen)
                VALUES(:d,:n,'default','HQ',:p,'ipsec','up',1,1,:t)""",
                d=net.ids["fw"],
                n=f"t{i}",
                p=peer,
                t=net.t,
            )
    found = net.ask("fw")
    assert found["alerts"] == [
        "HQ loses its internet connection.",
        "The VPN tunnel to Branch goes down.",
        "1 VPN tunnel to places outside Stratum goes down.",
    ]
    assert found["devices"]["total"] == 0  # the switches still reach each other
    # The core is the only way out.
    found = net.ask("core")
    assert names(found) == ["access", "far", "spare"]
    assert found["alerts"] == ["Only fw stays connected at HQ."]


def test_a_site_behind_a_direct_cable(net):
    net.site("Annex")
    net.add("annex", site="Annex")
    address = f"192.0.2.{len(net.ids) + 9}"
    net.hears("far", "Gi0/3", "annex", "Gi1", "bridge", address=address)
    net.hears("annex", "Gi1", "far", "Gi0/3", "bridge")
    found = net.ask("access")
    assert found["alerts"] == ["Annex goes offline completely."]
    assert names(found) == ["annex", "far"]
    # The same name at another address is some other device.
    net.near["far"][-1]["remote_address"] = "192.0.2.250"
    net.write("far")
    assert names(net.ask("access")) == ["far"]


def test_phones_access_points_and_their_clients(net):
    net.add("wlc", platform="c9800")
    net.cable("core", "Te1/0/9", "wlc", "Te0")
    points = [{"id": "a", "name": "AP-1", "address": None, "joined": True}]
    net.write("wlc", access_points=points)
    net.hears("access", "Gi1/0/5", "AP-1", None, "access-point")
    net.hears("access", "Gi1/0/6", "SEP001", None, "telephone")
    net.client_at("access", "Gi1/0/6", "advertised", name="SEP001")
    net.client_at("access", "Gi1/0/6", "behind", name="desk-pc")
    net.client_at("access", "Gi1/0/5", "advertised", name="AP-1")
    net.client_at("wlc", "AP-1", "wireless", "wireless", name="phone-1")
    found = net.ask("access")
    assert names(found, "access_points") == ["AP-1"]
    assert names(found, "phones") == ["SEP001"]
    assert names(found, "clients") == ["desk-pc", "phone-1"]
    found = net.ask(("access", "Gi1/0/5"), effect="bounce")
    assert names(found, "clients") == ["phone-1"] and not found["phones"]["total"]
    assert found["summary"].endswith("lose their connection for about 10 seconds.")
    # The access point keeps its power, but not its controller.
    found = net.ask("wlc")
    assert names(found, "clients") == ["phone-1"]
    assert "1 access point loses its wireless controller." in found["notes"]


def test_virtual_machines_go_with_their_host(net):
    net.add("esx", platform="esxi")
    net.hears("access", "Gi1/0/7", "esx", "vmnic0", "station")
    net.client_at("esx", "vSwitch0", "virtual", "virtual", name="db01")
    found = net.ask(("access", "Gi1/0/7"), effect="shut")
    assert names(found) == ["esx"] and names(found, "machines") == ["db01"]


def test_a_client_learned_over_an_uplink_is_behind_it(net):
    net.client_at("core", "Te1/0/2", "uplink")
    assert net.ask("spare")["clients"]["total"] == 0
    assert net.ask(("core", "Te1/0/2"), effect="shut")["clients"]["total"] == 1


def test_a_device_without_neighbors_is_placed_by_its_address(net):
    net.add("ups", platform="ups")
    found = net.ask("access")
    assert any("No cable is known for ups" in n for n in found["notes"])
    net.client_at("access", "Gi1/0/8", ip=f"192.0.2.{len(net.ids) + 9}")
    found = net.ask("access")
    assert names(found) == ["far", "ups"] and found["clients"]["total"] == 0


def test_corrections_of_the_diagram_count(net):
    def save(revision, **layout):
        r = net.client.post(
            "/diagrams", json={"site": "HQ", "revision": revision, "layout": layout}
        )
        assert r.is_success, r.text

    ends = lambda a, pa, b, pb: {
        "a": {"device": net.ids[a], "port": pa},
        "b": {"device": net.ids[b], "port": pb},
    }
    save(0, added=[ends("spare", None, "access", None)])
    assert net.ask(("access", "Te1/1/1"), effect="shut")["devices"]["total"] == 0
    save(1, hidden=[ends("access", "Gi1/0/48", "far", "Gi0/1")])
    assert net.ask("access")["devices"]["total"] == 0


def test_it_says_what_it_does_not_know(net):
    net.hears("access", "Gi1/0/20", "old-switch", None, "bridge")
    net.client_at("access", "Po5", "transit")
    found = net.ask("access")
    assert any("old-switch (access · Gi1/0/20)" in n for n in found["notes"])
    assert any("1 more client is on a port-channel" in n for n in found["notes"])
    assert found["clients"]["total"] == 0
    found = net.ask(("access", "Po5"), effect="shut")
    assert found["clients"]["total"] == 1
    assert any("which cables Po5 uses" in n for n in found["notes"])
    net.write("far", neighbors=None, stamp=net.t - 3600)
    notes = " ".join(net.ask("far")["notes"])
    assert "does not report neighbors" in notes and "not answered" in notes


def test_without_a_known_way_out_the_larger_part_stays(net):
    with db.engine.begin() as c:
        db.run(c, "DELETE FROM wan_links")
        db.run(c, "UPDATE devices SET platform='iosxe' WHERE id=:i", i=net.ids["fw"])
    found = net.ask(("core", "Te1/0/2"), effect="shut")
    assert names(found) == ["access", "far"]
    assert any("smaller part" in n for n in found["notes"])


def test_who_may_ask(net, client):
    net.site("Lab")
    net.add("lab", site="Lab")
    body = {"targets": [{"device": net.ids["access"]}]}
    assert client.post("/impact", json={"targets": []}).status_code == 422
    assert (
        client.post("/impact", json={"targets": [{"device": "nope"}]}).status_code
        == 404
    )
    for limits in ({"scope": "Lab", "sites": None}, {"scope": "", "sites": ["Lab"]}):
        user = {"role": "admin", "tenant": "default", "name": "x", **limits}
        with db.engine.connect() as c, pytest.raises(HTTPException) as refused:
            impact.assess(c, user, [(net.ids["access"], None)])
        assert refused.value.status_code == 404
    client.post("/logout")
    assert client.post("/impact", json=body).status_code == 401
    login(client, "viewer")
    assert client.post("/impact", json=body).status_code == 403


def test_names_of_other_sites_stay_hidden(net):
    net.site("Annex")
    net.add("annex", site="Annex")
    address = f"192.0.2.{len(net.ids) + 9}"
    net.hears("far", "Gi0/3", "annex", "Gi1", "bridge", address=address)
    user = {
        "role": "admin",
        "tenant": "default",
        "scope": "HQ",
        "sites": None,
        "name": "x",
    }
    with db.engine.connect() as c:
        found = impact.assess(c, user, [(net.ids["access"], None)])
    assert found["devices"]["total"] == 2 and names(found) == ["far"]
    assert found["alerts"] == ["1 other site goes offline completely."]


def test_both_ends_of_a_cable_are_one():
    class Peer:
        def __init__(self, *ports):
            self.ports = {impact.port_key(p): {"port": p} for p in ports}

        def port(self, name):
            return self.ports.get(impact.port_key(name)) if name else None

    one, two = Peer("Gi1/0/1", "Gi1/0/2"), Peer("Ethernet1", "Ethernet2")
    # The far end sends a description instead of its port, and still is the same cable.
    assert impact._match(
        one, two, [("Gi1/0/1", "Eth1")], [("Ethernet1", "to core")]
    ) == [("Gi1/0/1", "Ethernet1")]
    pairs = impact._match(
        one,
        two,
        [("Gi1/0/1", "Et1"), ("Gi1/0/2", "Et2")],
        [("Ethernet2", "GigabitEthernet1/0/2"), ("Ethernet1", "Gi1/0/1")],
    )
    assert sorted(pairs) == [("Gi1/0/1", "Ethernet1"), ("Gi1/0/2", "Ethernet2")]


def test_a_waiting_change_says_what_to_ask():
    row = {"kind": "port", "device": "d"}
    now = {"enabled": True, "mode": "access", "access_vlan": 1, "poe": "auto"}

    def cuts(**after):
        """The ports a stored change takes down, and how."""
        job = {"before": now, "after": {**now, **after}}
        asked = approvals._impact(row, {"port": "Gi1", "job": job})
        assert asked["targets"] == [{"device": "d", "port": "Gi1"}]
        change = impact.Change(**asked["change"])
        ports, effect, _ = impact._cuts(change, "Gi1")
        return effect if ports else None

    assert cuts(enabled=False) == "shut"
    assert cuts(access_vlan=2) == cuts(poe="off") == "change"
    assert cuts(description="x") is None
    now["enabled"] = False
    assert cuts(enabled=True) is cuts(access_vlan=2) is None
    assert approvals._impact(row, {"port": "Gi1"}) is None
    assert approvals._impact(row, {"port": "Gi1", "bounce": True}) == {
        "effect": "bounce",
        "targets": [{"device": "d", "port": "Gi1"}],
    }
    assert approvals._impact({"kind": "firmware", "device": "d"}, {}) == {
        "effect": "restart",
        "targets": [{"device": "d"}],
    }
    assert approvals._impact({"kind": "vlan", "device": "d"}, {}) is None
    several = approvals._impact(
        {"kind": "rollout", "device": None}, {"request": {"waves": [["a"], ["b", "c"]]}}
    )["several"]
    assert [(q["title"], len(q["targets"])) for q in several] == [
        ("Pilot", 1),
        ("Wave 2", 2),
    ]
    wizard = {"kind": "guard", "device": None}
    ask = lambda kind, members: approvals._impact(
        wizard, {"intent": {"kind": kind, "members": members}}
    )
    assert ask("port_vlan", {"d": ["Gi1"]}) == {
        "effect": "change",
        "targets": [{"device": "d", "port": "Gi1"}],
    }
    assert ask("poe", {"d": ["Gi1"]})["effect"] == "bounce"
    assert ask("lacp", {"d": []})["effect"] == "depends"
