"""The quarantine network of a site (quarantine_network.py and its two makes), against the
demo firewalls of quarantine_lab.py. Nothing here was captured from a device.

The heart of it: the setup is run with a failure at every single change, of every kind, and
afterwards everything that existed before must be exactly as it was."""

import asyncio
import json
from ipaddress import IPv4Network

import httpx
import pytest

import drivers
import fortigate_setup as setup
import quarantine_lab as lab
import quarantine_network as qn
import quarantine_network_fortigate as fg
import quarantine_network_side as side
import quarantine_network_watchguard as wgq
import watchguard_setup as wg

TASK = {"vlan": 873, "subnet": "172.16.213.0/26", "link": "internal", "access": ["10.1.0.0/24", "10.44.0.0/16"]}  # fmt: skip
HOW = ("refuse", "lost", "done", "dead")
CONNECT, HOST_KEY = drivers.ssh_connect, drivers.host_key


@pytest.fixture(autouse=True)
def _networks(monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")


# ---------------------------------------------------------------- the FortiGate


def forti(gate, op, **more):
    task = {"op": "qnet-" + op, "make": "fortigate", **TASK, **more}
    found = asyncio.run(fg.run(lab.FORTI, lab.ACCOUNT, task, transport=httpx.MockTransport(gate)))  # fmt: skip
    return json.loads(json.dumps(found))


def reviewed(gate, **more):
    found = forti(gate, "read")
    assert found["status"] == "online", found
    return setup.digest(fg.lines(found["qnet"], {**TASK, **more}))


def test_the_review_writes_nothing_and_the_setup_adds_only_its_own():
    gate = lab.Forti()
    before = gate.state()
    found = forti(gate, "apply", approve=reviewed(gate))
    assert gate.sent and all(
        m == "POST" or "action=move" not in p for m, p in gate.sent
    )
    assert found["status"] == "online", found
    assert {x["state"] for x in found["setup"]} == {"done"}
    after = gate.state()
    # Everything that was there is there, unchanged and in the same order.
    for table, rows in before.items():
        kept = [r for r in after[table] if not str(r.get("name", "")).startswith("stratum-quar") and r.get("interface") != "stratum-quar"]  # fmt: skip
        assert kept == rows, table
    link = next(r for r in after[lab.LINK] if r["name"] == "stratum-quar")
    assert (link["alias"], link["vlanid"], link["interface"], link["ip"], link["allowaccess"]) == ("stratum-quarantine-vlan", 873, "internal", "172.16.213.1 255.255.255.192", "")  # fmt: skip
    assert "Created by Stratum" in link["description"]
    served = next(r for r in after[lab.DHCP] if r["interface"] == "stratum-quar")
    assert served["ip-range"] == [{"id": 1, "start-ip": "172.16.213.10", "end-ip": "172.16.213.62"}]  # fmt: skip
    names = [r["name"] for r in after[lab.POLICY]]
    # Stratum's block lists stay on top, the administrator's policies below.
    assert names[0] == "stratum-flare-in" and names[-2:] == ["lan out", "voice out"]
    assert names[1:-2] == ["stratum-quarantine-access", "stratum-quarantine-dns-1", "stratum-quarantine-dns-2", "stratum-quarantine-private", "stratum-quarantine-internet"]  # fmt: skip
    assert all(r["logtraffic"] == "all" and "Created by Stratum" in r["comments"] for r in after[lab.POLICY] if r["name"].startswith("stratum-quarantine"))  # fmt: skip
    # What a client in quarantine can do, as the FortiGate reads its policies.
    assert (
        gate.reaches("internal", "stratum-quar")["name"] == "stratum-quarantine-access"
    )
    assert gate.reaches("stratum-quar", "internal") is None  # nothing allows it: denied
    assert gate.reaches("stratum-quar", "voice") is None
    # Out: the internet, with NAT, and its DNS servers. No private network, whatever is
    # behind the internet side, and nothing is opened from the internet in.
    out = gate.passes("stratum-quar", "wan1", "203.0.113.80")
    assert (out["name"], out["action"], out["nat"], out["service"]) == ("stratum-quarantine-internet", "accept", "enable", [{"name": "ALL"}])  # fmt: skip
    assert gate.passes("stratum-quar", "wan1", "96.45.45.45")["name"] == "stratum-quarantine-dns-1"  # fmt: skip
    for private in ("10.9.9.9", "172.16.0.1", "172.31.255.254", "192.168.1.1", "169.254.169.254", "100.64.0.1"):  # fmt: skip
        stop = gate.passes("stratum-quar", "wan1", private)
        assert (stop["name"], stop["action"]) == ("stratum-quarantine-private", "deny"), private  # fmt: skip
    assert gate.reaches("wan1", "stratum-quar") is None
    assert forti(gate, "state")["setup"] == [{"part": "vlan", "state": "ready", "detail": "Everything is in place."}]  # fmt: skip


def test_removing_leaves_the_firewall_as_it_was():
    gate = lab.Forti()
    before = gate.state()
    assert forti(gate, "apply", approve=reviewed(gate))["status"] == "online"
    found = forti(gate, "remove")
    assert found["status"] == "online" and "Removed" in found["setup"][0]["detail"]
    assert gate.state() == before
    assert "Nothing" in forti(gate, "remove")["setup"][0]["detail"]


def writes(make):
    gate = make()
    assert forti(gate, "apply", approve=reviewed(gate))["status"] == "online"
    return len(gate.sent)


def test_a_failure_at_any_change_leaves_nothing_behind():
    """Every change of the setup, failing in every way. What was there stays as it was."""
    total = writes(lab.Forti)
    assert total > 15
    seen = 0
    for how in HOW:
        for at in range(1, total + 1):
            gate = lab.Forti()
            before, approve = gate.state(), reviewed(gate)
            gate.fault = lab.Fault(at, how)
            found = forti(gate, "apply", approve=approve)
            assert found["status"] == "error", (how, at)
            for table, rows in before.items():
                kept = [r for r in gate.state()[table] if r in rows]
                assert kept == rows, (
                    how,
                    at,
                    table,
                )  # nothing of the customer's changed
            if how == "dead":
                # The firewall answers nothing more: Stratum says that something may be left.
                assert found["left"] is True or not gate.own_objects(), (how, at)
                gate.fault = lab.Fault()
                assert forti(gate, "remove")["status"] == "online"
            else:
                assert found["left"] is False and "took its changes back" in found["reason"] or at == 1 and how != "done", (how, at, found)  # fmt: skip
            assert gate.state() == before, (how, at)
            seen += 1
    assert seen == 4 * total


def test_a_policy_on_any_interface_is_blocked_both_ways():
    gate = lab.Forti()
    gate.tables[lab.POLICY].append({"policyid": 12, "name": "everything", "srcintf": [{"name": "any"}], "dstintf": [{"name": "any"}], "srcaddr": [{"name": "all"}], "dstaddr": [{"name": "all"}], "service": [{"name": "ALL"}], "action": "accept", "status": "enable"})  # fmt: skip
    assert forti(gate, "apply", approve=reviewed(gate))["status"] == "online"
    stop = gate.passes("stratum-quar", "internal", "10.1.0.20")
    assert (stop["name"], stop["action"]) == ("stratum-quarantine-private", "deny")
    assert gate.passes("stratum-quar", "internal", "203.0.113.9")["name"] == "stratum-quarantine-block"  # fmt: skip
    assert (
        gate.reaches("internal", "stratum-quar")["name"] == "stratum-quarantine-access"
    )
    assert gate.passes("wan1", "stratum-quar", "172.16.213.20")["name"] == "stratum-quarantine-block-in"  # fmt: skip
    assert gate.passes("stratum-quar", "wan1", "203.0.113.9")["name"] == "stratum-quarantine-internet"  # fmt: skip
    assert (
        gate.reaches("voice", "stratum-quar")["name"] == "stratum-quarantine-block-in"
    )
    assert (
        gate.reaches("internal", "stratum-quar")["name"] == "stratum-quarantine-access"
    )
    assert gate.reaches("internal", "wan1")["name"] == "lan out"  # as before


@pytest.mark.parametrize(
    ("change", "said"),
    [
        (lambda g: g.glob.update({"vdom-mode": "multi-vdom"}), "VDOMs"),
        (lambda g: g.boss.update(type="fortimanager"), "FortiManager"),
        (lambda g: g.own.update(opmode="transparent"), "transparent"),
        (lambda g: (g.ha.update(mode="a-p"), g.sums.extend([{"checksum": {"all": "a"}}, {"checksum": {"all": "b"}}])), "cluster"),
        (lambda g: g.tables[lab.LINK].append({"name": "cams", "type": "vlan", "interface": "internal", "vlanid": 873, "ip": "10.9.0.1 255.255.255.0"}), "VLAN 873 is already used"),
        (lambda g: g.tables[lab.LINK].append({"name": "lab", "type": "physical", "ip": "172.16.213.33 255.255.255.224", "status": "up"}), "overlaps"),
        (lambda g: g.live.append({"ip_mask": "172.16.0.0/16", "interface": "internal"}), "route to 172.16.0.0/16"),
    ],
)  # fmt: skip
def test_what_stops_the_setup_before_anything_is_written(change, said):
    gate = lab.Forti()
    approve = reviewed(gate)
    change(gate)
    before = gate.state()
    found = forti(gate, "apply", approve=approve)
    assert found["status"] == "error" and said in found["reason"], found
    assert not gate.sent and gate.state() == before


@pytest.mark.parametrize(("link", "said"), [("wan1", "internet"), ("voice", "not a port"), ("fortilink", "FortiLink"), ("dmz", "turned off"), ("nothing", "no interface")])  # fmt: skip
def test_an_interface_that_must_not_carry_it(link, said):
    gate = lab.Forti()
    found = forti(gate, "apply", link=link, approve="0" * 64)
    assert found["status"] == "error" and said in found["reason"], found
    assert not gate.sent


def test_a_firewall_that_changed_since_the_review_is_not_touched():
    gate = lab.Forti()
    approve = reviewed(gate)
    gate.dns["primary"] = "1.1.1.1"  # the review named the other one
    found = forti(gate, "apply", approve=approve)
    assert "changed since you checked" in found["reason"] and not gate.sent


def test_a_token_that_may_only_read_and_an_administrator():
    gate = lab.Forti()
    approve = reviewed(gate)
    gate.readonly = True
    found = forti(gate, "apply", approve=approve)
    assert "needs Read/Write" in found["reason"] and not gate.own_objects()
    assert qn._refused(found)
    found = forti(gate, "apply", approve=approve, sign=list(lab.ADMIN))
    assert found["status"] == "online" and gate.signed == 1


def test_what_somebody_changed_later_is_found():
    gate = lab.Forti()
    assert forti(gate, "apply", approve=reviewed(gate))["status"] == "online"
    rows = gate.tables[lab.POLICY]
    rows.remove(next(r for r in rows if r["name"] == "stratum-quarantine-private"))
    rows.insert(0, {"policyid": 40, "name": "let them out", "srcintf": [{"name": "stratum-quar"}], "dstintf": [{"name": "wan1"}], "srcaddr": [{"name": "all"}], "dstaddr": [{"name": "all"}], "service": [{"name": "ALL"}], "action": "accept"})  # fmt: skip
    next(r for r in gate.tables[lab.LINK] if r["name"] == "stratum-quar")["allowaccess"] = "https"  # fmt: skip
    said = " ".join(x["detail"] for x in forti(gate, "state")["setup"])
    assert "stratum-quarantine-private is gone" in said and "let them out now allows" in said and "management access" in said  # fmt: skip


def test_a_block_of_private_networks_that_was_moved_down_is_found():
    gate = lab.Forti()
    assert forti(gate, "apply", approve=reviewed(gate))["status"] == "online"
    rows = gate.tables[lab.POLICY]
    stop = next(r for r in rows if r["name"] == "stratum-quarantine-private")
    rows.remove(stop)
    rows.append(stop)
    said = " ".join(x["detail"] for x in forti(gate, "state")["setup"])
    assert "below stratum-quarantine-internet" in said


# ---------------------------------------------------------------- the Firebox

BOX_TASK = {**TASK, "link": "3"}


def firebox(monkeypatch, box, op, **more):
    async def main():
        server, ssh = await box.listen()

        def connect(address, **kw):
            assert (address, kw["port"]) == (lab.BOX, 4118)
            return CONNECT("127.0.0.1", **{**kw, "port": ssh})

        async def host_key(address, port=22, legacy=False):
            return await HOST_KEY("127.0.0.1", ssh, legacy)

        monkeypatch.setattr(drivers, "ssh_connect", connect)
        monkeypatch.setattr(drivers, "host_key", host_key)
        pin = __import__("hashlib").sha256(lab.HOST_KEY.public_data).hexdigest()
        task = {"op": "qnet-" + op, "make": "watchguard", **BOX_TASK, "sign": list(lab.ADMIN), "pin": pin, **more}  # fmt: skip
        try:
            return await wgq.run(lab.BOX, ("", ""), task)
        finally:
            server.close()

    return json.loads(json.dumps(asyncio.run(main())))


def box_reviewed(monkeypatch, box, **more):
    found = firebox(monkeypatch, box, "read", **more)
    assert found["status"] == "online", found
    return setup.digest(wgq.lines(found["qnet"], {**BOX_TASK, **more}))


def test_the_firebox_gets_its_vlan_and_policies(monkeypatch):
    box = lab.Box()
    before = box.state()
    found = firebox(monkeypatch, box, "apply", approve=box_reviewed(monkeypatch, box))
    assert found["status"] == "online", found
    assert not box.broken
    vlan = box.vlans["stratum-quarantine-vlan"]
    assert (vlan["id"], vlan["zone"], vlan["address"], vlan["members"]) == (873, "custom", "172.16.213.1/26", {3: "tagged"})  # fmt: skip
    assert vlan["dhcp"] == "dhcpserver start-addr 172.16.213.10 172.16.213.62 8 dns-server 9.9.9.9 149.112.112.112"  # fmt: skip
    rules = {k: v for k, v in box.rules.items() if k.startswith("stratum-")}
    assert sorted(rules) == sorted(f"stratum-quarantine-{x}" for x in wgq.RULES)
    assert rules["stratum-quarantine-rdp"] == {"type": "RDP", "from": "network-ip 10.1.0.0/24 network-ip 10.44.0.0/16", "to": "alias stratum-quarantine-vlan", "action": "allowed", "log": True}  # fmt: skip
    assert rules["stratum-quarantine-private"] == {"type": "Any", "from": "alias stratum-quarantine-vlan", "to": "network-ip 10.0.0.0/8 network-ip 172.16.0.0/12 network-ip 192.168.0.0/16 network-ip 169.254.0.0/16 network-ip 100.64.0.0/10", "action": "denied", "log": True}  # fmt: skip
    assert rules["stratum-quarantine-internet"] == {"type": "Any", "from": "alias stratum-quarantine-vlan", "to": "alias Any-External", "action": "allowed", "log": True}  # fmt: skip
    assert (
        rules["stratum-quarantine-dns"]["to"]
        == "host-ip 9.9.9.9 host-ip 149.112.112.112"
    )
    assert rules["stratum-quarantine-block"] == {"type": "Any", "from": "alias stratum-quarantine-vlan", "to": "alias Any", "action": "denied", "log": True}  # fmt: skip
    # What was there is as it was.
    assert [box.ports, {"staff": box.vlans["staff"]}, {k: v for k, v in box.rules.items() if not k.startswith("stratum-")}] == before  # fmt: skip
    assert firebox(monkeypatch, box, "state")["setup"][0]["state"] == "ready"
    assert firebox(monkeypatch, box, "remove")["status"] == "online"
    assert box.state() == before


@pytest.mark.parametrize("name", ["private", "internet", "block", "block-in", "rdp"])
def test_a_policy_of_the_firebox_that_is_gone_is_found(monkeypatch, name):
    box = lab.Box()
    approve = box_reviewed(monkeypatch, box)
    assert firebox(monkeypatch, box, "apply", approve=approve)["status"] == "online"
    del box.rules[f"stratum-quarantine-{name}"]
    [found] = firebox(monkeypatch, box, "state")["setup"]
    assert found["state"] == "fail" and f"stratum-quarantine-{name} " in found["detail"]


@pytest.mark.parametrize("port", ["1", "2", "4", "0"])
def test_a_port_with_a_network_is_never_made_a_vlan_port(monkeypatch, port):
    box = lab.Box()
    before = box.state()
    found = firebox(monkeypatch, box, "read", link=port)
    why = found["qnet"]["links"][int(port)]["fit"]
    assert "cannot see that this interface is of the type VLAN" in why
    found = firebox(monkeypatch, box, "apply", link=port, approve="0" * 64)
    assert found["status"] == "error" and "type VLAN" in found["reason"]
    assert not box.broken and box.state() == before
    assert not [x for x in box.seen if x.startswith(("vlan", "configure"))]


def test_a_failure_at_any_command_leaves_the_firebox_as_it_was(monkeypatch):
    box = lab.Box()
    approve = box_reviewed(monkeypatch, box)
    assert firebox(monkeypatch, box, "apply", approve=approve)["status"] == "online"
    total = box.fault.count
    assert total > 8
    for how in HOW:
        for at in range(1, total + 1):
            box = lab.Box(lab.Fault(at, how))
            before = box.state()
            found = firebox(monkeypatch, box, "apply", approve=approve)
            assert found["status"] == "error", (how, at)
            assert not box.broken
            if how == "dead":
                box.fault = lab.Fault()
                assert firebox(monkeypatch, box, "remove")["status"] == "online"
            else:
                assert found["left"] is False, (how, at, found)
            assert box.state() == before, (how, at)


def test_a_locked_or_managed_firebox_is_not_touched(monkeypatch):
    box = lab.Box()
    approve = box_reviewed(monkeypatch, box)
    box.locked = True
    found = firebox(monkeypatch, box, "apply", approve=approve)
    assert "does not allow changes now" in found["reason"] and not box.own_objects()
    box.locked, box.tags = False, "<managed-by-wsm>"
    assert "Management Server" in firebox(monkeypatch, box, "apply", approve=approve)["reason"]  # fmt: skip
    assert not box.own_objects()


# ---------------------------------------------------------------- the choice


FOUND = {"links": [{"name": "internal", "network": "10.1.0.0/24", "wan": False, "fit": "", "tagged": True, "vlan": None}, {"name": "port5", "network": "192.168.5.0/24", "wan": False, "fit": "", "tagged": False, "vlan": None}], "routes": ["0.0.0.0/0", "10.44.0.0/16"], "vlans": [20], "dns": [], "typed": False}  # fmt: skip


def test_an_unusual_vlan_and_a_network_nothing_uses():
    net = side.net
    vlan, subnet = qn.choose(FOUND, "Austin", {873, 867}, [net("172.16.0.0/17")], ())
    assert vlan == 859 and subnet.subnet_of(net("172.16.128.0/17")) and 200 <= int(str(subnet).split(".")[2]) <= 249  # fmt: skip
    # The VLAN of the other sites, when it is free here. Another site, another network.
    assert qn.choose(FOUND, "Austin", set(), [], (811,))[0] == 811
    assert qn.choose(FOUND, "Austin", set(), [], ())[1] != qn.choose(FOUND, "Boston", set(), [], ())[1]  # fmt: skip
    taken = {**FOUND, "routes": ["172.16.0.0/12"]}
    with pytest.raises(setup.Problem, match="no free VLAN or network"):
        qn.choose(taken, "Austin", set(), [], ())
    assert all(600 <= v <= 989 and v % 10 for v in qn.VLANS) and len(set(qn.VLANS)) == len(qn.VLANS)  # fmt: skip


def test_the_interface_the_switches_are_behind():
    ip = qn.ipaddress.IPv4Address
    assert qn.suggest(FOUND, [ip("192.168.5.20")]) == "port5"
    assert qn.suggest(FOUND, []) == "internal"  # it already carries VLANs
    plain = {**FOUND, "links": [{**x, "tagged": False} for x in FOUND["links"]]}
    assert qn.suggest(plain, []) is None  # Stratum cannot know: the one question
    assert qn.suggest({**plain, "links": plain["links"][:1]}, []) == "internal"


def test_names_say_where_they_come_from():
    assert side.VLAN == "stratum-quarantine-vlan" and len(fg.IFACE) <= 15
    assert "Created by Stratum" in side.NOTE and len(side.VLAN) <= 25
    assert wg.has("x stratum-quarantine-vlan y", side.VLAN)


# ------------------------------------------- from the console, firewall and switches

import threading
from types import SimpleNamespace

import connection_checks
import db
import poll
import port_config
import quarantine
from test_app import login
from test_port_config import (
    NX_ALL,
    Cli,
    fast,  # noqa: F401
    ready,
)
from test_switch_config import Switch

TRUNK = [x for x in NX_ALL if "mode access" not in x and "allowed vlan" not in x] + ["switchport mode trunk", "switchport trunk allowed vlan 10,20"]  # fmt: skip
NEIGHBOR = {"port": "Eth1/6", "remote_name": "core-1", "capabilities": ["bridge", "router"]}  # fmt: skip


def firewall(name, site, platform, address):
    uid = (name.encode().hex() + "0" * 24)[:24]
    with db.engine.begin() as c:
        db.run(c, "INSERT INTO sites(tenant,name) VALUES('default',:s) ON CONFLICT DO NOTHING", s=site)  # fmt: skip
        db.run(
            c,
            """INSERT INTO devices(id,name,address,site,platform,secret,tenant,collector,due)
            VALUES(:i,:n,:a,:s,:p,:x,'default','local',0)""",
            i=uid, n=name, a=address, s=site, p=platform,
            x=db.vault().encrypt(json.dumps(lab.ACCOUNT).encode()).decode(),
        )  # fmt: skip
    return uid


@pytest.fixture
def site(client, monkeypatch):
    """A site with a FortiGate and one NX-OS switch, behind a worker as in production."""
    login(client)
    monkeypatch.setattr(drivers, "UNDO_SETTLE", 0)
    monkeypatch.setattr(connection_checks, "WAIT_FOR_WORKER", 60)
    at = SimpleNamespace(client=client, gate=lab.Forti(), tasks=[])
    at.switch = ready(client, ports=[{"port": "Eth1/5", "vlan": "10"}, {"port": "Eth1/6", "vlan": "trunk", "neighbor": "core-1"}])  # fmt: skip
    with db.engine.begin() as c:
        latest = json.loads(db.run(c, "SELECT latest FROM devices WHERE id=:i", i=at.switch).scalar())  # fmt: skip
        latest["neighbors"] = [NEIGHBOR]
        db.run(c, "UPDATE devices SET latest=:l WHERE id=:i", l=json.dumps(latest), i=at.switch)  # fmt: skip
        db.run(c, "DELETE FROM audit WHERE action='test connection'")
    at.fw = firewall("sandbox-fw", "sandbox", "fortigate", lab.FORTI)
    at.whole = Switch("nxos")
    at.link = Cli("nxos", "Ethernet1/6", TRUNK)
    monkeypatch.setattr(drivers, "ssh_connect", lambda *a, **k: at.whole)
    real = setup.run

    async def run(address, account, task, transport=None, opener=None):
        at.tasks.append(task["op"])
        return await real(address, account, task, httpx.MockTransport(at.gate))

    monkeypatch.setattr(setup, "run", run)
    stop = threading.Event()

    def worker():
        while not stop.is_set():
            asyncio.run(connection_checks.once())
            with db.engine.begin() as c:
                db.run(c, "UPDATE audit SET stamp=stamp-100 WHERE action='test connection' AND stamp>:t", t=db.now() - 50)  # fmt: skip
            stop.wait(0.02)

    thread = threading.Thread(target=worker)
    thread.start()
    yield at
    stop.set()
    thread.join()


def call(at, path="", **body):
    r = at.client.post("/quarantine-network" + path, json=body)
    assert r.is_success, r.text
    return r.json()


def made(at):
    plan = call(at, "/plan", device=at.fw)
    assert plan.get("approve"), plan
    keep = {k: plan[k] for k in ("link", "vlan", "subnet", "access", "approve")}
    return plan, call(at, device=at.fw, **keep)


def at_the_switch(at):
    """Run the one job that is queued, at the part of the switch it is for."""
    with db.engine.begin() as c:
        port = db.run(c, "SELECT port FROM port_jobs WHERE state='queued'").scalar()
    handler = at.whole if port == port_config.SWITCH else at.link.nxapi
    return asyncio.run(poll.port_once(httpx.MockTransport(handler)))


def carried(at, rounds=30):
    found = call(at, "/switches", site="sandbox", start=[at.switch])
    while found["working"] and rounds:
        rounds -= 1
        at_the_switch(at)
        found = call(at, "/switches", site="sandbox")
    return found


def test_an_upgrade_alone_touches_no_device(site):
    """The new version is running and the pages are open: nothing is sent anywhere."""
    found = site.client.get("/quarantine-network", params={"site": "sandbox"}).json()
    assert found["network"] is None and found["switches"] == []
    assert [f["able"] for f in found["firewalls"]] == [True]
    site.client.get("/quarantine", params={"site": "sandbox"})
    site.client.get("/setup-guide")
    with db.engine.begin() as c:
        assert db.run(c, "SELECT COUNT(*) FROM port_jobs").scalar() == 0
        assert db.run(c, "SELECT COUNT(*) FROM quarantine_networks").scalar() == 0
    assert not site.tasks and not site.gate.sent and not site.whole.sent


def test_one_prompt_sets_up_the_firewall_and_the_switch(site):
    before = site.gate.state()
    plan, found = made(site)
    # The review read, and wrote nothing. Stratum chose everything itself.
    assert (plan["vlan"], plan["link"], plan["switches"]) == (873, "internal", 1)
    assert IPv4Network(plan["subnet"]) in qn.BLOCKS  # fmt: skip
    assert site.tasks == ["qnet-read", "qnet-apply"]
    net = found["network"]
    assert (net["state"], net["vlan"], net["drift"]) == ("ready", 873, [])
    assert found["name"] == "stratum-quarantine-vlan"
    with db.engine.begin() as c:
        assert quarantine._vlan(c, "default", "sandbox") == 873
        # Until the switch has the VLAN, a client on it cannot be moved there.
        assert "not on this switch yet" in qn.ready(
            c, "default", "sandbox", site.switch
        )
    [switch] = found["switches"]
    assert (switch["stage"], switch["links"]) == ("none", [{"port": "Eth1/6", "to": "core-1", "state": ""}])  # fmt: skip
    assert "cannot see which switch port" in found["cable"]

    found = carried(site)
    [switch] = found["switches"]
    assert (switch["stage"], found["working"]) == ("done", False), switch
    assert site.whole.vlans[873] == "stratum-quarantine-vlan"
    # One line went to the link: the list it had, and the new VLAN. Nothing else changed,
    # and the undo the switch held for it is gone again.
    assert site.link.sent == ["switchport trunk allowed vlan 10,20,873"]
    assert [x for x in site.link.lines if "allowed" not in x] == [x for x in TRUNK if "allowed" not in x]  # fmt: skip
    assert site.link.schedules == {} and site.link.jobs == {}
    with db.engine.begin() as c:
        assert qn.ready(c, "default", "sandbox", site.switch) == ""

    # Check finds it as it was made; Remove takes only Stratum's parts away.
    assert call(site, "/check", site="sandbox")["network"]["drift"] == []
    gone = call(site, "/remove", site="sandbox")
    assert gone["network"] is None and site.gate.state() == before
    with db.engine.begin() as c:
        assert quarantine._vlan(c, "default", "sandbox") is None


@pytest.mark.parametrize(
    ("lines", "stage", "said"),
    [
        ([*TRUNK[:-1], "switchport trunk allowed vlan 1-4094"], "done", ""),
        (NX_ALL, "hand", "switchport trunk allowed vlan add 873"),
    ],
)
def test_a_link_that_carries_everything_and_one_that_is_no_trunk(site, lines, stage, said):  # fmt: skip
    site.link.lines = list(lines)
    made(site)
    [switch] = carried(site)["switches"]
    assert switch["stage"] == stage, switch
    assert said in switch["steps"]
    assert site.link.sent == [] and site.link.lines == list(lines)  # never changed


def test_a_switch_that_refuses_stops_everything_after_it(site):
    made(site)
    site.link.reject = ("allowed vlan",)
    found = carried(site)
    [switch] = found["switches"]
    assert switch["stage"] == "failed" and "changed nothing else" in switch["note"]
    assert [x for x in site.link.lines if "allowed" in x] == ["switchport trunk allowed vlan 10,20"]  # fmt: skip
    with db.engine.begin() as c:
        assert "not on this switch yet" in qn.ready(
            c, "default", "sandbox", site.switch
        )


def test_a_firewall_that_fails_halfway_leaves_no_row_and_no_parts(site):
    before = site.gate.state()
    plan = call(site, "/plan", device=site.fw)
    site.gate.fault = lab.Fault(6, "refuse")
    keep = {k: plan[k] for k in ("link", "vlan", "subnet", "access", "approve")}
    found = call(site, device=site.fw, **keep)
    assert found["error"] and not found["left"]
    assert site.gate.state() == before
    status = site.client.get("/quarantine-network", params={"site": "sandbox"}).json()
    assert status["network"] is None
    with db.engine.begin() as c:
        assert quarantine._vlan(c, "default", "sandbox") is None


def test_only_when_device_changes_are_on(site):
    off = site.client.post("/settings/device-writes", json={"enabled": False, "name": "ports"})  # fmt: skip
    assert off.is_success
    r = site.client.post("/quarantine-network/plan", json={"device": site.fw})
    assert r.status_code == 409 and "Device writes" in r.text and not site.tasks
    found = site.client.get("/quarantine-network", params={"site": "sandbox"}).json()
    assert "Device writes" in found["why"]


def test_a_switch_that_cannot_hold_the_undo_is_not_changed(site):
    made(site)
    site.link.no_scheduler = True
    [switch] = carried(site)["switches"]
    assert switch["stage"] == "failed", switch
    assert site.link.sent == [] and [x for x in site.link.lines if "allowed" in x] == ["switchport trunk allowed vlan 10,20"]  # fmt: skip


def test_a_firebox_is_set_up_with_the_account_stratum_made(site, monkeypatch):
    """No sign-in is asked for, and a scheduled new password waits until the job is over."""
    box, pin = lab.Box(), __import__("hashlib").sha256(lab.HOST_KEY.public_data).hexdigest()  # fmt: skip
    uid = firewall("sandbox-box", "sandbox", "watchguard", lab.BOX)
    with db.engine.begin() as c:
        db.run(
            c,
            """INSERT INTO firewall_accounts(device,secret,port,host_key,actor,changed)
            VALUES(:d,:s,4118,:k,'admin',:t)""",
            d=uid, s=wg._seal(list(lab.ADMIN)), k=pin, t=db.now(),
        )  # fmt: skip
    asked = []

    async def run(address, account, task, transport=None, opener=None):
        asked.append(task)
        server, ssh = await box.listen()
        monkeypatch.setattr(drivers, "ssh_connect", lambda a, **k: CONNECT("127.0.0.1", **{**k, "port": ssh}))  # fmt: skip
        monkeypatch.setattr(drivers, "host_key", lambda a, port=22, legacy=False: HOST_KEY("127.0.0.1", ssh, legacy))  # fmt: skip
        try:
            return await wgq.run(address, account, task)
        finally:
            server.close()

    monkeypatch.setattr(setup, "run", run)
    before = box.state()
    # A Firebox does not show its networks, so a site without any has to name them.
    plan = call(site, "/plan", device=uid)
    assert plan["choose"] and "under Details" in plan["error"] and plan["links"]
    plan = call(site, "/plan", device=uid, link="3", access=["10.1.0.0/24"])
    assert plan.get("approve"), plan
    keep = {k: plan[k] for k in ("link", "vlan", "subnet", "access", "approve")}
    found = call(site, device=uid, **keep)
    assert found["network"]["state"] == "ready", found
    assert [(x["op"], x["sign"], x["pin"]) for x in asked] == [("qnet-read", list(lab.ADMIN), pin), ("qnet-read", list(lab.ADMIN), pin), ("qnet-apply", list(lab.ADMIN), pin)]  # fmt: skip
    with db.engine.begin() as c:
        held = db.run(c, "SELECT until_at FROM devices WHERE id=:i", i=uid).scalar()
    assert held > db.now()
    with pytest.raises(Exception, match="being read or changed right now"):
        wg._begin({"name": "Stratum", "tenant": "default", "scope": "", "role": "admin", "platform_admin": False}, uid, "auto", own=True)  # fmt: skip
    gone = call(site, "/remove", site="sandbox")
    assert gone["network"] is None and box.state() == before
    # While its password changes, nothing else signs in.
    with db.engine.begin() as c:
        db.run(c, "UPDATE firewall_accounts SET pending='x' WHERE device=:d", d=uid)
    r = site.client.post("/quarantine-network/plan", json={"device": uid, "link": "3"})
    assert r.status_code == 409 and "being changed" in r.json()["detail"]
