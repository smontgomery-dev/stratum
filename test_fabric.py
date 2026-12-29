"""VXLAN and EVPN on Nexus switches: reading, comparing and changing. Simulated switches
only. Their configuration and replies are shaped like those of NX-OS 9.3(4)."""

import asyncio
import json
import re

import httpx
import pytest

import db
import drivers
import fabric
import poll
import remote_results
import switch_config
from test_app import login
from test_approvals import answer, requests, team  # noqa: F401
from test_port_config import ACCOUNT, ADDRESS, fast  # noqa: F401
from test_workflows import enroll

LEAF = """
!Command: show running-config
version 9.3(4) Bios:version
hostname {name}
nv overlay evpn
feature ospf
feature bgp
feature fabric forwarding
feature interface-vlan
feature vn-segment-vlan-based
feature vpc
feature nv overlay

fabric forwarding anycast-gateway-mac 0000.0011.1210
vlan 1,10,30,999
vlan 30
  name web
  vn-segment 10030
vlan 999
  vn-segment 50999

vrf context prod
  vni 50999
vrf context management
  ip route 0.0.0.0/0 192.0.2.1

interface Vlan1
  no ip redirects

interface Vlan30
  no shutdown
  mtu 9000
  vrf member prod
  no ip redirects
  ip address 172.16.30.1/24
  fabric forwarding mode anycast-gateway

interface Vlan999
  no shutdown
  mtu 9216
  vrf member prod
  no ip redirects
  ip forward

interface nve1
  no shutdown
  host-reachability protocol bgp
  source-interface loopback1
  member vni 10030
    suppress-arp
    ingress-replication protocol bgp
  member vni 50999 associate-vrf

interface Ethernet1/1
  switchport access vlan 10

interface mgmt0
  vrf member management
  ip address 192.0.2.20/24

interface loopback0
  ip address 10.0.0.{n}/32
  ip router ospf UNDERLAY area 0.0.0.0

interface loopback1
  ip address 10.0.1.{n}/32
router bgp 65000
  router-id 10.0.0.{n}
  template peer SPINE
    remote-as 65000
    address-family l2vpn evpn
      send-community extended
  neighbor 10.0.0.101
    inherit peer SPINE
  vrf prod
    address-family ipv4 unicast
      redistribute direct route-map DIRECT
"""
# Which lines open a section inside another, and what each section takes.
TAKES = [
    (r"vlan [\d,-]+", {r"name \S+": 0, r"vn-segment \d+": 0}),
    (
        r"interface Vlan\d+",
        dict.fromkeys(
            (
                r"mtu \d+",
                r"vrf member \S+",
                "ip redirects",
                "ipv6 redirects",
                r"ip address \S+",
                "ip forward",
                "fabric forwarding mode anycast-gateway",
                "shutdown",
                r"description .*",
            ),
            0,
        ),
    ),
    (r"interface nve1", {r"member vni \d+( associate-vrf)?": 1}),
    (
        r"member vni .*",
        dict.fromkeys(
            ("suppress-arp", "ingress-replication protocol bgp", r"mcast-group \S+"), 0
        ),
    ),
    (
        r"vrf context \S+",
        {
            r"vni \d+": 0,
            "rd auto": 0,
            r"address-family \S+ unicast": 1,
            r"ip route .*": 0,
        },
    ),
    (r"router bgp \d+", {r"vrf \S+": 1}),
    (r"vrf \S+", {r"address-family \S+ unicast": 1}),
    (
        r"address-family .*",
        {r"route-target .*": 0, r"redistribute direct route-map \S+": 0},
    ),
    (r"evpn", {r"vni \d+ l2": 1}),
    (r"vni \d+ l2", {"rd auto": 0, r"route-target .*": 0}),
    (r"route-map \S+ permit 10", {}),
]
TOP = r"vlan \d+|interface (Vlan\d+|nve1)|vrf context \S+|router bgp 65000|evpn|route-map \S+ permit 10"


class Leaf:
    """Keeps its configuration as a tree and enters lines the way NX-OS does."""

    platform = "nxos"

    def __init__(self, n=11, name="leaf01", refuse="", ignore=""):
        self.name, self.n = name, n
        self.tree = drivers._tree(LEAF.format(n=n, name=name))
        self.refuse, self.ignore = refuse, ignore
        self.path = []
        self.sent = []
        self.dead = self.cut = False
        self.scheduler, self.job, self.schedule, self.undo = False, "", "", []
        self.no_undo = False
        self.peers = [("10.0.1.12", "Up")]
        self.sessions = [("10.0.0.101", "Established")]
        self.down = set()  # VNIs
        self.nve = "Up"

    # ---- the configuration
    def text(self):
        out = ["!Command: show running-config"]

        def add(nodes, pad):
            for line, below in nodes:
                out.append(" " * pad + line)
                add(below, pad + 2)

        add(self.tree, 0)
        return "\n".join(out)

    def node(self, *path):
        nodes = self.tree
        for line in path:
            nodes = next((x[1] for x in nodes if x[0] == line), None)
            if nodes is None:
                return None
        return nodes

    def takes(self, line):
        """How many levels up a line is understood, and whether it opens a section."""
        for up in range(len(self.path) + 1):
            head = self.path[len(self.path) - up - 1] if up < len(self.path) else None
            if head is None:
                return (up, 1) if re.fullmatch(TOP, line) else None
            for pattern, lines in TAKES:
                if re.fullmatch(pattern, head):
                    for want, opens in lines.items():
                        if re.fullmatch(want, line):
                            return up, opens
                    break
        return None

    def line(self, line):
        self.sent.append(line)
        if self.refuse and self.refuse in line:
            return False
        if self.ignore and self.ignore in line:
            return True
        if line == "exit":
            self.path = self.path[:-1]
            return True
        off = line.startswith("no ")
        plain = line.removeprefix("no ")
        if off and plain.startswith("route-map "):
            plain += " permit 10"
        if off and plain in ("vn-segment", "name", "ip redirects", "ipv6 redirects"):
            stem = plain
            nodes = self.node(*self.path)
            if "redirects" in plain:
                nodes.append([line, []])
                return True
            nodes[:] = [x for x in nodes if not x[0].startswith(stem + " ")]
            return True
        found = self.takes(plain if plain != "shutdown" else "shutdown")
        if not found:
            return False
        up, opens = found
        self.path = self.path[: len(self.path) - up]
        nodes = self.node(*self.path)
        if plain == "shutdown":
            nodes[:] = [x for x in nodes if x[0] not in ("shutdown", "no shutdown")]
            nodes.insert(0, [line, []])
            return True
        if off:
            if all(x[0] != plain for x in nodes):
                # Nothing to remove, or members that need "associate-vrf".
                return False
            nodes[:] = [x for x in nodes if x[0] != plain]
            if found := re.fullmatch(r"vrf context (\S+)", plain):
                for head, below in self.tree:
                    if head.startswith("interface Vlan"):
                        below[:] = [
                            x for x in below if x[0] != f"vrf member {found[1]}"
                        ]
            return True
        if opens:
            if all(x[0] != line for x in nodes):
                nodes.append([line, []])
            self.path = [*self.path, line]
            return True
        word = line.split(" ")[0]
        if word in ("name", "vn-segment", "mtu", "vni"):
            nodes[:] = [x for x in nodes if x[0].split(" ")[0] != word]
        if line == "rd auto" or line.startswith("route-target both auto"):
            return True  # The defaults, which it does not show.
        if found := re.fullmatch(r"route-target both (\S+)( evpn)?", line):
            for way in ("import", "export"):
                nodes.append([f"route-target {way} {found[1]}{found[2] or ''}", []])
            return True
        if [line, []] not in nodes:
            nodes.append([line, []])
        return True

    def fire(self):
        """The time is up: the switch puts the old settings back."""
        self.dead = self.cut = False
        self.path = []
        for line in self.undo:
            if line != "configure terminal":
                self.line(line)
        self.undo, self.job, self.schedule = [], "", ""

    # ---- NX-API
    def ascii(self, line):
        if line == "show clock":
            return "15:04:05.123 UTC Wed Dec 23 2026\n"
        if line == "show feature | include scheduler":
            return f"scheduler 1 {'enabled' if self.scheduler else 'disabled'}\n"
        if line == "show scheduler config":
            out = "config terminal\n  feature scheduler\n"
            if self.job:
                out += f"Job Name : {self.job}\n" + "\n".join(self.undo) + "\n"
            return out + (f"Schedule Name : {self.schedule}\n" * bool(self.schedule))
        assert line == "show running-config", line
        return self.text()

    def json(self, line):
        members = drivers.fabric_parse(self.text())[0]
        if line == "show nve interface nve 1":
            row = {
                "if-name": "nve1",
                "if-state": self.nve,
                "host-reach-mode": "Control-Plane",
                "source-if": "loopback1",
                "primary-ip": f"10.0.1.{self.n}",
                "secondary-ip": "0.0.0.0",
            }
            return {"TABLE_nve_if": {"ROW_nve_if": row}}
        if line == "show nve peers":
            rows = [{"peer-ip": a, "peer-state": s} for a, s in self.peers]
            return {"TABLE_nve_peers": {"ROW_nve_peers": rows}} if rows else ""
        if line == "show nve vni":
            rows = [
                {"vni": str(x["vni"]), "type": f"L2 [{x['vlan']}]"}
                for x in members["networks"]
            ] + [
                {"vni": str(x["vni"]), "type": f"L3 [{x['name']}]"}
                for x in members["tenants"]
            ]
            for r in rows:
                r["vni-state"] = "Down" if int(r["vni"]) in self.down else "Up"
            return {"TABLE_nve_vni": {"ROW_nve_vni": rows}}
        if line == "show bgp l2vpn evpn summary":
            rows = [
                {
                    "neighborid": a,
                    "neighboras": "65000",
                    "state": s,
                    "prefixreceived": "12",
                }
                for a, s in self.sessions
            ]
            saf = {"af-name": "L2VPN EVPN", "TABLE_neighbor": {"ROW_neighbor": rows}}
            return {
                "TABLE_vrf": {
                    "ROW_vrf": {
                        "vrf-name-out": "default",
                        "vrf-router-id": f"10.0.0.{self.n}",
                        "vrf-local-as": "65000",
                        "TABLE_af": {"ROW_af": {"TABLE_saf": {"ROW_saf": saf}}},
                    }
                }
            }
        return None

    def __call__(self, request):
        if self.dead:
            raise httpx.ConnectError("down")
        body = json.loads(request.content)["ins_api"]
        line, ok = body["input"], {"code": "200", "msg": "Success"}
        if body["type"] == "cli_show_ascii":
            out = {**ok, "body": self.ascii(line)}
        elif body["type"] == "cli_show":
            found = self.json(line)
            out = {**ok, "body": found}
            if found is None:
                out = {"code": "400", "msg": "Input CLI command error"}
        else:
            lines, out = line.split(" ; "), []
            if any("scheduler" in x for x in lines[:2]):
                out = {**ok, "code": "400" if self.no_undo else "200"}
                self.schedules(lines)
                lines = []
            self.path = []
            for x in lines:
                good = self.line(x)
                out.append({**ok, "code": "200" if good else "400"})
                if not good:
                    break
                self.dead = self.dead or bool(self.cut and self.cut in x)
        return httpx.Response(200, json={"ins_api": {"outputs": {"output": out}}})

    def schedules(self, lines):
        for i, line in enumerate(lines):
            if "feature scheduler" in line:
                self.scheduler = not line.startswith("no ")
            elif line.startswith("scheduler job"):
                self.job, self.undo = line.split()[-1], lines[i + 1 :]
                return
            elif line.startswith("scheduler schedule"):
                self.schedule = line.split()[-1]
            elif line.startswith("no scheduler schedule"):
                self.schedule = ""
            elif line.startswith("no scheduler job"):
                self.job, self.undo = "", []


def shape(tree):
    """What a tree says, whatever the order. An empty group says nothing."""
    out = [(line, shape(below)) for line, below in tree]
    return sorted(x for x in out if x[1] or x[0] != "evpn")


def parsed(switch):
    return drivers.fabric_parse(switch.text())[0]


def network(**values):
    return {
        "vlan": 40,
        "vni": 10040,
        "name": "app",
        "member": True,
        "flood": "bgp",
        "arp": True,
        "rt": "",
        "svi": True,
        "enabled": True,
        "anycast": True,
        "vrf": "prod",
        "gateway": "172.16.40.1/24",
        "mtu": 9000,
        "other": [],
        **values,
    }


def tenant(**values):
    return {
        "name": "guest",
        "vni": 50100,
        "vlan": 100,
        "rt": "",
        "member": True,
        "svi": True,
        "enabled": True,
        "forward": True,
        "mtu": 9216,
        "asn": "65000",
        "map": drivers.FABRIC_MAP,
        "other": [],
        **values,
    }


@pytest.fixture
def job(monkeypatch):
    monkeypatch.setattr(drivers, "UNDO_SETTLE", 0)

    def send(switch, topic=None, before=None, after=None, undo="must"):
        task = {"op": "read", "kind": "switch"}
        if topic:
            task.update(op="apply", topic=topic, before=before, after=after, undo=undo)
        return asyncio.run(
            drivers.port_job(
                "nxos",
                ADDRESS,
                ACCOUNT,
                {"port": drivers.SWITCH, **task},
                httpx.MockTransport(switch),
            )
        )

    return send


# ---------------------------------------------------------------- reading


def test_what_a_configuration_says():
    found, _ = drivers.fabric_parse(Leaf().text())
    assert found["fabric"] == {
        "features": sorted(drivers.FABRIC_FEATURES.values()),
        "asn": "65000",
        "gateway_mac": "0000.0011.1210",
        "nve": True,
        "enabled": True,
        "bgp": True,
        "source": "loopback1",
        "address": "10.0.1.11",
        "shared": "",
        "flood": "",
        "arp": False,
        "vpc": None,
        "rewrite": False,
    }
    web = network(vlan=30, vni=10030, name="web", gateway="172.16.30.1/24")
    assert found["networks"] == [web]
    prod = tenant(name="prod", vni=50999, vlan=999, map="DIRECT")
    assert found["tenants"] == [prod]
    # A switch without any of it is no part of a fabric.
    plain = drivers.fabric_parse(
        "hostname sw\nvlan 1,30\ninterface Vlan30\n  ip address 10.0.0.1/24"
    )
    assert plain[0] == {"fabric": None, "networks": [], "tenants": []}


def test_other_ways_to_write_it():
    text = (
        LEAF.format(n=1, name="x")
        .replace(
            "  member vni 10030\n    suppress-arp\n    ingress-replication protocol bgp\n",
            "  global suppress-arp\n  global mcast-group 239.1.1.1 L2\n  member vni 10030-10031\n",
        )
        .replace(
            "  vni 50999\n",
            "  vni 50999 L3\n  rd 1:1\n  address-family ipv4 unicast\n    route-target import 65000:9 evpn\n    route-target export 65000:9 evpn\n  address-family ipv6 unicast\n    route-target both auto evpn\n",
        )
        + "evpn\n  vni 10030 l2\n    rd auto\n    route-target import 65000:1\n    route-target export 65000:1\n"
        + "vpc domain 7\n"
    )
    found, raw = drivers.fabric_parse(text)
    assert found["fabric"]["flood"] == "239.1.1.1" and found["fabric"]["arp"]
    assert found["fabric"]["vpc"] == 7
    first, second = found["networks"]
    assert first["rt"] == "65000:1" and first["flood"] == "" and not first["arp"]
    # Carried by nve1 without a VLAN.
    assert (second["vni"], second["vlan"], second["member"]) == (10031, None, True)
    (prod,) = found["tenants"]
    assert prod["rt"] == "65000:9" and prod["other"] == ["IPv6 routes", "rd 1:1"]
    # What an undo enters again leaves each group behind it.
    assert raw["vrf prod"] == [
        "vrf context prod",
        " vni 50999 L3",
        " rd 1:1",
        " address-family ipv4 unicast",
        "  route-target import 65000:9 evpn",
        "  route-target export 65000:9 evpn",
        " exit",
        " address-family ipv6 unicast",
        "  route-target both auto evpn",
        " exit",
        " exit",
    ]


def read(switch, config=True):
    monitor = drivers.FabricMonitor(httpx.MockTransport(switch))
    monitor.config = config
    return asyncio.run(monitor.collect(ADDRESS, *ACCOUNT)).get("_fabric")


def test_what_a_switch_reports(monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    switch = Leaf()
    switch.down = {10030}
    found = read(switch)
    assert found["vtep"] == {
        "up": True,
        "bgp": True,
        "source": "loopback1",
        "address": "10.0.1.11",
        "shared": "",
    }
    assert found["peers"] == [{"address": "10.0.1.12", "up": True}]
    assert found["vnis"] == [
        {"vni": 10030, "up": False, "l3": False, "vlan": 30, "vrf": ""},
        {"vni": 50999, "up": True, "l3": True, "vlan": None, "vrf": "prod"},
    ]
    assert found["sessions"] == [
        {
            "address": "10.0.0.101",
            "asn": "65000",
            "up": True,
            "state": "Established",
            "routes": 12,
        }
    ]
    assert (found["asn"], found["router_id"]) == ("65000", "10.0.0.11")
    assert found["config"] == parsed(switch)
    # A site connector sends the same, checked field by field.
    clean = remote_results.Switch.model_validate(
        {"status": "online", "_fabric": found}, strict=True
    )
    assert clean.fabric.model_dump() == found
    # No peers yet is not the same as no answer.
    switch.peers = []
    assert read(switch)["peers"] == []
    # A switch without the features answers with an error for each command.
    switch.json = lambda line: None
    gone = read(switch)
    assert gone["vtep"] is None and gone["sessions"] == [] and gone["config"] is None


def test_how_often_it_is_read(monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    clock = [1000.0]
    drivers._fabric_read.clear()
    monkeypatch.setattr(drivers.time, "monotonic", lambda: clock[0])
    assert drivers.fabric_due(ADDRESS) == (True, True)
    read(Leaf(), config=False)  # The poll had other large tables to read.
    assert drivers.fabric_due(ADDRESS) == (True, True)
    read(Leaf())
    assert drivers.fabric_due(ADDRESS) == (False, False)
    clock[0] += 300
    assert drivers.fabric_due(ADDRESS) == (True, False)
    clock[0] += 3600
    assert drivers.fabric_due(ADDRESS) == (True, True)
    other = Leaf()
    other.json = lambda line: None
    read(other)
    clock[0] += 1800
    assert drivers.fabric_due(ADDRESS) == (False, False)


# ---------------------------------------------------------------- changing one switch


def test_add_and_remove(job):
    switch = Leaf()
    was = shape(switch.tree)
    result = job(switch, "networks", {}, network(), undo="skip")
    assert result["code"] == "applied", (result["code"], switch.sent)
    assert network() in parsed(switch)["networks"]
    assert result["settings"]["networks"] == parsed(switch)["networks"]
    result = job(switch, "networks", network(), {})
    assert result["code"] == "applied" and result["undo"] == "armed"
    assert switch.node("vlan 40") == [["name app", []]]  # The VLAN stays.
    assert not switch.undo and not switch.scheduler
    switch.tree = [x for x in switch.tree if x[0] != "vlan 40"]
    assert shape(switch.tree) == was

    result = job(switch, "tenants", {}, tenant(), undo="skip")
    assert result["code"] == "applied", (result["code"], switch.sent)
    assert tenant() in parsed(switch)["tenants"]
    result = job(switch, "tenants", tenant(), {})
    assert result["code"] == "applied"
    switch.tree = [x for x in switch.tree if not x[0].startswith("route-map STRATUM")]
    assert shape(switch.tree) == was


@pytest.mark.parametrize(
    "item",
    [
        network(
            gateway="",
            vrf="",
            svi=False,
            enabled=False,
            anycast=False,
            arp=False,
            mtu=1500,
        ),
        network(rt="65000:10040", flood="239.1.1.40", arp=False),
        network(vrf="", mtu=1500, name=""),
    ],
)
def test_kinds_of_networks(item, job):
    switch = Leaf()
    assert job(switch, "networks", {}, item, undo="skip")["code"] == "applied"
    assert item in parsed(switch)["networks"]
    assert job(switch, "networks", item, {})["code"] == "applied"
    assert len(parsed(switch)["networks"]) == 1


def test_a_tenant_with_its_own_route_target(job):
    switch, item = Leaf(), tenant(rt="65000:77")
    assert job(switch, "tenants", {}, item, undo="skip")["code"] == "applied"
    assert item in parsed(switch)["tenants"]


CHANGES = [
    ("networks", {}, network()),
    ("networks", {}, network(rt="65000:1")),
    ("tenants", {}, tenant()),
    ("networks", network(vlan=30, vni=10030, name="web", gateway="172.16.30.1/24"), {}),
    ("tenants", tenant(name="prod", vni=50999, vlan=999, map="DIRECT"), {}),
]


def ready_for(topic, before):
    """A tenant is only removed once its networks are gone."""
    switch = Leaf()
    if topic == "tenants" and before:
        gone = ("vlan 30", "interface Vlan30")
        switch.tree = [x for x in switch.tree if x[0] not in gone]
        nodes = switch.node("interface nve1")
        nodes[:] = [x for x in nodes if x[0] != "member vni 10030"]
    return switch


@pytest.mark.parametrize("topic,before,after", CHANGES)
def test_a_refusal_at_any_line_leaves_nothing_behind(topic, before, after, job):
    lines = [x.strip() for x in drivers.switch_lines("nxos", topic, before, after)]
    for line in dict.fromkeys(x for x in lines if x != "exit"):
        for way in ("refuse", "ignore"):
            switch = ready_for(topic, before)
            was = shape(switch.tree)
            setattr(switch, way, line)
            # The refusal is over when the change is taken back.
            real = switch.line

            def once(text, switch=switch, line=line, real=real, way=way):
                good = real(text)
                if line in text:
                    setattr(switch, way, "")
                return good

            switch.line = once
            result = job(switch, topic, before, after)
            if result["code"] == "applied":
                # A line it can do without, or a default.
                assert way == "ignore" and line in (
                    "rd auto",
                    "no ip redirects",
                    "route-target both auto",
                    "route-target both auto evpn",
                    "route-map STRATUM-FABRIC permit 10",
                    f"router bgp {65000}",
                    "interface nve1",
                    "evpn",
                    f"interface Vlan{(after or before)['vlan']}",
                    f"vlan {(after or before)['vlan']}",
                ), line
                continue
            assert result["code"] in ("rejected", "reverted"), (
                line,
                way,
                result["code"],
            )
            assert shape(switch.tree) == was, (line, way, switch.sent)
            assert not switch.undo


@pytest.mark.parametrize("topic,before,after", CHANGES)
def test_the_switch_puts_it_back_by_itself(topic, before, after, job, monkeypatch):
    monkeypatch.setattr(drivers, "PORT_RETRY", (0, 0))
    switch = ready_for(topic, before)
    was = shape(switch.tree)
    switch.cut = "exit" if after else "no "
    result = job(switch, topic, before, after)
    assert result["code"] == "undoing" and result["undo"] == "armed"
    assert switch.undo
    switch.fire()
    assert shape(switch.tree) == was


def test_a_vlan_that_was_there_keeps_its_name(job):
    switch = Leaf()
    switch.tree.append(["vlan 40", [["name old", []]]])
    was = shape(switch.tree)
    switch.refuse = "member vni"
    assert job(switch, "networks", {}, network(name="old"))["code"] == "rejected"
    assert shape(switch.tree) == was


def test_only_whole_and_known_values_are_sent(job):
    ok = lambda topic, b, a: drivers.switch_valid("nxos", topic, b, a)
    assert ok("networks", {}, network()) and ok("tenants", {}, tenant())
    for wrong in (
        {"vlan": 1},
        {"vlan": 3968},
        {"vlan": 1003},
        {"vlan": "40"},
        {"vni": 0},
        {"vni": 2**24},
        {"name": "a b"},
        {"name": "a\nreload"},
        {"flood": "10.0.0.1"},
        {"flood": "bgp ; reload"},
        {"rt": "auto evpn"},
        {"rt": "other"},
        {"vrf": "a ; reload"},
        {"gateway": "172.16.40.0/24"},
        {"gateway": ""},
        {"member": False},
        {"anycast": False},
        {"mtu": 100},
        {"mtu": 9217},
        {"other": ["x"]},
        {"more": 1},
    ):
        assert not ok("networks", {}, network(**wrong)), wrong
    for wrong in (
        {"name": "management"},
        {"name": "default"},
        {"name": ""},
        {"vlan": None},
        {"asn": ""},
        {"asn": "1 ; reload"},
        {"map": "OTHER"},
        {"rt": "x"},
        {"forward": False},
    ):
        assert not ok("tenants", {}, tenant(**wrong)), wrong
    # Items are not changed in place, and a removal names only known things.
    assert not ok("networks", network(), network(mtu=1500))
    assert not ok("networks", network(vni="1 ; reload"), {})
    assert not ok("tenants", tenant(name="management"), {})
    assert not ok("tenants", tenant(asn="1 ; reload"), {})
    assert not drivers.switch_valid("eos", "networks", {}, network())
    switch = Leaf()
    assert job(switch, "networks", {}, network(vlan=1))["code"] == "unsupported"
    assert job(switch, "networks", network(), {})["code"] == "changed"
    switch.no_undo = True
    held = parsed(switch)["networks"][0]
    assert job(switch, "networks", held, {})["code"] == "no_undo"
    assert not switch.sent


# ---------------------------------------------------------------- the whole fabric


class Lab:
    """Nexus switches of one organization, polled without a network."""

    def __init__(self, client):
        self.client, self.switches, self.ids = client, {}, {}

    def add(self, n, name, platform="nxos"):
        switch = Leaf(n, name)
        self.ids[name] = enroll(self.client, platform, name, f"192.0.2.{n}")
        with db.engine.begin() as c:
            row = json.dumps(
                {"status": "online", "release": "9.3(4)", "model": "N9K-C93180YC-FX"}
            )
            db.run(
                c, "UPDATE devices SET latest=:l WHERE id=:i", l=row, i=self.ids[name]
            )
        self.switches[name] = switch
        return switch

    def poll(self, t, *names, config=True):
        for name in names or self.switches:
            report = read(self.switches[name], config)
            with db.engine.begin() as c:
                fabric.poll(c, self.ids[name], t, json.loads(json.dumps(report)))

    def problems(self, monkeypatch=None):
        (only,) = self.client.get("/fabric").json()["fabrics"]
        return [(x["name"], x["subject"], x["text"]) for x in only["problems"]]

    def issues(self):
        with db.engine.begin() as c:
            names = {v: k for k, v in self.ids.items()}
            return {
                (names[r.device], r.kind, r.subject): r.severity
                for r in db.run(
                    c,
                    """SELECT * FROM issues WHERE closed IS NULL
                    AND kind LIKE 'fabric%'""",
                )
            }

    def work(self):
        """Every queued job, each with the switch it is for."""

        def route(request):
            n = int(request.url.host.split(".")[-1])
            return next(s for s in self.switches.values() if s.n == n)(request)

        done = 0
        while asyncio.run(poll.port_once(httpx.MockTransport(route))):
            done += 1
        return done


@pytest.fixture
def lab(client, monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    monkeypatch.setattr(drivers, "UNDO_SETTLE", 0)
    login(client)
    lab = Lab(client)
    a, b, c = lab.add(11, "leaf01"), lab.add(12, "leaf02"), lab.add(13, "leaf03")
    everyone = {f"10.0.1.{n}" for n in (11, 12, 13)}
    for s in (a, b, c):
        s.peers = [(x, "Up") for x in sorted(everyone - {f"10.0.1.{s.n}"})]
    return lab


def test_a_healthy_fabric(lab):
    t = db.now()
    lab.poll(t)
    view = lab.client.get("/fabric").json()
    (only,) = view["fabrics"]
    assert view["nexus"] == 3 and only["problems"] == []
    assert only["title"] == "HQ · AS 65000" or "AS 65000" in only["title"]
    assert [s["name"] for s in only["switches"]] == ["leaf01", "leaf02", "leaf03"]
    assert only["switches"][0]["peers"] == {"up": 2, "all": 2}
    (web,) = only["networks"]
    assert (web["vni"], web["gateway"], web["vrf"]) == (10030, "172.16.30.1/24", "prod")
    assert web["leafs"][lab.ids["leaf01"]] == {
        "vlan": 30,
        "gateway": "172.16.30.1/24",
        "up": True,
    }
    (prod,) = only["tenants"]
    assert prod["vni"] == 50999 and len(prod["leafs"]) == 3
    assert lab.issues() == {}


def test_what_a_switch_says_about_itself(lab):
    t = db.now()
    s = lab.switches["leaf01"]
    s.sessions = [("10.0.0.101", "Idle"), ("10.0.0.102", "Established")]
    s.peers[0] = (s.peers[0][0], "Down")
    s.down = {50999}
    lab.poll(t)
    found = {(name, subject) for name, subject, _ in lab.problems()}
    assert found == {
        ("leaf01", "EVPN 10.0.0.101"),
        ("leaf01", "VTEP 10.0.1.12"),
        ("leaf01", "VNI 50999"),
    }
    assert (
        "leaf01",
        "VTEP 10.0.1.12",
        "The tunnel to 10.0.1.12 (leaf02) is down",
    ) in lab.problems()
    # A VNI flaps with its VLAN, so that one waits.
    assert lab.issues() == {
        ("leaf01", "fabric_down", "EVPN 10.0.0.101"): "critical",
        ("leaf01", "fabric_down", "VTEP 10.0.1.12"): "critical",
    }
    lab.poll(t + 1000, config=False)
    assert ("leaf01", "fabric_down", "VNI 50999") in lab.issues()
    # nve1 down explains the rest.
    s.nve = "Down"
    lab.poll(t + 1300, config=False)
    assert [k[2] for k in lab.issues()] == ["nve1"]
    s.nve, s.down = "Up", set()
    s.sessions = [("10.0.0.101", "Established")]
    s.peers = [(a, "Up") for a, _ in s.peers]
    lab.poll(t + 1600, config=False)
    assert lab.issues() == {}


def test_an_issue_that_syslog_already_raised(lab):
    import issues

    lab.switches["leaf01"].sessions = [("10.0.0.101", "Idle")]
    with db.engine.begin() as c:
        issues.open_issue(
            c, lab.ids["leaf01"], "neighbor_down", "BGP 10.0.0.101", db.now(), "syslog"
        )
    lab.poll(db.now())
    assert lab.issues() == {}


def swap(switch, old, new):
    text = switch.text()
    assert old in text
    switch.tree = drivers._tree(text.replace(old, new))


@pytest.mark.parametrize(
    "old,new,subject,words",
    [
        (
            "ip address 172.16.30.1/24",
            "ip address 172.16.30.2/24",
            "VNI 10030",
            "gateway 172.16.30.2/24 here and 172.16.30.1/24",
        ),
        ("0000.0011.1210", "0000.0011.9999", "Gateway MAC", "0000.0011.9999 here"),
        ("    suppress-arp\n", "", "VNI 10030", "ARP suppression off here and on"),
        (
            "    ingress-replication protocol bgp\n",
            "    mcast-group 239.1.1.1\n",
            "VNI 10030",
            "to group 239.1.1.1 here",
        ),
        (
            "    ingress-replication protocol bgp\n",
            "",
            "VNI 10030",
            "no way for broadcasts",
        ),
        (
            "  member vni 10030\n    suppress-arp\n    ingress-replication protocol bgp\n",
            "",
            "VNI 10030",
            "nve1 does not carry it",
        ),
        ("  vn-segment 10030\n", "", "VNI 10030", "no VLAN has it"),
        (
            "  fabric forwarding mode anycast-gateway\n",
            "",
            "VNI 10030",
            "not a fabric gateway",
        ),
        ("  ip forward\n", "", "Tenant prod", "cannot route between switches"),
        (
            "  member vni 50999 associate-vrf\n",
            "",
            "Tenant prod",
            "cannot route between switches",
        ),
        (
            "vrf context prod\n  vni 50999\n",
            "vrf context prod\n",
            "Tenant prod",
            "has no VNI here",
        ),
        ("50999", "50998", "Tenant prod", "VNI 50998 here and 50999"),
        (
            "router bgp 65000",
            "router bgp 65003",
            "Route targets",
            "65003 here and 65000",
        ),
        ("ip address 10.0.1.13/32", "ip address 10.0.1.11/32", None, ""),
    ],
)
def test_one_switch_that_differs(old, new, subject, words, lab):
    swap(lab.switches["leaf03"], old, new)
    t = db.now()
    lab.poll(t)
    found = lab.problems()
    if subject is None:
        assert found == []  # What nve1 reports counts, not its loopback.
        return
    assert any(n == "leaf03" and s == subject and words in x for n, s, x in found), (
        found
    )
    assert {n for n, *_ in found} == {"leaf03"}, found
    # Not an issue until it lasts: a change reaches one switch after the other.
    assert lab.issues() == {}
    lab.poll(t + 1000)
    assert ("leaf03", "fabric_mismatch", subject) in lab.issues()
    swap(
        lab.switches["leaf03"], new, old
    ) if new and new != "vrf context prod\n" else setattr(
        lab.switches["leaf03"], "tree", Leaf(13, "leaf03").tree
    )
    lab.poll(t + 2000)
    assert lab.issues() == {}


def test_two_that_do_not_see_each_other(lab):
    s = lab.switches["leaf01"]
    s.peers = [x for x in s.peers if x[0] != "10.0.1.13"]
    lab.poll(db.now())
    ((name, subject, text),) = lab.problems()
    assert (name, subject) == ("leaf01", "VTEP 10.0.1.13")
    assert "No tunnel to leaf03" in text and "VNI 10030" in text


def paired_up(lab, shared="10.0.1.100"):
    for name in ("leaf01", "leaf02"):
        s = lab.switches[name]
        s.tree.append(["vpc domain 7", []])
        s.node("interface loopback1").append([f"ip address {shared}/32 secondary", []])
        real = s.json

        def answer(line, real=real):
            out = real(line)
            if line == "show nve interface nve 1":
                out["TABLE_nve_if"]["ROW_nve_if"]["secondary-ip"] = shared
            return out

        s.json = answer
        s.peers = [("10.0.1.13", "Up")]
    lab.switches["leaf03"].peers = [(shared, "Up")]


def test_a_vpc_pair(lab):
    paired_up(lab)
    lab.poll(db.now())
    assert lab.problems() == []
    # What only one of the two has.
    lab.switches["leaf01"].tree.append(["vlan 40", [["vn-segment 10040", []]]])
    lab.switches["leaf01"].node("interface nve1").append(
        ["member vni 10040", [["ingress-replication protocol bgp", []]]]
    )
    lab.poll(db.now())
    ((name, subject, text),) = lab.problems()
    assert (name, subject) == ("leaf02", "VNI 10040") and "vPC partner" in text


def test_a_switch_that_leaves(lab):
    lab.switches["leaf02"].sessions = [("10.0.0.101", "Idle")]
    lab.poll(db.now())
    assert lab.issues()
    lab.switches["leaf02"].json = lambda line: None
    lab.poll(db.now(), "leaf02")
    assert lab.issues() == {}
    names = [
        s["name"]
        for f in lab.client.get("/fabric").json()["fabrics"]
        for s in f["switches"]
    ]
    assert names == ["leaf01", "leaf03"]


def test_a_poller_is_not_trusted(lab):
    lab.poll(db.now(), "leaf01")
    report = read(lab.switches["leaf01"])
    report["config"]["networks"][0]["vni"] = "<b>"
    with db.engine.begin() as c:
        fabric.poll(c, lab.ids["leaf02"], db.now(), report)
        fabric.poll(c, lab.ids["leaf03"], db.now(), {"vtep": 5, "sessions": "x"})
        rows = {r.device: r.config for r in db.run(c, "SELECT * FROM fabric_state")}
    assert rows[lab.ids["leaf01"]] and rows[lab.ids["leaf02"]] is None
    for wrong in ({"peers": [{"address": "x" * 99, "up": True}]}, {"more": 1}):
        with pytest.raises(ValueError):
            remote_results.Switch.model_validate(
                {"status": "online", "_fabric": {**report, "config": None, **wrong}}
            )


# ---------------------------------------------------------------- from the page


def ready(lab, *names):
    lab.poll(db.now())
    ids = [lab.ids[n] for n in names or lab.switches]
    r = lab.client.post("/fabric/read", json={"devices": ids})
    assert r.is_success, r.text
    assert lab.work() == len(ids)
    answer = lab.client.get("/fabric/status", params={"devices": ",".join(ids)}).json()
    assert all(s["fabric"] and s["job"]["code"] == "read" for s in answer["switches"])
    return ids


NEW = {
    "vlan": 40,
    "vni": 10040,
    "name": "app",
    "vrf": "prod",
    "gateway": "172.16.40.1/24",
    "mtu": 9000,
    "arp": True,
}


def ask(lab, ids, topic="networks", values=None, **more):
    body = {
        "topic": topic,
        "values": values or {},
        "targets": [{"device": x} for x in ids],
        **more,
    }
    r = lab.client.post("/fabric/change", json=body)
    assert r.is_success, r.text
    return r.json()["switches"], body


def send(lab, ids, *a, **more):
    plans, body = ask(lab, ids, *a, **more)
    assert all("plan" in p for p in plans), plans
    body["targets"] = [
        {"device": p["device"], "approve": p["plan"]["digest"]} for p in plans
    ]
    r = lab.client.post("/fabric/change", json={**body, "confirm": True})
    assert r.is_success, r.text
    return r.json()["switches"]


def codes(lab, ids):
    r = lab.client.get("/fabric/status", params={"devices": ",".join(ids)}).json()
    return [s["job"]["code"] for s in r["switches"]]


def test_a_network_on_three_switches(lab):
    ids = ready(lab)
    plans, _ = ask(lab, ids, values=NEW)
    plan = plans[0]["plan"]
    assert plan["title"] == "Add network app" and not plan["needs_confirm"]
    assert " vn-segment 10040" in plan["lines"] and plan["undo"] == "skip"
    assert {"label": "Tenant", "before": "", "after": "prod"} in plan["changes"]
    assert not any(s.node("vlan 40") for s in lab.switches.values())
    sent = send(lab, ids, values=NEW)
    assert not any(s["asked"] for s in sent) and lab.work() == 3
    assert codes(lab, ids) == ["applied"] * 3
    # The page has it at once, before the next poll.
    (only,) = lab.client.get("/fabric").json()["fabrics"]
    assert [n["vni"] for n in only["networks"]] == [10030, 10040]
    assert len(only["networks"][1]["leafs"]) == 3 and not only["problems"]
    # A tenant that still has networks stays.
    plans, _ = ask(lab, ids, "tenants", remove=True, key="prod")
    assert "still has VNI 10030, VNI 10040" in plans[0]["error"]
    # And away again.
    plans, _ = ask(lab, ids, remove=True, key="10040")
    assert plans[0]["plan"]["undo"] == "must" and plans[0]["plan"]["needs_confirm"]
    send(lab, ids, remove=True, key="10040")
    assert lab.work() == 3 and codes(lab, ids) == ["applied"] * 3
    assert len(parsed(lab.switches["leaf02"])["networks"]) == 1


def test_a_tenant_first_and_then_its_network(lab):
    ids = ready(lab)
    values = {**NEW, "vrf": "guest"}
    plans, _ = ask(lab, ids, values=values)
    assert "does not have the tenant guest" in plans[0]["error"]
    send(lab, ids, "tenants", {"name": "guest", "vni": 50100, "vlan": 100})
    assert lab.work() == 3 and codes(lab, ids) == ["applied"] * 3
    send(lab, ids, values=values)
    assert lab.work() == 3 and codes(lab, ids) == ["applied"] * 3


def test_one_that_refuses_does_not_hold_the_others(lab):
    ids = ready(lab)
    lab.switches["leaf02"].refuse = "suppress-arp"
    send(lab, ids, values=NEW)
    lab.work()
    assert codes(lab, ids) == ["applied", "rejected", "applied"]
    assert lab.switches["leaf02"].node("vlan 40") is None


@pytest.mark.parametrize(
    "values,why",
    [
        ({"vni": 10030}, "already belongs to VLAN 30"),
        ({"vni": 50999}, "belongs to tenant prod"),
        ({"vlan": 30}, "already has VNI 10030"),
        ({"vlan": 1}, "Choose a VLAN from 2"),
        ({"vlan": 3999}, "Choose a VLAN from 2"),
        ({"gateway": "172.16.30.9/24"}, "already uses 172.16.30.1/24"),
        ({"gateway": "172.16.40.0/24"}, "not an address"),
        ({"gateway": ""}, "Give the network a gateway"),
        ({"gateway": "", "vrf": ""}, "needs a gateway address"),
        ({"rt": "abc"}, "looks like"),
        ({"flood": "10.0.0.1"}, "239.1.1.30"),
        ({"name": "a b"}, "without spaces"),
        ({"name": "web"}, "already has this name"),
        ({"more": 1}, "Check this field"),
    ],
)
def test_what_is_refused_and_why(values, why, lab):
    ids = ready(lab, "leaf01")
    ((found,), _) = ask(lab, ids, values={**NEW, **values})
    assert why in found["error"]


@pytest.mark.parametrize(
    "values,why",
    [
        ({"gateway": "172.16.40.2/24"}, "leaf02 has the gateway 172.16.40.1/24"),
        ({"arp": False}, "ARP suppression on"),
        ({"rt": "65000:1"}, "the route target automatic"),
        ({"vlan": 41}, ""),
    ],
)
def test_the_same_network_on_the_next_switch(values, why, lab):
    ids = ready(lab)
    send(lab, ids[1:2], values=NEW)
    assert lab.work() == 1
    ((found,), _) = ask(lab, ids[:1], values={**NEW, **values})
    if why:
        assert why in found["error"]
    else:
        assert (
            found["plan"]["warnings"] == ["leaf02 has this network in VLAN 40."]
            or "leaf02 has this network in VLAN 40." in found["plan"]["warnings"]
        )


def test_both_switches_of_a_pair(lab):
    paired_up(lab)
    ids = ready(lab)
    plans, _ = ask(lab, ids[:1], values=NEW)
    assert "Choose leaf02 too" in plans[0]["error"]
    plans, _ = ask(lab, ids[:2], values=NEW)
    assert all("plan" in p for p in plans)
    plans, _ = ask(lab, ids[1:2], remove=True, key="10030")
    assert "Choose leaf01 too" in plans[0]["error"]


def test_switches_that_are_not_ready(lab):
    spare = lab.add(14, "leaf04")
    spare.tree = [x for x in spare.tree if x[0] != "interface nve1"]
    old = lab.add(15, "leaf05")
    lab.switches["leaf03"].tree = [
        x for x in lab.switches["leaf03"].tree if x[0] != "feature fabric forwarding"
    ]
    assert old
    lab.poll(db.now())
    ids = list(lab.ids.values())
    lab.client.post("/fabric/read", json={"devices": ids})
    lab.work()
    with db.engine.begin() as c:
        db.run(
            c,
            "UPDATE devices SET latest=:l WHERE id=:i",
            l='{"release":"7.0(3)I7(9)"}',
            i=lab.ids["leaf05"],
        )
    plans, _ = ask(lab, ids, values=NEW)
    errors = {n: p.get("error", "") for n, p in zip(lab.ids, plans, strict=True)}
    assert errors["leaf01"] == errors["leaf02"] == ""
    assert "feature fabric forwarding" in errors["leaf03"]
    assert "no VXLAN tunnel endpoint" in errors["leaf04"]
    assert "from NX-OS 9.3" in errors["leaf05"]


def test_the_configure_page_keeps_off_the_fabric(lab):
    (uid,) = ready(lab, "leaf01")

    def change(**body):
        r = lab.client.post(f"/devices/{uid}/switch-config", json=body)
        return r.json().get("detail") or r.json()["plan"]

    assert "carries VNI 10030" in change(topic="vlans", key="30", remove=True)
    assert "connects tenant prod" in change(
        topic="interfaces", key="Vlan999", remove=True
    )
    moved = {"kind": "vlan", "number": 30, "address": "172.16.31.1/24", "vrf": "prod"}
    plan = change(topic="interfaces", key="Vlan30", values=moved)
    assert any("gateway of VNI 10030" in w for w in plan["warnings"])


def test_a_vlan_that_is_in_use(lab):
    ids = ready(lab, "leaf01")
    plans, _ = ask(lab, ids, values={**NEW, "vlan": 10, "name": ""})
    plan = plans[0]["plan"]
    assert plan["undo"] == "must" and plan["needs_confirm"]
    assert any("VLAN 10 is already here" in w for w in plan["warnings"])


def test_a_second_administrator_decides_once(team, monkeypatch):  # noqa: F811
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    lab = Lab(team)
    for n in (11, 12):
        lab.add(n, f"leaf{n}")
    ids = ready(lab)
    sent = send(lab, ids, values=NEW, reason="New app")
    assert all(s["asked"] for s in sent) and lab.work() == 0
    rows = requests(team)
    assert len(rows) == 2 or len(rows[0]["devices"]) == 2, rows
    for row in rows:
        assert answer(team, "second", row["id"]).is_success
    assert lab.work() == 2 and codes(lab, ids) == ["applied"] * 2


def test_who_may_see_and_change(lab):
    ids = ready(lab)
    with db.engine.begin() as c:
        db.run(
            c,
            "INSERT INTO users(name,digest,role) VALUES('looker',:d,'viewer')",
            d=db.digest("only-for-testing"),
        )
        db.run(
            c,
            "INSERT INTO memberships(username,tenant,role) VALUES('looker','default','viewer')",
        )
        db.run(
            c,
            "INSERT INTO organizations(id,name,collector) VALUES('other','Other','x')",
        )
        db.run(
            c,
            "INSERT INTO users(name,digest,role) VALUES('stranger',:d,'viewer')",
            d=db.digest("only-for-testing"),
        )
        db.run(
            c,
            "INSERT INTO memberships(username,tenant,role,access) VALUES('stranger','other','admin','full')",
        )
    login(lab.client, "looker")
    view = lab.client.get("/fabric").json()
    assert "Administrator" in view["blocked"] and view["fabrics"]
    assert lab.client.post("/fabric/read", json={"devices": ids}).status_code == 403
    assert lab.client.get("/fabric/status?devices=x").status_code == 403
    body = {"topic": "networks", "values": NEW, "targets": [{"device": ids[0]}]}
    assert lab.client.post("/fabric/change", json=body).status_code == 403
    login(lab.client, "stranger")
    view = lab.client.get("/fabric").json()
    assert view["fabrics"] == [] and view["nexus"] == 0
    # Another organization's switch looks like one that is not there.
    assert lab.client.post("/fabric/change", json=body).status_code == 404
    assert (
        lab.client.post("/fabric/read", json={"devices": ids}).status_code
        == lab.client.get(f"/fabric/status?devices={ids[0]}").status_code
        == 404
    )


def test_two_sites_with_the_same_addresses(lab):
    """Private addresses repeat. Another site is one fabric only when both say so."""
    far = lab.add(14, "far01")
    far.peers, far.sessions = [("10.0.1.11", "Up")], [("10.0.0.101", "Established")]
    with db.engine.begin() as c:
        db.run(c, "INSERT INTO sites(tenant,name) VALUES('default','Far')")
        db.run(c, "UPDATE devices SET site='Far' WHERE id=:i", i=lab.ids["far01"])
    lab.poll(db.now())
    assert len(lab.client.get("/fabric").json()["fabrics"]) == 2
    lab.switches["leaf01"].peers.append(("10.0.1.14", "Up"))
    lab.poll(db.now())
    (only,) = lab.client.get("/fabric").json()["fabrics"]
    assert len(only["switches"]) == 4


def test_settings_of_older_reads_stay_as_they_were():
    state = drivers.switch_state("nxos", ["hostname x\ninterface Ethernet1/1"])[0]
    assert state["fabric"] is None

    class Old:
        settings, code, offer = state, "read", None

    assert "networks" not in switch_config.clean(Old)["settings"]
