"""Putting a replaced switch's ports back. Simulated switches only."""

import asyncio
import json
import re

import httpx
import pytest

import backups
import config_reader
import db
import drivers
import poll
import port_config
import replacement
import test_approvals
from test_app import login
from test_offboard import enroll

ACCOUNT = ("admin", "fixture-secret")
ADDRESS = "192.0.2.30"


@pytest.fixture(autouse=True)
def fast(monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    monkeypatch.setattr(drivers, "PORT_RETRY", (0, 0))


def job(platform, handler, vlans):
    return asyncio.run(
        drivers.port_job(
            platform,
            ADDRESS,
            ACCOUNT,
            {"kind": "vlans", "vlans": vlans},
            httpx.MockTransport(handler),
        )
    )["code"]


SALES = [{"id": 10, "name": "Sales"}, {"id": 20, "name": ""}]


class Nexus:
    """An NX-OS switch with VLANs and Ethernet ports, over NX-API."""

    def __init__(self, ports, refuse=()):
        self.vlans = {1: "default"}
        self.ports = {f"Ethernet1/{n}": ["switchport", "no shutdown"] for n in ports}
        self.refuse = refuse
        self.sent: list[str] = []
        self.down = False

    def show(self, line):
        if line == "show vlan brief":
            head = "VLAN Name                             Status    Ports\n---- ---- ---- ----\n"
            return head + "".join(
                f"{v:<4} {n:<32} active    Eth1/1, Eth1/2\n"
                "                                                Eth1/3\n"
                for v, n in self.vlans.items()
            )
        name = re.fullmatch(r"show running-config interface (\S+) all", line)[1]
        return f"interface {name}\n" + "".join(f"  {x}\n" for x in self.ports[name])

    def configure(self, lines):
        here = None
        for line in lines:
            self.sent.append(line)
            if any(x in line for x in self.refuse):
                return False
            if line.startswith("vlan "):
                here = int(line[5:])
                self.vlans.setdefault(here, f"VLAN{here:04}")
            elif line.startswith("name "):
                self.vlans[here] = line[5:]
            elif line.startswith("interface "):
                here = self.ports[line[10:]]
            elif line != "exit":
                bare = line.removeprefix("no ")
                stem = next(
                    (
                        s
                        for s in (
                            "description",
                            "switchport mode",
                            "switchport access vlan",
                            "switchport trunk native vlan",
                            "switchport trunk allowed vlan",
                            "spanning-tree port type",
                            "shutdown",
                        )
                        if bare.startswith(s)
                    ),
                    bare,
                )
                here[:] = [
                    x for x in here if not x.removeprefix("no ").startswith(stem)
                ]
                here.append(line)
        return True

    def __call__(self, request):
        if self.down:
            raise httpx.ConnectError("down")
        ask = json.loads(request.content)["ins_api"]
        if ask["type"] == "cli_show_ascii":
            out = {"code": "200", "body": self.show(ask["input"])}
        elif self.configure(ask["input"].split(" ; ")):
            out = {"code": "200", "body": ""}
        else:
            out = {"code": "400", "clierror": "% Invalid"}
        return httpx.Response(200, json={"ins_api": {"outputs": {"output": out}}})


def test_vlans_nxos():
    switch = Nexus([1])
    assert job("nxos", switch, SALES) == "applied"
    assert switch.vlans == {1: "default", 10: "Sales", 20: "VLAN0020"}
    assert switch.sent == ["vlan 10", "name Sales", "exit", "vlan 20", "exit"]
    # VLANs that exist are never touched, not even their names.
    switch.sent.clear()
    assert job("nxos", switch, [{"id": 10, "name": "Other"}]) == "unchanged"
    assert not switch.sent
    assert job("nxos", Nexus([1], refuse=["vlan 10"]), SALES) == "rejected"
    assert job("nxos", Nexus([1], refuse=["vlan 20"]), SALES) == "partial"
    gone = Nexus([1])
    gone.down = True
    assert job("nxos", gone, SALES) == "unreachable"


def test_vlan_values_are_fixed():
    switch = Nexus([1])
    for bad in (
        [],
        None,
        [{"id": 1, "name": ""}],
        [{"id": 1003, "name": ""}],
        [{"id": 4095, "name": ""}],
        [{"id": True, "name": ""}],
        [{"id": 10, "name": "a ; reload"}],
        [{"id": 10, "name": "a\nreload"}],
        [{"id": 10}],
        [{"id": 10, "name": ""}] * 65,
    ):
        assert job("nxos", switch, bad) == "unsupported"
    assert job("junos", switch, SALES) == "unsupported"
    assert not switch.sent


def test_vlans_eos():
    held, state = {1}, {"session": set(), "commits": [], "calls": []}

    def handler(request):
        cmds = json.loads(request.content)["params"]["cmds"][1:]
        state["calls"].append(cmds)
        out = [{"output": ""}]
        if cmds == ["show vlan"]:
            rows = "".join(f"{v:<5} v{v}   active   Et1\n" for v in sorted(held))
            out.append({"output": "VLAN  Name  Status  Ports\n----- ----\n" + rows})
        elif len(cmds) > 1:
            state["session"] = {int(x[5:]) for x in cmds if x.startswith("vlan ")}
            out += [{"output": ""} for _ in cmds]
        elif "commit timer" in cmds[0]:
            held.update(state["session"])
        elif cmds[0].endswith(" commit"):
            state["commits"].append(cmds[0])
        return httpx.Response(200, json={"id": 1, "result": out})

    assert job("eos", handler, SALES) == "applied"
    # Held by the commit timer until the list was read back.
    assert len(state["commits"]) == 1 and held == {1, 10, 20}
    assert state["calls"][-2] == ["show vlan"]


def test_vlans_iosxe():
    rows, sent = [{"id": 1}], []

    def handler(request):
        path = request.url.path
        if request.method == "PATCH":
            assert path == "/restconf/data/Cisco-IOS-XE-native:native"
            body = json.loads(request.content)["Cisco-IOS-XE-native:native"]["vlan"]
            sent.append(body["Cisco-IOS-XE-vlan:vlan-list"])
            rows.extend(sent[-1])
            return httpx.Response(204)
        if path.endswith("native/vlan"):
            return httpx.Response(
                200,
                json={
                    "Cisco-IOS-XE-native:vlan": {"Cisco-IOS-XE-vlan:vlan-list": rows}
                },
            )
        # VTP keeps this one out of the configuration.
        return httpx.Response(
            200, json={"Cisco-IOS-XE-vlan-oper:vlans": {"vlan": [{"id": 20}]}}
        )

    assert job("iosxe", handler, SALES) == "applied"
    assert sent == [[{"id": 10, "name": "Sales"}]]
    denied = lambda request: httpx.Response(403)
    assert job("iosxe", denied, SALES) == "refused"


def test_vlans_aoscx():
    held, sent = {1}, []

    def handler(request):
        path = request.url.path.removeprefix("/rest/v10.08")
        if path in ("/login", "/logout"):
            return httpx.Response(200)
        assert path == "/system/vlans"
        if request.method == "POST":
            sent.append(json.loads(request.content))
            held.add(sent[-1]["id"])
            return httpx.Response(201)
        return httpx.Response(200, json={str(v): f"/x/{v}" for v in held})

    assert job("aoscx", handler, SALES) == "applied"
    assert sent == [{"id": 10, "name": "Sales"}, {"id": 20, "name": "VLAN20"}]


class IosShell:
    """The shell of an IOS switch that knows VLANs."""

    def __init__(self):
        self.vlans, self.sent, self.mode = {1}, [], ""
        self.out = "\r\nsw1#"
        self.stdin = self.stdout = self

    def write(self, text):
        line = text.strip()
        self.sent.append(line)
        reply = ""
        if line == "show vlan brief":
            reply = "\r\nVLAN Name        Status    Ports\r\n---- ----\r\n" + "".join(
                f"{v:<4} v{v}   active    Gi1/0/1\r\n" for v in sorted(self.vlans)
            )
        elif line == "configure terminal":
            self.mode = "(config)"
        elif line == "end":
            self.mode = ""
        elif line.startswith("vlan "):
            self.mode = "(config-vlan)"
            self.vlans.add(int(line[5:]))
        elif line == "exit":
            self.mode = "(config)"
        self.out += f"{line}\r\n{reply}sw1{self.mode}#"

    async def read(self, _):
        out, self.out = self.out, ""
        await asyncio.sleep(0)
        return out

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        return False

    def create_process(self, **_):
        return self


def test_vlans_ios(monkeypatch):
    monkeypatch.setenv("DEVICE_KNOWN_HOSTS", "/nonexistent")
    shell = IosShell()
    monkeypatch.setattr(drivers, "ssh_connect", lambda *a, **k: shell)
    assert job("ios", None, SALES) == "applied"
    assert shell.vlans == {1, 10, 20} and shell.mode == ""
    assert "name Sales" in shell.sent


def test_vlans_cisco_business(monkeypatch):
    import contextlib

    class Shell:
        REFUSED = drivers.BusinessShell.REFUSED
        privileged = True

        def __init__(self):
            self.vlans, self.typed = {1}, []

        async def show(self, line, seconds=8):
            assert line == "show vlan"
            rows = "".join(f"   {v}    v{v}    gi1/0/1    D\n" for v in self.vlans)
            return (
                "Created by: D-Default\n\nVlan  Name  Tagged  Untagged\n---- ----\n"
                + rows
            )

        async def run(self, line, seconds=8):
            self.typed.append(line)
            if line.startswith("vlan ") and line != "vlan database":
                self.vlans |= drivers.vlan_members(line[5:])
            return ""

    shell = Shell()

    @contextlib.asynccontextmanager
    async def connect(*_):
        yield shell

    monkeypatch.setattr(drivers, "business_shell", connect)
    assert job("cbs", None, SALES) == "applied"
    assert shell.typed == [
        "configure terminal",
        "vlan database",
        "vlan 10,20",
        "exit",
        "interface vlan 10",
        "name Sales",
        "exit",
        "end",
    ]


# ---------------------------------------------------------------- reading a backup


def test_nxos_backup():
    text = """hostname sw
vlan 1,10,20
vlan 10
  name Sales
vlan 20
  name Guest Wi-Fi
interface Vlan10
  no shutdown
interface Ethernet1/1
  description AP
  switchport access vlan 10
interface Ethernet1/2
  no switchport
  ip address 192.0.2.1/30
  no shutdown
interface Ethernet1/3
  switchport mode trunk
  switchport trunk allowed vlan 10,20
  channel-group 5 mode active
  shutdown"""
    ports = replacement._cli_ports("nxos", text)
    assert list(ports) == ["Ethernet1/1", "Ethernet1/2", "Ethernet1/3"]
    assert ports["Ethernet1/1"]["access_vlan"] == 10 and ports["Ethernet1/1"]["enabled"]
    assert ports["Ethernet1/2"]["mode"] == "routed" and ports["Ethernet1/2"]["enabled"]
    assert ports["Ethernet1/3"]["channel"] == 5 and not ports["Ethernet1/3"]["enabled"]
    assert replacement._known_vlans("nxos", text) == {
        1: "",
        10: "Sales",
        20: "Guest Wi-Fi",
    }
    # Ports are routed and shut by default on some switches.
    ports = replacement._cli_ports(
        "nxos",
        "no system default switchport\nsystem default switchport shutdown\n"
        "interface Ethernet1/1\ninterface Ethernet1/2\n  switchport\n  no shutdown\n",
    )
    assert (
        ports["Ethernet1/1"]["mode"] == "routed" and not ports["Ethernet1/1"]["enabled"]
    )
    assert ports["Ethernet1/2"]["mode"] == "access" and ports["Ethernet1/2"]["enabled"]


def test_aoscx_backup():
    text = """hostname cx
vlan 1,10
vlan 20
    name Voice
interface lag 1
    no shutdown
    no routing
    vlan trunk native 1
    vlan trunk allowed 10,20
interface 1/1/1
    no shutdown
    description Desk 1
    no routing
    vlan access 10
interface 1/1/2
    no routing
    vlan trunk native 10
    vlan trunk allowed all
interface 1/1/3
    no shutdown
    lag 1
interface 1/1/4
    no shutdown
    ip address 192.0.2.1/30
interface vlan 20
    ip address 192.0.2.129/25"""
    ports = replacement._cli_ports("aoscx", text)
    assert set(ports) == {"lag1", "1/1/1", "1/1/2", "1/1/3", "1/1/4"}
    assert ports["lag1"]["allowed_vlans"] == "10,20"
    assert (ports["1/1/1"]["mode"], ports["1/1/1"]["access_vlan"]) == ("access", 10)
    assert ports["1/1/1"]["description"] == "Desk 1"
    assert ports["1/1/2"]["mode"] == "trunk" and not ports["1/1/2"]["enabled"]
    assert ports["1/1/2"]["allowed_vlans"] == "all"
    assert ports["1/1/3"]["channel"] == 1
    assert ports["1/1/4"]["mode"] == "routed"
    assert replacement._known_vlans("aoscx", text) == {1: "", 10: "", 20: "Voice"}


SW = "Cisco-IOS-XE-switch:"
XE = {
    "Cisco-IOS-XE-native:native": {
        "vlan": {"Cisco-IOS-XE-vlan:vlan-list": [{"id": 10, "name": "Sales"}]},
        "interface": {
            "GigabitEthernet": [
                {
                    "name": "1/0/1",
                    "description": "AP lobby",
                    "switchport-config": {
                        "switchport": {
                            SW + "mode": {"access": {}},
                            SW + "access": {"vlan": {"vlan": 10}},
                        }
                    },
                    "Cisco-IOS-XE-spanning-tree:spanning-tree": {"portfast": {}},
                },
                {
                    "name": "1/0/2",
                    "description": "password closet",
                    "switchport-config": {"switchport": {SW + "mode": {"trunk": {}}}},
                    "shutdown": [None],
                },
                {"name": "1/1/1"},
            ],
        },
    }
}


def test_iosxe_backup_keeps_the_mode():
    text = config_reader.sanitize("\n".join(config_reader.flatten(XE)))
    ports, whole = replacement._xe_ports(text)
    assert whole
    one, two = ports["GigabitEthernet1/0/1"], ports["GigabitEthernet1/0/2"]
    assert (one["mode"], one["access_vlan"], one["edge"]) == ("access", 10, True)
    assert two["mode"] == "trunk" and two["enabled"] is False
    assert replacement._known_vlans("iosxe", text) == {10: "Sales"}
    assert replacement._redacted("iosxe", text) == {"GigabitEthernet1/0/2"}

    # Backups from before empty containers were kept lost the mode.
    old = "\n".join(x for x in text.split("\n") if not x.endswith(" = {}"))
    ports, whole = replacement._xe_ports(old)
    assert not whole and ports["GigabitEthernet1/0/2"]["mode"] == "dynamic"
    lost: list = []
    replacement._infer(ports["GigabitEthernet1/0/2"], {"vlan": "trunk"}, lost)
    replacement._infer(ports["GigabitEthernet1/0/1"], None, lost)
    assert ports["GigabitEthernet1/0/2"]["mode"] == "trunk"
    assert ports["GigabitEthernet1/0/1"]["mode"] == "access" and lost == ["edge"]
    # The better text is the same configuration, not a change on the switch.
    assert backups.same(old, text) and not backups.same(old, text.replace("10", "11"))
    assert not backups.same(text, text.replace("trunk = {}", "access = {}"))


def test_matching():
    items = [{"old": x} for x in ("GigabitEthernet1/0/1", "GigabitEthernet1/0/2")]
    new = ["GigabitEthernet1/0/1", "TwoGigabitEthernet1/0/2"]
    assert replacement.match(items, new, "iosxe") == {
        "GigabitEthernet1/0/1": "GigabitEthernet1/0/1",
        "GigabitEthernet1/0/2": "TwoGigabitEthernet1/0/2",
    }
    # Two ports with the number: no guess.
    both = ["TwoGigabitEthernet1/0/2", "TenGigabitEthernet1/0/2"]
    assert not any(replacement.match(items, both, "iosxe").values())
    rename = [{"old": "GigabitEthernet1/0/", "new": "GigabitEthernet2/0/"}]
    pairs = replacement.match(items, ["GigabitEthernet2/0/1"], "iosxe", rename)
    assert pairs["GigabitEthernet1/0/1"] == "GigabitEthernet2/0/1"
    chosen = {"GigabitEthernet1/0/1": "", "GigabitEthernet1/0/2": new[0]}
    pairs = replacement.match(items, new, "iosxe", chosen=chosen)
    assert pairs == {items[0]["old"]: "", items[1]["old"]: new[0]}


def test_wanted_leaves_the_rest_by_hand():
    blank = drivers.port_defaults("nxos")
    want = lambda live=blank, **t: replacement.wanted("nxos", live, {**blank, **t})
    after, hand = want(channel=5, mode="trunk", description="To core", enabled=False)
    assert hand == ["add it to port-channel 5"]
    assert after == {**blank, "description": "To core", "enabled": False}
    after, hand = want(mode="routed", description="WAN")
    assert after["mode"] == "access" and "routed port" in hand[0]
    after, hand = want(description='say "hi"', access_vlan=10)
    assert after["access_vlan"] == 10 and hand == ['Description: say "hi"']
    after, hand = want(speed="custom")
    assert after == blank and hand[0].startswith("Speed")
    after, hand = want(live={**blank, "mode": "routed"}, access_vlan=10)
    assert after["access_vlan"] == 1 and "switched port" in hand[0]


# ---------------------------------------------------------------- the whole swap

CONFIG = """hostname lab
vlan 1,10,20
vlan 10
  name Sales
vlan 20
  name Guest Wi-Fi
interface Ethernet1/1
  description AP lobby
  switchport access vlan 10
interface Ethernet1/2
  shutdown
interface Ethernet1/3
  description To core
  switchport mode trunk
  switchport trunk allowed vlan 10,20
interface Ethernet1/9
  description Old printer
  switchport access vlan 20"""


def ports(up=(1, 3), count=4, **extra):
    return [
        {
            "port": f"Eth1/{n}",
            "state": "connected" if n in up else "notconnect",
            "speed": "1G" if n in up else None,
            "vlan": "1",
            **extra,
        }
        for n in range(1, count + 1)
    ]


CORE = [
    {"port": "Eth1/3", "remote_name": "core-1", "capabilities": ["bridge", "router"]}
]


def answer(uid, **result):
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET due=0,until_at=0,lease=NULL WHERE id=:i", i=uid)
    d = poll.claim()
    assert d["id"] == uid
    poll.record(d, {"status": "online", "release": "10.3(4a)", **result})


def swap(client, config=CONFIG, platform="nxos"):
    uid = enroll(client)
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET platform=:p WHERE id=:i", p=platform, i=uid)
    client.post(f"/devices/{uid}/backups", json={"immediate": True})
    answer(
        uid,
        model="N9K-OLD",
        serial="OLD1",
        ports=ports(up=(1, 3, 9), count=9),
        neighbors=CORE,
        _config=config,
    )
    # It dies: the newest poll knows nothing about its ports.
    with db.engine.begin() as c:
        db.run(c, "UPDATE samples SET stamp=stamp-60")
    answer(uid, status="error", reason="No answer", release=None)
    r = client.post(
        f"/devices/{uid}/replace",
        json={
            "address": ADDRESS,
            "username": "admin",
            "password": "new-secret",
            "confirm": "lab",
        },
    )
    assert r.status_code == 200, r.text
    assert r.json()["backup"] and r.json()["restore"] == []
    return uid


def work(handler):
    while asyncio.run(poll.port_once(httpx.MockTransport(handler))):
        pass


def test_swap_puts_ports_back(client):
    uid = swap(client)
    url = f"/devices/{uid}/replacement"
    archive = client.get("/archives").json()[0]
    # The identity of the dead switch comes from its last good poll.
    assert archive["summary"]["serial"] == "OLD1"
    v = client.get(url).json()
    assert v["active"] and v["state"] == "ready" and v["sends"]
    assert not v["new"]["answered"] and v["had_links"] == 3 and v["check"] == []
    assert client.post(url + "/start", json={}).status_code == 409

    answer(uid, model="N9K-NEW", ports=ports(up=(3,)), neighbors=CORE)
    v = client.get(url).json()
    states = {p["old"]: p["state"] for p in v["ports"]}
    assert states == {
        "Ethernet1/1": "todo",
        "Ethernet1/2": "todo",
        # The core switch is there, so Stratum may be too.
        "Ethernet1/3": "held",
        "Ethernet1/9": "missing",
    }
    assert v["vlans"]["total"] == 2 and v["names"] == [
        "VLAN 20 was named “Guest Wi-Fi”"
    ]
    assert "interface Ethernet1/1" in v["lines"] and "vlan 10" in v["lines"]
    assert "interface Ethernet1/3" not in v["lines"] and v["free"] == ["Ethernet1/4"]
    bad = client.post(url + "/start", json={"map": {"Ethernet1/9": "Ethernet7/7"}})
    assert bad.status_code == 422

    switch = Nexus([1, 2, 3, 4])
    r = client.post(url + "/start", json={"map": {"Ethernet1/9": "Ethernet1/4"}})
    assert r.status_code == 200, r.text
    assert r.json()["state"] == "running"
    assert client.post(url + "/start", json={}).status_code == 409
    work(switch)
    v = client.get(url).json()
    assert v["state"] == "loaded", v
    states = {p["old"]: (p["new"], p["state"]) for p in v["ports"]}
    assert states == {
        "Ethernet1/1": ("Ethernet1/1", "ok"),
        "Ethernet1/2": ("Ethernet1/2", "ok"),
        "Ethernet1/3": ("Ethernet1/3", "held"),
        "Ethernet1/9": ("Ethernet1/4", "ok"),
    }
    assert switch.vlans == {1: "default", 10: "Sales", 20: "VLAN0020"}
    assert "description AP lobby" in switch.ports["Ethernet1/1"]
    assert "shutdown" in switch.ports["Ethernet1/2"]
    assert "switchport access vlan 20" in switch.ports["Ethernet1/4"]
    assert switch.ports["Ethernet1/3"] == ["switchport", "no shutdown"]

    # Then the way to the core, once the administrator says so.
    assert client.post(url + "/start", json={"links": True}).status_code == 200
    work(switch)
    v = client.get(url).json()
    assert v["state"] == "loaded" and v["tally"]["done"] == 4
    assert "switchport mode trunk" in switch.ports["Ethernet1/3"]

    # Every link the old switch had, against the new one.
    result = {x["old"]: x["result"] for x in v["check"]}
    assert result == {
        "Ethernet1/1": "down",
        "Ethernet1/3": "back",
        "Ethernet1/9": "down",
    }
    other = [dict(CORE[0], remote_name="core-2")]
    slow = ports(up=(1, 3, 4))
    slow[0]["speed"] = "100M"
    answer(uid, ports=slow, neighbors=other, _config=CONFIG + "\nntp server 192.0.2.9")
    result = {x["old"]: x["result"] for x in client.get(url).json()["check"]}
    assert result == {
        "Ethernet1/1": "slower",
        "Ethernet1/3": "neighbor",
        "Ethernet1/9": "back",
    }
    # What differs beyond the ports is shown, never sent.
    rest = client.get(url + "/rest").json()
    assert rest["ready"] and rest["supported"]
    assert rest["lines"] == ["no ntp server 192.0.2.9"]

    assert client.post(url + "/finish").json() == {"active": False}
    assert client.get(url).json()["active"] is False
    audit = client.get("/audit").text
    assert "Port restore started" in audit and "AP lobby" not in audit


def test_pause_when_the_switch_stops_answering(client):
    uid = swap(client)
    url = f"/devices/{uid}/replacement"
    answer(uid, ports=ports(up=()))
    switch = Nexus([1, 2, 3, 4], refuse=["description To core"])
    client.post(url + "/start", json={})
    asyncio.run(poll.port_once(httpx.MockTransport(switch)))  # The VLANs.
    switch.down = True
    work(switch)
    v = client.get(url).json()
    assert v["state"] == "paused" and "could not be reached" in v["note"]
    assert v["tally"]["failed"] == 1
    switch.down = False
    assert client.post(url + "/start", json={}).json()["state"] == "running"
    v = client.post(url + "/pause").json()
    assert v["state"] == "paused" and "Paused by" in v["note"]
    work(switch)  # What was on its way may finish. Nothing follows it.
    assert client.get(url).json()["state"] == "paused"
    client.post(url + "/start", json={})
    work(switch)
    v = client.get(url).json()
    # One port the switch refuses does not hold back the others.
    states = {p["old"]: p["state"] for p in v["ports"]}
    assert v["state"] == "loaded" and states["Ethernet1/3"] == "failed"
    assert states["Ethernet1/1"] == states["Ethernet1/2"] == "ok"
    assert sum(x == "vlan 10" for x in switch.sent) == 1


def test_a_lost_job_and_port_changes_off(client):
    uid = swap(client)
    url = f"/devices/{uid}/replacement"
    answer(uid, ports=ports(up=()))
    client.post(url + "/start", json={})
    with db.engine.begin() as c:
        db.run(
            c, "UPDATE port_jobs SET requested=requested-:e", e=port_config.EXPIRY + 1
        )
        replacement.advance(c)
    v = client.get(url).json()
    assert v["state"] == "paused" and "No poll picked this up" in v["note"]
    with db.engine.begin() as c:
        db.run(
            c,
            """INSERT INTO write_settings(name,enabled,actor,updated) VALUES('ports',0,'x',1)
            ON CONFLICT(name) DO UPDATE SET enabled=0""",
        )
    r = client.post(url + "/start", json={})
    assert r.status_code == 409 and "turned off" in r.json()["detail"]


def test_approval(client):
    uid = swap(client)
    url = f"/devices/{uid}/replacement"
    answer(uid, ports=ports(up=()))
    test_approvals.people("second")
    test_approvals.require(client)
    switch = Nexus([1, 2, 3, 4])
    assert client.post(url + "/start", json={}).json()["state"] == "asked"
    work(switch)
    assert not switch.sent
    # Rejected: nothing was sent, and it can be asked for again.
    (r,) = test_approvals.requests(client)
    test_approvals.answer(client, "second", r["id"], "reject")
    with db.engine.begin() as c:
        replacement.advance(c)
    login(client)
    v = client.post(url + "/start", json={"reason": "RMA"}).json()
    assert v["state"] == "asked"
    r = next(r for r in test_approvals.requests(client) if r["state"] == "pending")
    assert r["label"] == "Ports of a replaced switch" and r["reason"] == "RMA"
    assert "interface Ethernet1/1" in r["devices"][0]["lines"]
    assert test_approvals.answer(client, "second", r["id"]).is_success
    assert client.get(url).json()["state"] == "running"
    work(switch)
    assert client.get(url).json()["state"] == "loaded"
    r = next(x for x in test_approvals.requests(client) if x["id"] == r["id"])
    assert r["state"] == "done" and "3 of 4 ports" in r["result"]


def test_other_platforms_only_check(client):
    uid = swap(client, "set system host-name lab\nset version 1", "junos")
    url = f"/devices/{uid}/replacement"
    v = client.get(url).json()
    assert v["active"] and not v["sends"] and v["had_links"] == 3
    assert client.post(url + "/start", json={}).status_code == 409
    answer(uid, ports=ports(up=(1,)))
    result = {x["old"]: x["result"] for x in client.get(url).json()["check"]}
    assert result == {"Eth1/1": "back", "Eth1/3": "down", "Eth1/9": "missing"}


def test_only_administrators(client):
    uid = swap(client)
    test_approvals.people("reader", access="read")
    login(client, "reader")
    url = f"/devices/{uid}/replacement"
    assert client.get(url).status_code == 403
    assert client.post(url + "/start", json={}).status_code == 403
    login(client)
    assert client.get("/devices/" + "0" * 24 + "/replacement").status_code == 404
