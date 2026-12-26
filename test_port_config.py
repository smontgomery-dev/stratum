"""Switch port settings. Simulated switches through MockTransport only."""

import asyncio
import json
import re
from urllib.parse import unquote

import httpx
import pytest

import db
import drivers
import poll
import port_config
import site_jobs
from conftest import site_exchange
from test_app import login
from test_workflows import enroll

ACCOUNT = ("admin", "fixture-secret")
ADDRESS = "192.0.2.20"


@pytest.fixture(autouse=True)
def fast(monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    monkeypatch.setattr(drivers, "PORT_RETRY", (0, 0))


class Cli:
    """A switch that keeps one interface section and applies interface lines to it."""

    def __init__(self, platform, name, lines=(), reject=(), deny=False, ignore=()):
        self.platform, self.name = platform, name
        self.lines = list(lines)
        self.reject, self.deny, self.ignore = reject, deny, ignore
        self.sent: list[str] = []
        self.sessions: dict[str, list[str]] = {}
        self.dead_after_write = False
        self.dead = False
        # NX-OS scheduler: the undo a guarded change leaves on the switch.
        self.scheduler, self.no_scheduler = False, False
        self.jobs: dict[str, list[str]] = {}
        self.schedules: dict[str, dict] = {}

    def show(self, line):
        if line == "show clock":
            return "Time source is NTP\n15:04:05.123 UTC Wed Dec 23 2026\n"
        if line == "show feature | include scheduler":
            state = "enabled" if self.scheduler else "disabled"
            return f"scheduler              1          {state}\n"
        if line == "show scheduler config":
            out = "config terminal\n  feature scheduler\n"
            for name, lines in self.jobs.items():
                body = "".join(f"  {x}\n" for x in lines)
                out += f"Job Name        : {name}\n----\n{body}\n"
            for name, row in self.schedules.items():
                out += f"Schedule Name       : {name}\n  Job Name : {row['job']}\n"
            return out
        assert line == f"show running-config interface {self.name} all"
        return self.text()

    def schedule(self, lines):
        """The scheduler's own commands. False when these are not for it."""
        if not re.match(r"(no )?(feature )?scheduler\b", lines[0]):
            return False
        inside = None
        for line in lines:
            if line in ("feature scheduler", "no feature scheduler"):
                self.scheduler = line.startswith("f")
                self.jobs, self.schedules = {}, {}
            elif found := re.fullmatch(r"no scheduler (job|schedule) name (\S+)", line):
                del {"job": self.jobs, "schedule": self.schedules}[found[1]][found[2]]
            elif found := re.fullmatch(r"scheduler job name (\S+)", line):
                inside = self.jobs.setdefault(found[1], [])
            elif found := re.fullmatch(r"scheduler schedule name (\S+)", line):
                inside = self.schedules.setdefault(found[1], {})
            elif isinstance(inside, dict):
                key, _, value = line.partition(" ")
                inside[key] = value.split(" ")[-1]
            else:
                inside.append(line)
        return True

    def fire(self):
        """The undo timer ends: the switch runs its job, or drops the open session."""
        self.dead = False
        for row in self.schedules.values():
            self.configure(self.jobs[row["job"]][1:])
        if self.platform == "eos" and not getattr(self, "committed", False):
            self.lines = self.before

    def text(self):
        body = "".join(f"  {line}\n" for line in self.lines)
        return f"!Running configuration\n\ninterface {self.name}\n{body}!\nend\n"

    def configure(self, lines):
        """Apply lines in order. False at the first refused line, as the CLIs do."""
        for line in lines:
            line = line.strip()
            if line.startswith("interface "):
                continue
            self.sent.append(line)
            if any(word in line for word in self.reject):
                return False
            if any(word in line for word in self.ignore):
                continue
            words = line.removeprefix("no ").split()
            if words[0] == "switchport":
                stem = (
                    "switchport mode" if words[1:2] == ["mode"] else " ".join(words[:3])
                )
            elif words[0] == "spanning-tree":
                stem = (
                    "spanning-tree port type"
                    if words[1] == "port"
                    else " ".join(words[:2])
                )
            else:
                stem = {
                    "storm-control": "storm-control broadcast",
                    "power": "power inline",
                }.get(words[0], words[0])
            if " allowed vlan add " in line:
                self.lines.append(line)
                continue
            self.lines = [
                x for x in self.lines if not x.removeprefix("no ").startswith(stem)
            ]
            if line == "no shutdown" or not line.startswith("no "):
                self.lines.append(line)
        return True

    # NX-API
    def nxapi(self, request):
        if self.dead:
            raise httpx.ConnectError("down")
        body = json.loads(request.content)["ins_api"]
        if body["type"] == "cli_show_ascii":
            text = self.show(body["input"])
            out = {"code": "200", "msg": "Success", "body": text}
        else:
            if self.deny:
                out = {"code": "401", "msg": "Permission denied", "clierror": ""}
                return httpx.Response(
                    200, json={"ins_api": {"outputs": {"output": out}}}
                )
            lines = body["input"].split(" ; ")
            if self.no_scheduler and "scheduler" in lines[0]:
                out = {"code": "400", "msg": "CLI execution error", "clierror": "x"}
                return httpx.Response(
                    200, json={"ins_api": {"outputs": {"output": out}}}
                )
            if self.schedule(lines):
                out = [{"code": "200", "msg": "Success", "body": ""} for _ in lines]
                return httpx.Response(
                    200, json={"ins_api": {"outputs": {"output": out}}}
                )
            ok = self.configure(lines)
            out = [{"code": "200", "msg": "Success", "body": ""} for _ in lines]
            if not ok:
                out[-1] = {"code": "400", "msg": "CLI execution error", "clierror": "x"}
            self.dead = self.dead_after_write
        return httpx.Response(200, json={"ins_api": {"outputs": {"output": out}}})

    # eAPI
    def eapi(self, request):
        if self.dead:
            raise httpx.ConnectError("down")
        cmds = json.loads(request.content)["params"]["cmds"]
        assert cmds[0] == "enable"
        cmds = cmds[1:]

        def reply(*out):
            return httpx.Response(
                200, json={"jsonrpc": "2.0", "id": 1, "result": [{}, *out]}
            )

        def error(message):
            return httpx.Response(
                200, json={"jsonrpc": "2.0", "id": 1, "error": {"message": message}}
            )

        if cmds[0].startswith("show running-config interfaces "):
            return reply({"output": self.text()})
        found = re.fullmatch(r"configure session (\S+)(?: (.+))?", cmds[0])
        assert found, cmds
        name, action = found[1], found[2]
        if self.deny:
            return error(
                "CLI command 2 of 3 'configure session' failed: permission denied"
            )
        if action is None:
            if any(w in line for line in cmds[1:] for w in self.reject):
                return error("CLI command 3 of 4 failed: invalid command")
            self.sessions[name] = cmds[1:]
        elif action.startswith("commit timer"):
            self.before = list(self.lines)
            self.configure(self.sessions[name])
            self.timer = name
            self.dead = self.dead_after_write
        elif action == "commit":
            assert self.timer == name
            self.committed = True
        elif action == "abort":
            if getattr(self, "timer", None) == name:
                self.lines = self.before
            self.aborted = True
        return reply({})


def job(platform, port, handler, kind="read", **extra):
    return asyncio.run(
        drivers.port_job(
            platform,
            ADDRESS,
            ACCOUNT,
            {"kind": kind, "port": port, **extra},
            httpx.MockTransport(handler),
        )
    )


def test_names_and_vlan_lists():
    name = drivers.port_name
    assert name("iosxe", "Gi1/0/5") == "GigabitEthernet1/0/5"
    assert name("ios", "TenGigabitEthernet1/1/1") == "TenGigabitEthernet1/1/1"
    assert name("iosxe", "Po10") == "Port-channel10"
    assert name("nxos", "Eth1/1") == "Ethernet1/1"
    assert name("nxos", "port-channel20") == "port-channel20"
    assert name("eos", "Ethernet3/1") == "Ethernet3/1"
    assert name("aoscx", "1/1/1") == "1/1/1"
    for bad in ("Vlan10", "mgmt0", "Gi1/0/1 ; reload", "Loopback0", ""):
        assert name("iosxe", bad) is None and name("nxos", bad) is None
    assert name("junos", "ge-0/0/1") == "ge-0/0/1"
    assert name("snmp", "ge-0/0/1") is None
    assert drivers.vlan_text(drivers.vlan_members("30,1-5, 10,4")) == "1-5,10,30"
    assert drivers.vlan_text(drivers.vlan_members("1-4094")) == "all"
    assert drivers.vlan_text(drivers.vlan_members("none")) == "none"
    for bad in ("0", "4095", "5-1", "1,,2", "1;2", "x"):
        with pytest.raises(ValueError):
            drivers.vlan_members(bad)


def test_lines_order_and_long_lists():
    before = drivers.port_defaults("ios")
    after = dict(
        before,
        mode="trunk",
        native_vlan=99,
        allowed_vlans=",".join(str(v) for v in range(2, 400, 2)),
        edge=True,
        enabled=False,
        description="Uplink to core",
    )
    lines = drivers.port_lines("ios", "GigabitEthernet1/0/1", before, after)
    assert lines[0] == "interface GigabitEthernet1/0/1"
    body = [x.strip() for x in lines[1:]]
    assert body[0] == "description Uplink to core"
    # VLAN values, then the mode, then the edge keyword for that mode, shutdown last.
    assert body.index("switchport trunk native vlan 99") < body.index(
        "switchport mode trunk"
    )
    assert body[-2:] == ["spanning-tree portfast trunk", "shutdown"]
    allowed = [x for x in body if "allowed vlan" in x]
    assert len(allowed) > 1 and all(len(x) < 230 for x in allowed)
    assert all(" add " in x for x in allowed[1:]) and " add " not in allowed[0]
    members = set()
    for line in allowed:
        members |= drivers.vlan_members(line.rsplit(" ", 1)[1])
    assert members == set(range(2, 400, 2))
    assert drivers.port_lines("ios", "Gi1/0/1", before, before) == []
    nx = drivers.port_defaults("nxos")
    assert drivers.port_lines(
        "nxos", "Ethernet1/1", nx, dict(nx, edge=True, storm="5")
    ) == [
        "interface Ethernet1/1",
        " spanning-tree port type edge",
        " storm-control broadcast level 5.00",
    ]
    cx = drivers.port_defaults("aoscx")
    assert drivers.port_lines(
        "aoscx",
        "1/1/1",
        dict(cx, mode="trunk"),
        dict(cx, mode="trunk", allowed_vlans="10,20"),
    ) == ["interface 1/1/1", " no vlan trunk allowed", " vlan trunk allowed 10,20"]


def test_values_are_fixed():
    base = drivers.port_defaults("iosxe")
    ok = lambda **k: drivers.port_valid("iosxe", base, dict(base, **k))
    assert ok(description="Printer (2nd floor) #4")
    for text in ("a;b", "a\nb", "a?b", 'a"b', "x" * 65, " padded", "a|b", "a`b", "a$b"):
        assert not ok(description=text), text
    assert ok(access_vlan=4094) and not ok(access_vlan=4095)
    assert not ok(access_vlan="10") and not ok(access_vlan=True)
    assert ok(allowed_vlans="10,20-30") and not ok(allowed_vlans="20-30,10")
    assert not ok(allowed_vlans="10 ; reload")
    assert ok(speed="1000") and not ok(speed="1000 ; reload") and not ok(speed="7")
    assert ok(storm="2.5") and not ok(storm="0") and not ok(storm="100")
    assert not ok(mode="dynamic") and not ok(mode="routed")
    assert not ok(poe="custom") and not ok(voice_vlan="custom")
    # Fields the platform does not offer cannot be set.
    eos = drivers.port_defaults("eos")
    assert drivers.port_diff("eos", eos, dict(eos, poe="off")) == []


NX_ALL = [
    "no description",
    "switchport",
    "switchport mode access",
    "switchport access vlan 10",
    "switchport trunk native vlan 1",
    "switchport trunk allowed vlan 1-4094",
    "spanning-tree port type normal",
    "no spanning-tree bpduguard",
    "speed auto",
    "duplex auto",
    "storm-control broadcast level 100.00",
    "no shutdown",
]


def test_nxos_read_apply_and_verify():
    switch = Cli("nxos", "Ethernet1/5", NX_ALL)
    read = job("nxos", "Eth1/5", switch.nxapi)
    assert read["code"] == "read"
    before = read["config"]
    assert before["mode"] == "access" and before["access_vlan"] == 10
    assert before["allowed_vlans"] == "all" and before["storm"] == "off"
    assert before["voice_vlan"] is None and before["poe"] is None
    after = dict(
        before,
        mode="trunk",
        native_vlan=99,
        allowed_vlans="10,20,99",
        description="Uplink sw2",
        edge=True,
    )
    done = job("nxos", "Eth1/5", switch.nxapi, "apply", before=before, after=after)
    assert done == {"code": "applied", "config": after}
    assert switch.sent == [
        "description Uplink sw2",
        "switchport trunk native vlan 99",
        "switchport trunk allowed vlan 10,20,99",
        "switchport mode trunk",
        "spanning-tree port type edge trunk",
    ]
    # Applying the same reviewed change again: the port no longer matches the read.
    again = job("nxos", "Eth1/5", switch.nxapi, "apply", before=before, after=after)
    assert again["code"] == "changed" and len(switch.sent) == 5


def test_nxos_restores_after_a_refused_line():
    switch = Cli("nxos", "Ethernet1/5", NX_ALL, reject=("mode trunk",))
    before = job("nxos", "Eth1/5", switch.nxapi)["config"]
    after = dict(before, mode="trunk", native_vlan=99, description="x")
    done = job("nxos", "Eth1/5", switch.nxapi, "apply", before=before, after=after)
    assert done == {"code": "reverted", "config": before}
    assert "no description" in switch.sent
    assert "switchport trunk native vlan 1" in switch.sent


def test_nxos_setting_that_does_not_take_is_put_back():
    # The switch accepts the line and keeps the old value.
    switch = Cli("nxos", "Ethernet1/5", NX_ALL, ignore=("access vlan 30",))
    before = job("nxos", "Eth1/5", switch.nxapi)["config"]
    after = dict(before, access_vlan=30, description="Printer")
    done = job("nxos", "Eth1/5", switch.nxapi, "apply", before=before, after=after)
    assert done == {"code": "reverted", "config": before}


def test_nxos_refused_unreachable_and_lost_contact():
    switch = Cli("nxos", "Ethernet1/5", NX_ALL, deny=True)
    before = job("nxos", "Eth1/5", switch.nxapi)["config"]
    after = dict(before, enabled=False)
    done = job("nxos", "Eth1/5", switch.nxapi, "apply", before=before, after=after)
    assert done == {"code": "refused", "config": before}

    def down(request):
        raise httpx.ConnectError("down")

    assert job("nxos", "Eth1/5", down) == {"code": "unreachable", "config": None}
    assert job("nxos", "Eth1/5", lambda r: httpx.Response(401))["code"] == "refused"
    assert job("nxos", "Eth1/5", lambda r: httpx.Response(200, json={}))["code"] == (
        "unreadable"
    )
    switch = Cli("nxos", "Ethernet1/5", NX_ALL)
    switch.dead_after_write = True
    done = job("nxos", "Eth1/5", switch.nxapi, "apply", before=before, after=after)
    assert done == {"code": "unconfirmed", "config": None}
    # Nothing is sent outside the permitted networks or to an unknown port.
    out = asyncio.run(
        drivers.port_job(
            "nxos", "198.51.100.9", ACCOUNT, {"kind": "read", "port": "Eth1/5"}
        )
    )
    assert out["code"] == "outside"
    assert job("nxos", "Vlan10", down)["code"] == "unsupported"
    assert job("snmp", "ge-0/0/1", down)["code"] == "unsupported"


def test_invalid_values_never_reach_the_switch():
    switch = Cli("nxos", "Ethernet1/5", NX_ALL)
    before = job("nxos", "Eth1/5", switch.nxapi)["config"]
    for bad in (
        dict(before, description="x ; no vlan 10"),
        dict(before, allowed_vlans="1 ; reload"),
        dict(before, mode="routed"),
        {**before, "extra": 1},
    ):
        done = job("nxos", "Eth1/5", switch.nxapi, "apply", before=before, after=bad)
        assert done["code"] == "unsupported" and switch.sent == []
    done = job("nxos", "Eth1/5", switch.nxapi, "apply", before=before, after=before)
    assert done["code"] == "unchanged"


EOS_LINES = ["description old", "switchport access vlan 20", "spanning-tree portfast"]


def test_eos_session_commit_timer():
    switch = Cli("eos", "Ethernet7", EOS_LINES)
    before = job("eos", "Et7", switch.eapi)["config"]
    assert before["access_vlan"] == 20 and before["edge"] is True
    assert before["description"] == "old" and before["speed"] is None
    after = dict(before, access_vlan=30, bpdu_guard="on", storm="10", enabled=False)
    done = job("eos", "Et7", switch.eapi, "apply", before=before, after=after)
    assert done == {"code": "applied", "config": after}
    assert switch.committed and len(switch.sessions) == 1
    (lines,) = switch.sessions.values()
    assert lines == [
        "interface Ethernet7",
        "switchport access vlan 30",
        "spanning-tree bpduguard enable",
        "storm-control broadcast level 10.00",
        "shutdown",
    ]


def test_eos_abort_on_mismatch_and_refusal():
    switch = Cli("eos", "Ethernet7", EOS_LINES, ignore=("access vlan 30",))
    before = job("eos", "Et7", switch.eapi)["config"]
    after = dict(before, access_vlan=30, description="new")
    done = job("eos", "Et7", switch.eapi, "apply", before=before, after=after)
    assert done == {"code": "reverted", "config": before}
    assert switch.aborted and not getattr(switch, "committed", False)

    switch = Cli("eos", "Ethernet7", EOS_LINES, reject=("vlan 30",))
    done = job("eos", "Et7", switch.eapi, "apply", before=before, after=after)
    assert done == {"code": "rejected", "config": before}
    assert switch.lines == EOS_LINES

    switch = Cli("eos", "Ethernet7", EOS_LINES, deny=True)
    done = job("eos", "Et7", switch.eapi, "apply", before=before, after=after)
    assert done == {"code": "refused", "config": before}

    # Contact lost after the timed commit: never confirmed, so EOS rolls it back.
    switch = Cli("eos", "Ethernet7", EOS_LINES)
    switch.dead_after_write = True
    done = job("eos", "Et7", switch.eapi, "apply", before=before, after=after)
    assert done == {"code": "unconfirmed", "config": None}
    assert not getattr(switch, "committed", False)


class Catalyst:
    """RESTCONF for one native interface entry: GET returns it, PUT replaces it."""

    def __init__(self, entry, deny=False, reject=False, drop=()):
        self.entry, self.deny, self.reject, self.drop = entry, deny, reject, drop
        self.puts: list[dict] = []
        self.paths: set[str] = set()
        self.applet = None
        self.armed = 0
        self.no_applets = False

    def event_manager(self, request):
        if request.method == "GET":
            if not self.applet:
                return httpx.Response(404)
            return httpx.Response(200, json={"Cisco-IOS-XE-eem:applet": [self.applet]})
        if request.method == "DELETE":
            self.applet = None
            return httpx.Response(204)
        if self.no_applets:
            return httpx.Response(400, json={"errors": {"error": [{}]}})
        self.applet = json.loads(request.content)["Cisco-IOS-XE-eem:applet"]
        self.armed += 1
        return httpx.Response(201)

    def __call__(self, request):
        if "Cisco-IOS-XE-eem" in request.url.raw_path.decode():
            assert request.url.path.endswith("/applet=STRATUM-UNDO")
            return self.event_manager(request)
        self.paths.add(request.url.raw_path.decode())
        assert request.headers["accept"] == "application/yang-data+json"
        if request.method == "GET":
            return httpx.Response(
                200, json={"Cisco-IOS-XE-native:GigabitEthernet": self.entry}
            )
        assert request.method == "PUT"
        if self.deny:
            return httpx.Response(403)
        if self.reject:
            return httpx.Response(400, json={"errors": {"error": [{}]}})
        (entry,) = json.loads(request.content).values()
        self.puts.append(entry)
        self.entry = {k: v for k, v in entry.items() if k not in self.drop}
        return httpx.Response(204)


SW = "Cisco-IOS-XE-switch:"
XE_1712 = {
    "name": "1/0/5",
    "description": "Desk 5",
    "switchport-config": {
        "switchport": {
            SW + "access": {"vlan": {"vlan": 10}},
            SW + "mode": {"access": {}},
            SW + "voice": {"vlan": {"vlan": 50}},
        }
    },
    "Cisco-IOS-XE-spanning-tree:spanning-tree": {"portfast": {}},
    "Cisco-IOS-XE-ethernet:negotiation": {"auto": True},
    "ip": {"dhcp": {"Cisco-IOS-XE-dhcp:snooping": {"limit": {"rate": 15}}}},
}


def test_iosxe_put_keeps_everything_else():
    switch = Catalyst(XE_1712)
    read = job("iosxe", "Gi1/0/5", switch, release="17.12.4")
    before = read["config"]
    assert read["code"] == "read"
    assert (before["mode"], before["access_vlan"], before["voice_vlan"]) == (
        "access",
        10,
        50,
    )
    assert before["edge"] is True and before["description"] == "Desk 5"
    assert switch.paths == {
        "/restconf/data/Cisco-IOS-XE-native:native/interface/GigabitEthernet=1%2F0%2F5"
    }
    after = dict(
        before,
        mode="trunk",
        native_vlan=99,
        allowed_vlans="10,20,99",
        voice_vlan="off",
        description="",
        enabled=False,
        bpdu_guard="on",
        poe="off",
        storm="2.5",
        speed="1000",
        duplex="full",
    )
    done = job(
        "iosxe",
        "Gi1/0/5",
        switch,
        "apply",
        before=before,
        after=after,
        release="17.12.4",
    )
    assert done == {"code": "applied", "config": after}
    (sent,) = switch.puts
    sw = sent["switchport-config"]["switchport"]
    assert sw[SW + "mode"] == {"trunk": {}}
    assert sw[SW + "trunk"] == {
        "native": {"vlan": {"vlan-id": 99}},
        "allowed": {"vlan": {"vlans": "10,20,99"}},
    }
    assert SW + "voice" not in sw and "description" not in sent
    assert sent["shutdown"] == [None]
    stp = sent["Cisco-IOS-XE-spanning-tree:spanning-tree"]
    assert stp == {"portfast": {"trunk": [None]}, "bpduguard": {"enable": [None]}}
    assert sent["Cisco-IOS-XE-power:power"] == {"inline": {"never-choice": [None]}}
    assert sent["storm-control"]["broadcast"]["level"]["threshold"] == {
        "rising-threshold": "2.50"
    }
    assert sent["Cisco-IOS-XE-ethernet:speed"] == {"value-1000": [None]}
    assert sent["Cisco-IOS-XE-ethernet:duplex"] == "full"
    # Settings Stratum does not manage go back exactly as the switch reported them.
    assert sent["ip"] == XE_1712["ip"]
    assert sent["Cisco-IOS-XE-ethernet:negotiation"] == {"auto": True}
    assert sent["name"] == "1/0/5"


def test_iosxe_release_trees():
    # 17.15 and later: portfast-v2 and port-settings. 17.3 and older: switchport.
    new = Catalyst({"name": "1/0/5"})
    before = job("iosxe", "Gi1/0/5", new, release="17.15.1")["config"]
    assert before["mode"] == "dynamic" and before["edge"] is False
    after = dict(before, mode="access", access_vlan=20, edge=True, speed="100")
    done = job(
        "iosxe", "Gi1/0/5", new, "apply", before=before, after=after, release="17.15.1"
    )
    assert done == {"code": "applied", "config": after}
    sent = new.puts[0]
    assert sent["Cisco-IOS-XE-spanning-tree:spanning-tree"] == {
        "portfast-v2": {"access": [None]}
    }
    assert sent["Cisco-IOS-XE-ethernet:port-settings"] == {
        "speed": {"speed-value": "100"}
    }
    assert "switchport-config" in sent and "switchport" not in sent

    old = Catalyst({"name": "1/0/5", "switchport": {SW + "mode": {"trunk": {}}}})
    before = job("iosxe", "Gi1/0/5", old, release="16.12.5")["config"]
    assert before["mode"] == "trunk" and before["allowed_vlans"] == "all"
    after = dict(before, allowed_vlans="none", poe="off")
    done = job(
        "iosxe", "Gi1/0/5", old, "apply", before=before, after=after, release="16.12.5"
    )
    assert done == {"code": "applied", "config": after}
    sent = old.puts[0]
    assert sent["switchport"][SW + "trunk"] == {"allowed": {"vlan": {"none": [None]}}}
    assert sent["Cisco-IOS-XE-power:power"] == {"inline": {"never": [None]}}
    assert "switchport-config" not in sent


def test_iosxe_routed_member_refused_and_restore():
    routed = Catalyst({"name": "1/0/5", "switchport-conf": {"switchport": False}})
    assert job("iosxe", "Gi1/0/5", routed)["config"]["mode"] == "routed"
    member = Catalyst(
        {"name": "1/0/5", "Cisco-IOS-XE-ethernet:channel-group": {"number": 7}}
    )
    assert job("iosxe", "Gi1/0/5", member)["config"]["channel"] == 7

    before = job("iosxe", "Gi1/0/5", Catalyst(XE_1712))["config"]
    after = dict(before, access_vlan=30)
    for switch, code in (
        (Catalyst(XE_1712, deny=True), "refused"),
        (Catalyst(XE_1712, reject=True), "rejected"),
    ):
        done = job("iosxe", "Gi1/0/5", switch, "apply", before=before, after=after)
        assert done == {"code": code, "config": before} and not switch.puts

    # The switch accepts the PUT and drops part of it: the original entry is PUT back.
    lossy = Catalyst(XE_1712, drop=("storm-control",))
    after = dict(before, storm="5", access_vlan=30)
    done = job("iosxe", "Gi1/0/5", lossy, "apply", before=before, after=after)
    assert done == {"code": "reverted", "config": before}
    assert lossy.puts[-1] == XE_1712 and len(lossy.puts) == 2


class Aruba:
    def __init__(self, entry, vlans=(1, 10, 20, 30), deny=False):
        self.entry, self.vlans, self.deny = entry, vlans, deny
        self.puts: list[dict] = []
        self.calls: list[str] = []

    def __call__(self, request):
        path = unquote(request.url.path).removeprefix("/rest/v10.08")
        self.calls.append(f"{request.method} {path}")
        if path in ("/login", "/logout"):
            return httpx.Response(200)
        if path == "/system/vlans":
            return httpx.Response(
                200, json={str(v): f"/rest/v10.08/system/vlans/{v}" for v in self.vlans}
            )
        assert path == "/system/interfaces/1/1/5", path
        if request.method == "GET":
            assert dict(request.url.params) == {"selector": "writable", "depth": "1"}
            return httpx.Response(200, json=self.entry)
        if self.deny:
            return httpx.Response(403)
        self.entry = json.loads(request.content)
        self.puts.append(self.entry)
        return httpx.Response(204)


CX = {
    "admin": "up",
    "user_config": {"admin": "up"},
    "description": None,
    "routing": False,
    "vlan_mode": "access",
    "vlan_tag": {"10": "/rest/v10.08/system/vlans/10"},
    "vlan_trunks": {},
    "other_config": {"keep": "me"},
}


def test_aoscx_read_change_and_logout():
    switch = Aruba(CX)
    before = job("aoscx", "1/1/5", switch)["config"]
    assert before["mode"] == "access" and before["access_vlan"] == 10
    assert before["enabled"] is True and before["edge"] is None
    assert switch.calls[0] == "POST /login" and switch.calls[-1] == "POST /logout"
    after = dict(
        before, mode="trunk", native_vlan=10, allowed_vlans="10,20", description="AP 3"
    )
    done = job("aoscx", "1/1/5", switch, "apply", before=before, after=after)
    # One VLAN tag on AOS-CX: the access VLAN of a trunk reads back as the default.
    assert done == {"code": "applied", "config": dict(after, access_vlan=1)}
    (sent,) = switch.puts
    assert sent["vlan_mode"] == "native-untagged"
    assert sent["vlan_tag"] == {"10": "/rest/v10.08/system/vlans/10"}
    assert sorted(sent["vlan_trunks"]) == ["10", "20"]
    assert sent["description"] == "AP 3" and sent["other_config"] == {"keep": "me"}
    assert switch.calls[-1] == "POST /logout"

    # A VLAN that does not exist is named before anything is written.
    switch = Aruba(CX)
    after = dict(before, access_vlan=77)
    done = job("aoscx", "1/1/5", switch, "apply", before=before, after=after)
    assert done == {"code": "vlan_missing", "config": before} and not switch.puts

    switch = Aruba(CX, deny=True)
    after = dict(before, enabled=False)
    done = job("aoscx", "1/1/5", switch, "apply", before=before, after=after)
    assert done == {"code": "refused", "config": before}

    switch = Aruba(dict(CX, routing=True))
    assert job("aoscx", "1/1/5", switch)["config"]["mode"] == "routed"


class Shell:
    """An IOS exec shell over one SSH channel."""

    def __init__(self, lines, isl=False, user_mode=False):
        self.lines, self.isl, self.user_mode = list(lines), isl, user_mode
        self.sent: list[str] = []
        self.applet: list[str] = []
        self.armed = 0
        self.no_applets = False
        self.mode = ""
        self.out = "\r\nsw1" + (">" if user_mode else "#")
        self.stdin = self.stdout = self

    def write(self, text):
        line = text.strip()
        self.sent.append(line)
        reply = ""
        if line.startswith("show running-config interface"):
            body = "".join(f" {x}\r\n" for x in self.lines)
            reply = (
                "Building configuration...\r\n\r\nCurrent configuration : 99 bytes\r\n!\r\n"
                f"interface GigabitEthernet1/0/5\r\n{body}end\r\n"
            )
        elif line.startswith("show event manager policy registered"):
            if self.applet:
                actions = "".join(
                    f" {x}\r\n" for x in self.applet if x.startswith("action")
                )
                reply = (
                    "1    applet    user    timer countdown     Off   Wed Dec 23 "
                    f"15:04:05 2026  STRATUM-UNDO\r\n{actions}"
                )
        elif line == "configure terminal":
            self.mode = "(config)"
        elif line == "no event manager applet STRATUM-UNDO":
            self.applet = []
        elif line.startswith("event manager applet STRATUM-UNDO"):
            if self.no_applets:
                reply = "% Invalid input detected at '^' marker.\r\n"
            else:
                self.mode, self.armed = "(config-applet)", self.armed + 1
        elif self.mode == "(config-applet)" and line != "end":
            self.applet.append(line)
        elif line == "end":
            self.mode = ""
        elif self.mode:
            self.mode = "(config-if)"
            if line == "switchport mode trunk" and self.isl:
                reply = (
                    'Command rejected: An interface whose trunk encapsulation is "Auto"'
                    ' can not be configured to "trunk" mode.\r\n'
                )
            elif line == "switchport trunk encapsulation dot1q":
                self.isl = False
            elif line == "speed 10000":
                reply = (
                    "                 ^\r\n% Invalid input detected at '^' marker.\r\n"
                )
            elif not line.startswith("interface"):
                if "access vlan 45" in line:
                    reply = "% Access VLAN does not exist. Creating vlan 45\r\n"
                stem = " ".join(line.removeprefix("no ").split()[:3])
                if line.startswith(("description", "no description")):
                    stem = "description"
                self.lines = [x for x in self.lines if not x.startswith(stem)]
                if not line.startswith("no "):
                    self.lines.append(line)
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
        # Every connection starts at a fresh prompt.
        self.mode, self.out = "", "\r\nsw1" + (">" if self.user_mode else "#")
        return self


def ios(monkeypatch, shell, kind="read", **extra):
    monkeypatch.setenv("DEVICE_KNOWN_HOSTS", "/nonexistent")
    seen = {}

    def connect(address, **kwargs):
        seen.update(kwargs, address=address)
        return shell

    monkeypatch.setattr(drivers, "ssh_connect", connect)
    out = asyncio.run(
        drivers.port_job(
            "ios", ADDRESS, ACCOUNT, {"kind": kind, "port": "Gi1/0/5", **extra}
        )
    )
    # The pinned host key file is always used.
    assert seen["known_hosts"] == "/nonexistent" and seen["address"] == ADDRESS
    return out


IOS_LINES = [
    "description % Invalid input is only text here",
    "switchport access vlan 10",
    "switchport mode access",
    "spanning-tree portfast",
]


def test_ios_shell(monkeypatch):
    shell = Shell(IOS_LINES, isl=True)
    read = ios(monkeypatch, shell)
    assert read["code"] == "read"
    before = read["config"]
    assert before["mode"] == "access" and before["edge"] is True
    assert before["description"] == "% Invalid input is only text here"
    assert shell.sent == [
        "terminal length 0",
        "show running-config interface GigabitEthernet1/0/5",
    ]

    after = dict(before, description="Trunk to sw2", mode="trunk", native_vlan=99)
    shell = Shell(IOS_LINES, isl=True)
    done = ios(monkeypatch, shell, "apply", before=before, after=after)
    assert done == {"code": "applied", "config": after}
    lines = shell.sent[
        shell.sent.index("configure terminal") + 1 : shell.sent.index("end")
    ]
    assert lines == [
        "interface GigabitEthernet1/0/5",
        "description Trunk to sw2",
        "switchport trunk native vlan 99",
        "switchport mode trunk",
        "switchport trunk encapsulation dot1q",
        "switchport mode trunk",
        "spanning-tree portfast trunk",
    ]

    # "Creating vlan" is a notice, not a refusal.
    shell = Shell(IOS_LINES)
    after = dict(before, access_vlan=45)
    assert (
        ios(monkeypatch, shell, "apply", before=before, after=after)["code"]
        == "applied"
    )

    # A refused line: the lines already sent are undone.
    shell = Shell(IOS_LINES)
    after = dict(before, access_vlan=30, speed="10000")
    done = ios(monkeypatch, shell, "apply", before=before, after=after)
    assert done == {"code": "reverted", "config": before}
    assert shell.sent.count("configure terminal") == 2 and shell.mode == ""

    # A login that lands in user EXEC cannot configure.
    shell = Shell(IOS_LINES, user_mode=True)
    assert ios(monkeypatch, shell)["code"] == "refused"


# ---------------------------------------------------------------- server


def ready(client, platform="nxos", ports=None):
    uid = enroll(client, platform)
    d = None
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET due=0,until_at=0,lease=NULL WHERE id=:i", i=uid)
    d = poll.claim()
    poll.record(
        d,
        {
            "status": "online",
            "release": "10.3(4a)",
            "ports": ports
            or [
                {"port": "Eth1/5", "vlan": "10"},
                {"port": "Eth1/6", "vlan": "trunk", "neighbor": "core-1"},
                {"port": "Vlan10", "address": "10.0.0.1"},
            ],
        },
    )
    return uid


PORTS = [
    {"port": "Eth1/5", "vlan": "10"},
    {"port": "Eth1/6", "vlan": "trunk", "neighbor": "core-1"},
    {"port": "Vlan10", "address": "10.0.0.1"},
]


class Driver:
    def __init__(self, handler):
        self.transport = httpx.MockTransport(handler)

    async def collect(self, address, username, password):
        return {
            "status": "online",
            "release": "10.3(4a)",
            "ports": [
                {"port": "Eth1/5", "vlan": "10"},
                {"port": "Eth1/6", "vlan": "trunk", "neighbor": "core-1"},
                {"port": "Vlan10", "address": "10.0.0.1"},
            ],
        }


def run_poll(uid, handler):
    """The worker's port loop: a queued job runs at once, without a poll."""
    while asyncio.run(poll.port_once(httpx.MockTransport(handler))):
        pass


def ride(uid):
    """Age the queued job past the fast path, so the next poll carries it."""
    with db.engine.begin() as c:
        db.run(
            c,
            "UPDATE port_jobs SET requested=requested-:e WHERE state='queued'",
            e=port_config.FAST + 1,
        )
        db.run(c, "UPDATE devices SET due=0,until_at=0,lease=NULL WHERE id=:i", i=uid)


def test_setting_is_on_until_turned_off(client):
    login(client)
    writes = client.get("/settings/device-writes").json()["writes"]
    assert writes["ports"]["enabled"] is True and writes["ports"]["actor"] is None
    assert writes["save_startup"]["enabled"] is False
    off = client.post(
        "/settings/device-writes", json={"enabled": False, "name": "ports"}
    )
    assert off.json()["writes"]["ports"]["enabled"] is False
    uid = ready(client)
    view = client.get(f"/devices/{uid}/port-config", params={"port": "Eth1/5"}).json()
    assert not view["enabled"] and "Settings › Device writes" in view["blocked"]
    assert view["can_enable"] is True
    on = client.post("/settings/device-writes", json={"enabled": True, "name": "ports"})
    assert on.json()["writes"]["ports"]["enabled"] is True
    with db.engine.begin() as c:
        actions = [r[0] for r in db.run(c, "SELECT action FROM audit")]
    assert "Port changes turned off" in actions and "Port changes turned on" in actions


def test_read_review_apply(client):
    login(client)
    uid = ready(client)
    url = f"/devices/{uid}/port-config"
    view = client.get(url, params={"port": "Eth1/5"}).json()
    assert view["supported"] and view["enabled"] and not view["blocked"]
    assert view["job"] is None and view["vlans"] == [10]
    assert "voice_vlan" not in view["features"] and "mode" in view["features"]
    assert client.get(url, params={"port": "Eth9/9"}).status_code == 404
    svi = client.get(url, params={"port": "Vlan10"}).json()
    assert not svi["supported"] and "physical ports" in svi["detail"]

    view = client.post(url + "/read", json={"port": "Eth1/5"}).json()
    assert view["job"]["state"] == "queued" and view["job"]["kind"] == "read"
    assert client.post(url + "/read", json={"port": "Eth1/5"}).status_code == 409

    switch = Cli("nxos", "Ethernet1/5", NX_ALL)
    run_poll(uid, switch.nxapi)
    view = client.get(url, params={"port": "Eth1/5"}).json()
    job_ = view["job"]
    assert job_["state"] == "done" and job_["code"] == "read"
    assert job_["config"]["access_vlan"] == 10 and "mode" in view["editable"]
    revision = job_["id"]

    change = {
        "port": "Eth1/5",
        "revision": revision,
        "settings": {"access_vlan": 30, "description": "Printer 2"},
    }
    plan = client.post(url, json=change).json()["plan"]
    assert [(x["label"], x["before"], x["after"]) for x in plan["changes"]] == [
        ("Description", "None", "Printer 2"),
        ("Access VLAN", "VLAN 10", "VLAN 30"),
    ]
    assert plan["lines"] == [
        "interface Ethernet1/5",
        " description Printer 2",
        " switchport access vlan 30",
    ]
    assert not plan["needs_confirm"]
    assert any("VLAN 30 was not seen" in w for w in plan["warnings"])
    # Nothing was queued by the review.
    assert client.get(url, params={"port": "Eth1/5"}).json()["job"]["kind"] == "read"

    # A different change than the one reviewed is not applied.
    other = dict(change, settings={"access_vlan": 31}, approve=plan["digest"])
    assert client.post(url, json=other).status_code == 409
    view = client.post(url, json=dict(change, approve=plan["digest"])).json()
    assert view["job"]["kind"] == "apply" and view["job"]["state"] == "queued"

    run_poll(uid, switch.nxapi)
    assert switch.sent == ["description Printer 2", "switchport access vlan 30"]
    job_ = client.get(url, params={"port": "Eth1/5"}).json()["job"]
    assert job_["state"] == "done" and job_["code"] == "applied"
    assert job_["message"] == port_config.MESSAGES["applied"]
    assert job_["config"]["access_vlan"] == 30
    with db.engine.begin() as c:
        rows = db.run(c, "SELECT action,subject,detail FROM audit").all()
    text = json.dumps([list(r) for r in rows])
    assert "Port change requested" in text and "Port change applied" in text
    # Field names only in the audit trail.
    assert "Printer 2" not in text and "access_vlan" in text

    # The applied result is the base for the next change. The old read is not.
    assert client.post(url, json=change).status_code == 409
    again = dict(change, revision=job_["id"], settings={"access_vlan": 30})
    r = client.post(url, json=again)
    assert r.status_code == 409 and "Nothing to change" in r.json()["detail"]


def test_risky_changes_need_confirmation(client):
    login(client)
    uid = ready(client)
    url = f"/devices/{uid}/port-config"
    client.post(url + "/read", json={"port": "Eth1/6"})
    trunk = [x for x in NX_ALL if "mode" not in x] + [
        "switchport mode trunk",
        "switchport trunk allowed vlan 10,20",
    ]
    trunk.remove("switchport trunk allowed vlan 1-4094")
    switch = Cli("nxos", "Ethernet1/6", trunk)
    run_poll(uid, switch.nxapi)
    revision = client.get(url, params={"port": "Eth1/6"}).json()["job"]["id"]
    base = {"port": "Eth1/6", "revision": revision}

    def plan(**settings):
        r = client.post(url, json=dict(base, settings=settings))
        assert r.is_success, r.text
        return r.json()["plan"]

    # Adding a VLAN or a description to a trunk interrupts nothing.
    assert not plan(allowed_vlans="10,20,30")["needs_confirm"]
    assert not plan(description="To core")["needs_confirm"]
    for risky in (
        {"allowed_vlans": "10"},
        {"enabled": False},
        {"mode": "access"},
        {"native_vlan": 99},
    ):
        p = plan(**risky)
        assert p["needs_confirm"] and "cut off" in p["warnings"][0], risky
    p = plan(enabled=False)
    send = dict(base, settings={"enabled": False}, approve=p["digest"])
    r = client.post(url, json=send)
    assert r.status_code == 409 and "Confirm" in r.json()["detail"]
    assert client.post(url, json=dict(send, confirm=True)).is_success
    run_poll(uid, switch.nxapi)
    assert switch.sent == ["shutdown"]


def test_validation_and_roles(client):
    login(client)
    uid = ready(client)
    url = f"/devices/{uid}/port-config"
    client.post(url + "/read", json={"port": "Eth1/5"})
    member = [*NX_ALL, "channel-group 7 mode active"]
    run_poll(uid, Cli("nxos", "Ethernet1/5", member).nxapi)
    view = client.get(url, params={"port": "Eth1/5"}).json()
    assert view["editable"] == ["description", "enabled"]
    base = {"port": "Eth1/5", "revision": view["job"]["id"]}

    def send(**settings):
        return client.post(url, json=dict(base, settings=settings))

    r = send(access_vlan=30)
    assert r.status_code == 422 and "port-channel" in r.json()["detail"]
    assert send(description="bad ; reload").status_code == 422
    assert send(voice_vlan=20).status_code == 422  # Not offered on NX-OS.
    assert send(unknown=1).status_code == 422
    assert send(access_vlan=5000).status_code == 422
    assert send(description="ok").is_success

    login(client, "viewer")
    assert client.post(url + "/read", json={"port": "Eth1/5"}).status_code == 403
    assert send(description="ok").status_code == 403
    view = client.get(url, params={"port": "Eth1/5"}).json()
    assert "Administrator" in view["blocked"]


def test_failures_are_plain_sentences(client, monkeypatch):
    login(client)
    uid = ready(client)
    url = f"/devices/{uid}/port-config"

    def read():
        assert client.post(url + "/read", json={"port": "Eth1/5"}).is_success

    def latest():
        return client.get(url, params={"port": "Eth1/5"}).json()["job"]

    # The switch cannot be reached.
    read()

    def down(request):
        raise httpx.ConnectError("down")

    run_poll(uid, down)
    assert latest()["message"] == port_config.MESSAGES["unreachable"]

    # A job the fast path did not take (an old connector) rides on the next poll,
    # which gets a longer lease. A fresh job is left for the fast path.
    read()
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET due=0,until_at=0,lease=NULL WHERE id=:i", i=uid)
    d = poll.claim()
    assert d["port"] is None
    poll.record(d, {"status": "online", "release": "10.3(4a)", "ports": PORTS})
    assert latest()["state"] == "queued"
    ride(uid)
    d = poll.claim()
    assert d["port"]["kind"] == "read" and d["port"]["release"] == "10.3(4a)"
    with db.engine.begin() as c:
        lease = db.run(c, "SELECT until_at FROM devices WHERE id=:i", i=uid).scalar()
    assert lease - db.now() > 100
    poll.record(d, {"status": "error", "reason": "Timeout"})
    assert latest()["state"] == "failed"
    assert latest()["message"] == port_config.MESSAGES["unreachable"]

    # Refused by the switch: the sentence names the access the login needs.
    read()
    switch = Cli("nxos", "Ethernet1/5", NX_ALL, deny=True)
    run_poll(uid, switch.nxapi)
    revision = latest()["id"]
    change = {"port": "Eth1/5", "revision": revision, "settings": {"access_vlan": 30}}
    digest = client.post(url, json=change).json()["plan"]["digest"]
    assert client.post(url, json=dict(change, approve=digest)).is_success
    run_poll(uid, switch.nxapi)
    assert latest()["code"] == "refused" and "network-admin" in latest()["message"]
    assert latest()["config"]["access_vlan"] == 10

    # Turned off after it was queued: never sent.
    read()
    switch = Cli("nxos", "Ethernet1/5", NX_ALL)
    run_poll(uid, switch.nxapi)
    change["revision"] = latest()["id"]
    digest = client.post(url, json=change).json()["plan"]["digest"]
    assert client.post(url, json=dict(change, approve=digest)).is_success
    client.post("/settings/device-writes", json={"enabled": False, "name": "ports"})
    run_poll(uid, switch.nxapi)
    assert switch.sent == [] and latest()["code"] == "off"
    client.post("/settings/device-writes", json={"enabled": True, "name": "ports"})

    # A request no poll picks up expires. A stale read cannot be applied.
    read()
    with db.engine.begin() as c:
        db.run(
            c,
            "UPDATE port_jobs SET requested=requested-:e WHERE state='queued'",
            e=port_config.EXPIRY + 1,
        )
        assert port_config.claim(c, uid, "nxos") is None
    assert latest()["code"] == "expired"
    read()
    run_poll(uid, switch.nxapi)
    change["revision"] = latest()["id"]
    with db.engine.begin() as c:
        db.run(c, "UPDATE port_jobs SET finished=finished-:e", e=port_config.FRESH + 1)
    r = client.post(url, json=change)
    assert r.status_code == 409 and "out of date" in r.json()["detail"]


def test_save_after_a_confirmed_change(client, monkeypatch):
    login(client)
    uid = ready(client)
    url = f"/devices/{uid}/port-config"
    assert client.get(url, params={"port": "Eth1/5"}).json()["can_save"] is False
    client.post("/settings/device-writes", json={"enabled": True})
    assert client.get(url, params={"port": "Eth1/5"}).json()["can_save"] is True
    saves = []

    async def save(platform, address, account, transport=None):
        saves.append(platform)
        return "saved"

    monkeypatch.setattr(drivers, "save_startup", save)
    client.post(url + "/read", json={"port": "Eth1/5"})
    switch = Cli("nxos", "Ethernet1/5", NX_ALL, ignore=("vlan 31",))
    run_poll(uid, switch.nxapi)
    revision = client.get(url, params={"port": "Eth1/5"}).json()["job"]["id"]
    for vlan, code, count in ((31, "rejected", 0), (30, "applied", 1)):
        change = {
            "port": "Eth1/5",
            "revision": revision,
            "settings": {"access_vlan": vlan},
            "save": True,
        }
        plan = client.post(url, json=change).json()["plan"]
        assert plan["save"] is True
        assert client.post(url, json=dict(change, approve=plan["digest"])).is_success
        run_poll(uid, switch.nxapi)
        job_ = client.get(url, params={"port": "Eth1/5"}).json()["job"]
        # Only a change that was read back is saved.
        assert job_["code"] == code and len(saves) == count
        revision = job_["id"]
    assert job_["message"].endswith(port_config.SAVED["saved"])


def test_unsupported_platforms_say_so(client):
    login(client)
    uid = ready(client, "snmp", [{"port": "ge-0/0/1", "vlan": "10"}])
    url = f"/devices/{uid}/port-config"
    view = client.get(url, params={"port": "ge-0/0/1"}).json()
    assert not view["supported"] and "SNMP" in view["detail"]
    r = client.post(url + "/read", json={"port": "ge-0/0/1"})
    assert r.status_code == 409 and "Remote console" in r.json()["detail"]


def test_connector_site(client):
    import connectors
    from test_connectors import EMPTY, prepare

    pairing = prepare(client)
    identity = connectors.authenticate("cert1", pairing["code"])
    with db.engine.begin() as c:
        uid = db.run(c, "SELECT id FROM devices WHERE address=:a", a=ADDRESS).scalar()
        db.run(
            c,
            "UPDATE devices SET platform='nxos',latest=:l WHERE id=:i",
            i=uid,
            l=json.dumps({"release": "10.3(4a)", "ports": [{"port": "Eth1/5"}]}),
        )
    url = f"/devices/{uid}/port-config"

    def latest():
        return client.get(url, params={"port": "Eth1/5"}).json()["job"]

    def exchange(outcome, old=False):
        if old:
            # A connector from before port jobs: no "port" slot, so the job waits
            # and then rides on a poll.
            ride(uid)
            with db.engine.begin() as c:
                db.run(c, "UPDATE devices SET remote_owner=NULL WHERE id=:i", i=uid)
            job_ = site_exchange(identity, EMPTY)["poll"]
            report = {"poll": {"id": job_["id"], "result": outcome}, "check": None}
            site_exchange(identity, report)
            return job_["port"]
        job_ = site_exchange(identity, dict(EMPTY, port=None))["port"]
        report = {"id": job_["id"], "result": outcome}
        assert "port" not in site_exchange(identity, dict(EMPTY, port=report))
        return job_

    config = drivers.port_defaults("nxos")
    assert client.post(url + "/read", json={"port": "Eth1/5"}).is_success
    # The job is not handed to a connector that is still busy with one.
    assert "port" not in site_exchange(identity, dict(EMPTY, port="busy"))
    sent = exchange({"code": "read", "config": config})
    assert sent["address"] == ADDRESS and sent["username"] == "monitor"
    assert sent["port"]["kind"] == "read" and sent["port"]["port"] == "Eth1/5"
    assert latest()["code"] == "read" and latest()["config"] == config

    # A connector's reply is data: unknown codes and extra text are dropped.
    for bad in (
        {"code": "read", "config": dict(config, description="x" * 500)},
        {"code": "read", "config": dict(config, raw="show run output")},
        {"code": "Traceback (most recent call last)", "config": None},
        {"code": "read", "config": None, "note": "<script>"},
        "applied",
    ):
        assert client.post(url + "/read", json={"port": "Eth1/5"}).is_success
        exchange(bad)
        assert latest()["state"] == "failed", bad
        assert latest()["message"] == port_config.MESSAGES["unreadable"]
        assert latest()["config"] is None

    # A result for a job of another site, or one already answered, changes nothing.
    assert client.post(url + "/read", json={"port": "Eth1/5"}).is_success
    job_ = site_exchange(identity, dict(EMPTY, port=None))["port"]
    other = dict(identity)
    report = {"id": "0" * 24, "result": {"code": "read", "config": config}}
    site_exchange(other, dict(EMPTY, port=report))
    assert latest()["state"] == "sending"
    report["id"] = job_["id"]
    site_exchange(identity, dict(EMPTY, port=report))
    site_exchange(identity, dict(EMPTY, port=dict(report, result={"code": "refused"})))
    assert latest()["code"] == "read"

    # Older connectors: the poll carries the job, and one that ignores it says so.
    assert client.post(url + "/read", json={"port": "Eth1/5"}).is_success
    assert "port" not in site_exchange(identity, EMPTY)
    carried = exchange(
        {"status": "online", "_port": {"code": "read", "config": config}}, old=True
    )
    assert carried["kind"] == "read" and latest()["code"] == "read"
    assert client.post(url + "/read", json={"port": "Eth1/5"}).is_success
    exchange({"status": "online"}, old=True)
    assert latest()["message"] == port_config.OLD_CONNECTOR

    # A poll that runs beside a change says nothing about it.
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET due=0,remote_owner=NULL WHERE id=:i", i=uid)
    polled = site_exchange(identity, EMPTY)["poll"]
    assert not polled["port"]
    assert client.post(url + "/read", json={"port": "Eth1/5"}).is_success
    job_ = site_exchange(identity, dict(EMPTY, port=None))["port"]
    report = {"id": polled["id"], "result": {"status": "online"}}
    site_exchange(identity, dict(EMPTY, poll=report))
    assert latest()["state"] == "sending"
    report = {"id": job_["id"], "result": {"code": "read", "config": config}}
    site_exchange(identity, dict(EMPTY, port=report))
    assert latest()["code"] == "read"


def test_connector_runs_the_job_before_the_poll(monkeypatch):

    order = []

    async def observe(*args, **kwargs):
        order.append("poll")
        return {"status": "online"}

    async def port_run(platform, address, account, job_):
        order.append(("port", platform, address, account, job_["port"]))
        return {"code": "read", "config": None}

    monkeypatch.setattr(site_jobs, "observe", observe)
    monkeypatch.setattr(site_jobs, "port_run", port_run)
    job_ = {
        "platform": "nxos",
        "address": ADDRESS,
        "username": "u",
        "password": "p",
        "routing": False,
        "backup": False,
    }
    assert "_port" not in asyncio.run(site_jobs.execute("poll", job_))
    order.clear()
    port = {"kind": "read", "port": "Eth1/5"}
    result = asyncio.run(site_jobs.execute("poll", dict(job_, port=port)))
    assert result["_port"] == {"code": "read", "config": None}
    assert order == [("port", "nxos", ADDRESS, ["u", "p"], "Eth1/5"), "poll"]
    assert site_jobs.limit("poll", dict(job_, port=port)) == site_jobs.LONG_POLL
    assert site_jobs.limit("poll", job_) == site_jobs.LIMITS["poll"]


def test_registry_matches_drivers():
    import platforms

    offered = set(platforms.with_capability(platforms.PORT_CONFIG))
    assert offered == set(drivers.PORT_FEATURES)
    assert set(port_config.HINTS) == offered | set(drivers.WIFI_PLATFORMS)
    for platform in platforms.REGISTRY:
        ok, why = port_config.support(platform)
        assert ok == (platform in offered) and (ok or why), platform


def test_connector_port_job_runs_alone(monkeypatch):

    async def port_run(platform, address, account, job_):
        return {"code": "read", "config": None, "seen": [platform, address, account]}

    monkeypatch.setattr(site_jobs, "port_run", port_run)
    job_ = {
        "id": "j1",
        "platform": "nxos",
        "address": ADDRESS,
        "username": "u",
        "password": "p",
        "port": {"kind": "read", "port": "Eth1/5"},
    }
    out = asyncio.run(site_jobs.perform("port", job_))
    assert out["id"] == "j1" and out["result"]["seen"] == ["nxos", ADDRESS, ["u", "p"]]
    assert site_jobs.LIMITS["port"] > drivers.PORT_TIMEOUT


def test_inventory_shows_a_confirmed_change_at_once(client):
    login(client)
    uid = ready(client)
    url = f"/devices/{uid}/port-config"
    client.post(url + "/read", json={"port": "Eth1/5"})
    switch = Cli("nxos", "Ethernet1/5", NX_ALL)
    run_poll(uid, switch.nxapi)
    change = {
        "port": "Eth1/5",
        "revision": client.get(url, params={"port": "Eth1/5"}).json()["job"]["id"],
        "settings": {"access_vlan": 30, "description": "Printer", "enabled": False},
    }
    digest = client.post(url, json=change).json()["plan"]["digest"]
    assert client.post(url, json=dict(change, approve=digest)).is_success

    def port():
        devices = client.get("/inventory").json()["devices"]
        (d,) = [d for d in devices if d["id"] == uid]
        return d, next(p for p in d["latest"]["ports"] if p["port"] == "Eth1/5")

    assert port()[1]["vlan"] == "10"
    run_poll(uid, switch.nxapi)
    # No poll has run since: the inventory already shows the change, and one is due.
    d, p = port()
    assert (p["vlan"], p["description"], p["state"]) == ("30", "Printer", "disabled")
    assert d["due"] == 0
    assert [x["port"] for x in d["latest"]["ports"]] == [x["port"] for x in PORTS]


def test_a_poll_in_flight_does_not_undo_the_inventory(client):
    login(client)
    uid = ready(client)
    url = f"/devices/{uid}/port-config"
    client.post(url + "/read", json={"port": "Eth1/5"})
    switch = Cli("nxos", "Ethernet1/5", NX_ALL)
    run_poll(uid, switch.nxapi)
    change = {
        "port": "Eth1/5",
        "revision": client.get(url, params={"port": "Eth1/5"}).json()["job"]["id"],
        "settings": {"access_vlan": 30, "description": "Printer"},
    }
    digest = client.post(url, json=change).json()["plan"]["digest"]
    # A poll claims the switch and reads it, then the change lands, then the poll is stored.
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET due=0,until_at=0,lease=NULL WHERE id=:i", i=uid)
    d = poll.claim()
    assert client.post(url, json=dict(change, approve=digest)).is_success
    run_poll(uid, switch.nxapi)
    poll.record(d, {"status": "online", "ports": [dict(p) for p in PORTS]})

    def port():
        devices = client.get("/inventory").json()["devices"]
        (d,) = [d for d in devices if d["id"] == uid]
        return next(p for p in d["latest"]["ports"] if p["port"] == "Eth1/5")

    assert (port()["vlan"], port()["description"]) == ("30", "Printer")
    # Once the change is old, the switch's own report is what shows.
    with db.engine.begin() as c:
        db.run(c, "UPDATE port_jobs SET finished=finished-:s", s=port_config.RECENT + 1)
        db.run(c, "UPDATE devices SET due=0,until_at=0,lease=NULL WHERE id=:i", i=uid)
    poll.record(poll.claim(), {"status": "online", "ports": [dict(p) for p in PORTS]})
    assert port()["vlan"] == "10"
