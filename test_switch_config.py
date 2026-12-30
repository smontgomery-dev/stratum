"""Configure one switch from the console. Simulated switches only."""

import asyncio
import copy
import json
import re

import asyncssh
import httpx
import pytest

import db
import drivers
import poll
import port_config
from test_app import login
from test_approvals import answer, requests, team  # noqa: F401
from test_port_config import ACCOUNT, ADDRESS, fast  # noqa: F401
from test_workflows import enroll

# The others are in test_switch_vendors.py.
ALL = tuple(
    p
    for p, topics in drivers.SWITCH_TOPICS.items()
    if p not in drivers.SWITCH_GAPS and "vlans" in topics
)
KEY = asyncssh.generate_private_key("ssh-ed25519")
HOST_KEY = drivers.ssh_key_line(KEY.export_public_key("openssh").decode())
PORTS = {
    "ios": "GigabitEthernet1/0/{}",
    "nxos": "Ethernet1/{}",
    "eos": "Ethernet{}",
    "aoscx": "1/1/{}",
}


def syntax(platform):
    return "ios" if platform == "iosxe" else platform


def port(platform, number):
    return PORTS[syntax(platform)].format(number)


class Switch:
    """Runs configuration lines the way each platform documents them, and prints its
    configuration back. The undo a switch holds runs with fire()."""

    def __init__(self, platform, refuse="", ignore=""):
        self.platform, self.syntax = platform, syntax(platform)
        self.refuse, self.ignore = refuse, ignore
        self.sent: list[str] = []
        self.text: list[str] = []
        self.vlans = {1: "default", 10: "OFFICE"}
        self.vrfs = {"GUEST": []}
        self.routes: list[str] = []
        self.stp = {"mode": "mstp" if platform == "eos" else "rapid-pvst"}
        self.each: dict[int, int] = {}
        self.acls: dict[str, dict[int, str]] = {}
        self.routing = False
        cx = platform == "aoscx"
        nx = platform == "nxos"
        self.ifaces: dict[str, list[str]] = {}
        for n in range(1, 9):
            self.ifaces[port(platform, n)] = (
                ["no shutdown", "no routing", "vlan access 1"]
                if cx
                else ['description "old"']
                if n == 8
                else []
            )
        address = "10.0.10.1 255.255.255.0" if self.syntax == "ios" else "10.0.10.1/24"
        self.ifaces[self.name("vlan", 10)] = [
            *(["no shutdown"] if nx else []),
            "description Office",
            f"ip address {address}",
        ]
        self.mirrors: dict[str, list[str]] = {}
        self.where = None
        self.undo: list[str] = []  # What the switch holds, by itself.
        self.saved = None
        self.scheduler = False
        self.job = self.schedule = ""
        self.no_undo = self.deny = self.cut = self.dead = False
        self.session: list[str] = []
        self.out, self.prompt = "\r\nsw1#", ""
        self.stdin = self.stdout = self

    def name(self, kind, number):
        return drivers.switch_name(self.syntax, kind, number)

    # ------------------------------------------------ what it prints
    def config(self):
        out = ["!Command: show running-config", "hostname sw1"]
        if self.syntax != "ios":
            for n, name in self.vlans.items():
                out += [f"vlan {n}", *([f"   name {name}"] if name else [])]
        word = {"nxos": "vrf context", "eos": "vrf instance", "aoscx": "vrf"}
        for vrf, lines in self.vrfs.items():
            out += [f"{word.get(self.syntax, 'vrf definition')} {vrf}"]
            out += ["  " + x for x in lines]
        if self.routing:
            out.append("ip routing")
        out += self.routes
        if self.syntax != "aoscx":
            out += [f"spanning-tree {k} {v}" for k, v in self.stp.items()]
            word = "vlan-id" if self.syntax == "eos" else "vlan"
            out += [
                f"spanning-tree {word} {v} priority {p}" for v, p in self.each.items()
            ]
        for name, rules in self.acls.items():
            if self.syntax == "ios":
                out.append(f"ip access-list extended {name}")
            else:
                out.append(f"ip access-list {name}")
                out += [f"  {n} {x}" for n, x in sorted(rules.items())]
        for name, lines in self.ifaces.items():
            out += [f"interface {name}", *("   " + x for x in lines), "!"]
        for name, lines in self.mirrors.items():
            head = f"{'mirror' if self.syntax == 'aoscx' else 'monitor'} session {name}"
            if self.syntax in ("nxos", "aoscx"):
                out += [head, *("  " + x for x in lines)]
            else:
                out += [f"{head} {x}" for x in lines]
        return "\n".join(out + self.text)

    def show(self, line):
        if line == "show running-config":
            return self.config()
        if line == "show vlan brief":
            rows = [
                f"{n:<5}{v or f'VLAN{n:04d}':<33}active" for n, v in self.vlans.items()
            ]
            return "\n".join(["VLAN Name   Status    Ports", "---- ----", *rows])
        if line == "show ip access-lists":
            out = ["Extended IP access list implicit_deny", "    10 deny ip any any"]
            for name, rules in self.acls.items():
                out.append(f"Extended IP access list {name}")
                out += [f"    {n} {x} (12 matches)" for n, x in sorted(rules.items())]
            return "\n".join(out)
        if line.startswith("show event manager"):
            if not self.undo:
                return ""
            return "\n".join(
                ["1  applet  user  timer countdown  Off  STRATUM-UNDO", *self.undo]
            )
        if line == "show clock":
            return "10:20:30.123 UTC Thu Dec 24 2026"
        if line.startswith("show feature"):
            return f"scheduler   1   {'enabled' if self.scheduler else 'disabled'}"
        assert line == "show scheduler config", line
        out = []
        if self.job:
            out += [f"Job Name: {self.job}", *("  " + x for x in self.undo)]
        if self.schedule:
            out += [f"Schedule Name : {self.schedule}"]
        return "\n".join(out)

    # ------------------------------------------------ what it takes
    def line(self, line):
        """One configuration line. False when the switch refuses it."""
        self.sent.append(line)
        if self.refuse and re.search(self.refuse, line):
            return False
        if self.ignore and re.search(self.ignore, line):
            return True
        off = line.startswith("no ")
        rest = line[3:] if off else line
        words = rest.split()
        ios = self.syntax == "ios"
        if line == "exit":
            self.where = None
        elif words[0] == "feature":
            pass
        elif words[0] == "vlan" and words[1].isdecimal():
            self.where = None
            if off:
                self.vlans.pop(int(words[1]), None)
            else:
                self.vlans.setdefault(int(words[1]), "")
                self.where = ("vlan", int(words[1]))
        elif words[:2] == ["default", "interface"]:
            self.ifaces[rest[18:]] = []
        elif words[0] == "interface":
            name = rest[10:]
            if off:
                self.ifaces.pop(name, None)
                self.where = None
            else:
                self.create(name)
                self.where = ("interface", name)
        elif rest == "ip routing":
            self.routing = not off
        elif words[:2] == ["ip", "route"]:
            self.route(off, line, rest)
        elif words[:2] == ["vrf", "context"]:
            self.where = ("vrf", words[2])
        elif words[0] == "spanning-tree":
            self.where = None
            if words[1] == "mode":
                self.stp["mode"] = words[2]
            elif words[1] == "mst":
                self.stp["mst"] = f"0 priority {words[-1]}"
                if off:
                    del self.stp["mst"]
            else:
                assert words[1] == ("vlan-id" if self.syntax == "eos" else "vlan")
                for v in drivers.vlan_members(words[2]):
                    self.each.pop(v, None)
                    if not off:
                        self.each[v] = int(words[-1])
        elif words[:2] == ["ip", "access-list"]:
            assert (words[2] == "extended") is ios
            if off:
                self.acls.pop(words[-1])
            else:
                self.acls.setdefault(words[-1], {})
                self.where = ("acl", words[-1])
        elif words[0] in ("monitor", "mirror"):
            assert words[1] == "session"
            self.where = None
            if off:
                return self.mirrors.pop(words[2], None) is not None
            held = self.mirrors.setdefault(words[2], [])
            if self.syntax in ("nxos", "aoscx"):
                assert len(words) == 3, line
                self.where = ("mirror", words[2])
            else:
                held.append(" ".join(words[3:]))
        elif self.where and self.where[0] == "mirror":
            to = re.fullmatch("destination interface (.+)", line)
            if to and self.syntax == "nxos":
                # The port has to be told first (Configuring SPAN).
                assert "switchport monitor" in self.ifaces[to[1]]
            self.mirrors[self.where[1]].append(line)
        elif self.where and self.where[0] == "vlan":
            assert words[0] == "name", line
            self.vlans[self.where[1]] = "" if off else words[1]
        elif self.where and self.where[0] == "acl":
            rules = self.acls[self.where[1]]
            if off:
                if int(words[0]) not in rules:
                    return False
                del rules[int(words[0])]
            else:
                text = rest.partition(" ")[2]
                if text not in rules.values():  # IOS drops a rule that repeats another.
                    if int(words[0]) in rules:
                        return False
                    rules[int(words[0])] = text
                assert self.cuts() or len(rules) < 80
        else:
            assert self.where and self.where[0] == "interface", line
            return self.setting(self.where[1], off, rest, words)
        return True

    def create(self, name):
        if name in self.ifaces:
            return
        kind = drivers.switch_kind(self.syntax, name)
        assert kind in ("vlan", "loopback", "lag"), name
        self.ifaces[name] = []
        if kind == "vlan" and self.syntax == "ios":
            self.ifaces[name] = ["no ip address"]

    def route(self, off, line, rest):
        held = self.routes
        if self.where and self.where[0] == "vrf":
            held = self.vrfs[self.where[1]]
        # Without the settings that do not name a route.
        size = 5 if self.syntax == "ios" else 4
        size += 2 if " vrf " in rest[:14] else 0
        key = rest.split()[:size]
        if self.syntax == "aoscx":
            key += rest.partition(" vrf ")[2:]
            same = lambda x: x.split()[:size] + list(x.partition(" vrf ")[2:]) == key
        else:
            same = lambda x: x.split()[:size] == key
        if self.syntax != "eos" or off:
            held[:] = [x for x in held if not same(x)]
        if not off:
            held.append(rest)

    def setting(self, name, off, rest, words):
        lines = self.ifaces[name]
        drop = lambda *start: lines.__setitem__(
            slice(None), [x for x in lines if not x.startswith(start)]
        )
        three = (3 if self.syntax == "nxos" else 2) if "relay" in rest else 2
        if rest in ("shutdown", "switchport", "routing"):
            both = [x for x in lines if x not in (rest, "no " + rest)]
            lines[:] = [*both, "no " + rest if off else rest]
            if self.syntax != "aoscx" and rest == "switchport":
                drop(*(("switchport", "channel-group") if off else ("ip ", "vrf")))
                if not off:
                    drop("switchport")
                    lines[:] = [x for x in lines if x != "no switchport"]
            if rest == "routing" and off:
                drop("ip ", "vrf")
                lines.append("vlan access 1")
            elif rest == "routing":
                drop("vlan ")
                lines.remove("routing")
        elif words[0] == "vrf":
            drop("vrf ", "ip address", "ip dhcp", "ip helper", "ip access-group")
            if not off:
                lines.append(rest)
        elif rest.startswith("ip address"):
            if off:
                drop("ip address")
            elif rest.endswith("secondary"):
                lines.append(rest)
            else:
                lines[:] = [
                    x
                    for x in lines
                    if not x.startswith("ip address") or x.endswith("secondary")
                ] + [rest]
        elif "helper" in rest or "relay" in rest:
            assert three
            if off:
                lines.remove(rest)
            elif rest not in lines:
                lines.append(rest)
        elif rest.startswith("ip access-group"):
            lines[:] = [
                x
                for x in lines
                if not (x.startswith("ip access-group") and x.endswith(words[-1]))
            ]
            if not off:
                lines.append(rest)
        elif words[0] in ("channel-group", "lag"):
            drop("channel-group", "lag ")
            if not off:
                if words[0] == "lag":
                    drop("vlan ")
                self.create(self.name("lag", int(words[1])))
                lines.append(rest.replace(" force", ""))
            elif self.syntax == "aoscx":
                lines.append("vlan access 1")
        elif rest.startswith("switchport trunk allowed vlan add "):
            at = next(i for i, x in enumerate(lines) if " allowed vlan " in x)
            lines[at] += "," + words[-1]
        else:
            words.append("")
            size = {
                "description": 1,
                "lacp": 2,
                "vlan": 2 if words[1] == "access" else 3,
            }.get(words[0], 3 if words[1] in ("access", "trunk") else 2)
            if words[0] == "vlan":
                drop("vlan access")
            drop(" ".join(words[:size]).strip())
            if not off:
                lines.append(rest)
        return True

    # ------------------------------------------------ losing the switch, and its undo
    def cuts(self):
        """The change took away the address Stratum uses."""
        self.dead = self.dead or bool(self.cut and self.cut(self))
        return True

    def fire(self):
        """The time is up: the switch puts the old settings back."""
        self.cut = None
        self.dead = False
        if self.saved is not None:
            self.back()
        lines = [
            re.sub(r'^action \d+ cli command "(.*)"$', r"\1", x) for x in self.undo
        ]
        for line in lines:
            if line == "end":
                break
            if line not in ("enable", "configure terminal") and "applet" not in line:
                self.line(line)
        self.undo = []
        self.job = self.schedule = ""

    def keep(self):
        self.saved = copy.deepcopy({k: v for k, v in vars(self).items() if k in KEPT})

    def back(self):
        vars(self).update(self.saved)
        self.saved = None

    # ------------------------------------------------ transports
    def __call__(self, request):
        if self.dead:
            raise httpx.ConnectError("down")
        if request.url.path.endswith(("/login", "/logout")):
            return httpx.Response(200)
        out = getattr(self, self.platform)(request)
        self.cuts()
        return out

    def nxos(self, request):
        body = json.loads(request.content)["ins_api"]
        if body["type"] == "cli_show_ascii":
            out = {"code": "200", "msg": "Success", "body": self.show(body["input"])}
        elif self.deny:
            out = {"code": "401", "msg": "Permission denied"}
        else:
            lines, out = body["input"].split(" ; "), []
            if any("scheduler" in x for x in lines[:2]):
                out = {"code": "400" if self.no_undo else "200", "msg": "", "body": ""}
                self.schedules(lines)
                lines = []
            for line in lines:
                ok = self.line(line)
                out.append({"code": "200" if ok else "400", "msg": "", "body": ""})
                if not ok:
                    break
            self.where = None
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

    def eos(self, request):
        _, first, *lines = json.loads(request.content)["params"]["cmds"]
        result: dict = {"result": [{}, {}]}
        if first.startswith("show "):
            result = {"result": [{}, {"output": self.show(first)}]}
        elif self.deny:
            result = {"error": {"message": "permission denied"}}
        elif lines:
            if any(self.refuse and re.search(self.refuse, x) for x in lines):
                result = {"error": {"message": "invalid command"}}
            self.session = lines
        elif "commit timer" in first:
            self.keep()
            for line in self.session:
                assert self.line(line)
            self.where = None
        elif first.endswith(" commit"):
            self.saved = None
        elif first.endswith(" abort") and self.saved is not None:
            self.back()
        return httpx.Response(200, json=result)

    def aoscx(self, request):
        assert request.url.path.endswith("/configs/autocheckpoint")
        if request.method == "POST":
            if self.no_undo:
                return httpx.Response(400)
            self.keep()
        else:
            self.saved = None
        return httpx.Response(200)

    # ------------------------------------------------ a shell over SSH
    def write(self, text):
        line, reply = text.strip(), ""
        if line.startswith("show "):
            reply = self.show(line).replace("\n", "\r\n") + "\r\n"
        elif line == "configure terminal":
            self.prompt, self.applet = "(config)", False
        elif line == "end":
            self.prompt = ""
        elif line == "no event manager applet STRATUM-UNDO":
            self.undo = []
        elif line.startswith("event manager applet"):
            if self.no_undo:
                reply = "% Invalid input detected at '^' marker.\r\n"
            self.applet = True
        elif line.startswith(("terminal ", "event timer")) or line == "no page":
            assert (line == "no page") is (self.platform == "aoscx")
        elif line.startswith("action "):
            self.undo.append(line)
        elif self.deny:
            reply = "Command authorization failed.\r\n"
        elif not self.line(line):
            reply = "% Invalid input detected at '^' marker.\r\n"
        if self.platform == "aoscx":
            line += "\x1b[K"
        self.out += f"{line}\r\n{reply}sw1{self.prompt}#"
        if self.prompt == "" or line == "end":
            self.cuts()

    async def read(self, _):
        if self.dead:
            return ""
        out, self.out = self.out, ""
        return out

    async def __aenter__(self):
        if self.dead:
            raise ConnectionError
        self.out, self.prompt, self.where = "\r\nsw1#", "", None
        return self

    async def __aexit__(self, *_):
        return False

    def create_process(self, **_):
        return self

    def state(self):
        return copy.deepcopy({k: v for k, v in vars(self).items() if k in KEPT})


KEPT = (
    "vlans",
    "vrfs",
    "routes",
    "stp",
    "each",
    "acls",
    "routing",
    "ifaces",
    "mirrors",
)


@pytest.fixture
def job(monkeypatch):
    monkeypatch.setattr(drivers, "UNDO_SETTLE", 0)

    def send(switch, topic=None, before=None, after=None, undo="must", **more):
        monkeypatch.setattr(drivers, "ssh_connect", lambda *a, **k: switch)
        task = {"op": "read", "kind": "switch"}
        if topic:
            task.update(op="apply", topic=topic, before=before, after=after, undo=undo)
        return asyncio.run(
            drivers.port_job(
                switch.platform,
                ADDRESS,
                ACCOUNT,
                {"port": drivers.SWITCH, "host_key": HOST_KEY, **task, **more},
                httpx.MockTransport(switch),
            )
        )

    return send


def iface(name, kind="vlan", **values):
    base = drivers._switch_iface("ios", name, kind, [])
    return {**base, **values}


def route(**values):
    return {
        "vrf": "",
        "prefix": "0.0.0.0/0",
        "next_hop": "10.0.10.254",
        "name": "",
        "distance": None,
        "locked": False,
        **values,
    }


def rule(seq, action="permit", protocol="ip", source="any", destination="any", **more):
    return {
        "seq": seq,
        "action": action,
        "protocol": protocol,
        "source": source,
        "destination": destination,
        "port": "",
        "established": False,
        "log": False,
        **more,
    }


def acl(name, *rules):
    return {"name": name, "rules": list(rules), "count": len(rules)}


def lag(platform, *numbers, number=5, **values):
    return {
        "id": number,
        "description": "",
        "lacp": "active",
        "members": [port(platform, n) for n in numbers],
        "mode": "trunk",
        "access_vlan": 1,
        "native_vlan": 1,
        "allowed_vlans": "10,20",
        **values,
    }


def steps(platform):
    """(topic, before, after) for everything the console offers on a platform."""
    svi = drivers.switch_name(platform, "vlan", 20)
    loop = drivers.switch_name(platform, "loopback", 3)
    wired = port(platform, 3)
    lists = platform != "aoscx"
    one = iface(svi, address="10.0.20.1/24", relays=["10.0.10.5"], description="Guests")
    two = {**one, "vrf": "GUEST", "relays": ["10.0.10.6", "10.0.10.7"]}
    three = {**two, "address": "10.0.21.1/24", "relays": [], "enabled": False}
    yield "vlans", {}, {"id": 20, "name": "GUESTS"}
    yield "vlans", {"id": 20, "name": "GUESTS"}, {"id": 20, "name": ""}
    if lists:
        web = acl(
            "WEB",
            rule(10, protocol="tcp", destination="10.1.0.0/16", port="443"),
            rule(20, protocol="udp", source="10.9.9.9/32", port="5000-5010"),
            rule(30, protocol="tcp", established=True),
            rule(40, "deny", log=True),
        )
        new = acl("WEB", rule(10, protocol="icmp"), web["rules"][1], rule(30))
        yield "acls", {}, web
        yield "acls", web, new
        yield "acls", new, web
        two["acl_in"] = "WEB"
        three["acl_in"] = "WEB"
    yield "interfaces", {}, one
    yield "interfaces", one, two
    yield "interfaces", two, three
    yield "interfaces", three, {}
    if lists:
        yield "acls", web, {}
    looped = iface(loop, "loopback", address="10.255.0.1/32")
    yield "interfaces", {}, looped
    yield "interfaces", looped, {}
    up = iface(wired, "port", address="10.2.0.0/31", description="To core")
    yield "interfaces", {}, up
    yield "interfaces", up, {**up, "vrf": "GUEST"}
    yield "interfaces", {**up, "vrf": "GUEST"}, {}
    first = route(distance=20)
    again = route(distance=30, name="" if platform == "aoscx" else "Backup")
    moved = route(prefix="10.8.0.0/16", next_hop="10.0.10.9", vrf="GUEST")
    yield "routes", {}, first
    yield "routes", first, again
    yield "routes", again, moved
    yield "routes", moved, {}
    made = lag(platform, 1, 2)
    joined = lag(platform, 2, 4, description="To the core")
    yield "lags", {}, made
    yield "lags", made, joined
    yield "lags", joined, {}
    plain = lag(platform, 5, lacp="on", mode="access", access_vlan=10, number=6)
    plain["allowed_vlans"] = "all"
    yield "lags", {}, plain
    if platform != "aoscx":
        mode = drivers.STP_MODES[syntax(platform)]
        old = {"mode": "mstp" if platform == "eos" else "rapid-pvst"}
        old.update(priority=32768, vlans=[])
        other = next(m for m in mode if m in drivers.STP_WHOLE)
        whole = {"mode": other, "priority": 4096, "vlans": []}
        each = {
            "mode": "rapid-pvst",
            "priority": 32768,
            "vlans": [
                {"vlans": "1,10", "priority": 0},
                {"vlans": "20", "priority": 24576},
            ],
        }
        yield "stp", old, whole
        yield "stp", whole, each
        yield "stp", each, {**each, "vlans": each["vlans"][1:]}
    if "routing" in drivers.SWITCH_TOPICS[platform]:
        yield "routing", {"enabled": False}, {"enabled": True}
    yield "vlans", {"id": 20, "name": ""}, {}


@pytest.mark.parametrize("platform", ALL)
def test_every_change(platform, job):
    switch = Switch(platform)
    assert job(switch)["code"] == "read" and switch.sent == []
    for topic, before, after in steps(platform):
        was, count = switch.state(), len(switch.sent)
        # The undo the switch holds restores what was there, line for line.
        lost = copy.deepcopy(switch)
        lost.cut = lambda s, was=was: s.state() != was
        gone = job(lost, topic, before, after)
        assert gone["code"] == "undoing", (
            topic,
            before,
            after,
            gone,
            lost.sent[count:],
        )
        lost.fire()
        end = job(lost, topic, before, after, kind="check")
        key = drivers.switch_key(topic, before) or drivers.switch_key(topic, after)
        assert drivers.switch_item(end["settings"], topic, key) == before, (
            topic,
            lost.sent[count:],
        )
        done = job(switch, topic, before, after)
        assert done["code"] == "applied", (
            topic,
            before,
            after,
            done,
            switch.sent[count:],
        )
        assert done["undo"] == "armed" and not switch.undo and switch.saved is None
        # A review shows the lines that were sent.
        plan = drivers.switch_lines(platform, topic, before, after)
        own = "scheduler", "applet"
        sent = [x for x in switch.sent[count:] if not any(w in x for w in own)]
        assert sent == [x.strip() for x in plan]


@pytest.mark.parametrize("platform", ALL)
def test_a_refused_line_puts_everything_back(platform, job):
    wanted = {
        "vlans": "name",
        "interfaces": "ip address",
        "lags": r"^lag \d|^channel-group",
        "acls": "20 permit",
    }
    for topic, before, after in steps(platform):
        if before or topic not in wanted:
            continue
        switch = Switch(platform, refuse=wanted[topic])
        if topic == "interfaces" and after["acl_in"]:
            continue
        was = job(switch)["settings"]
        done = job(switch, topic, before, after)
        assert done["code"] == "rejected", (topic, done, switch.sent)
        assert done["settings"] == was, (topic, switch.sent)
        # Taken without a word, but not there afterwards.
        switch = Switch(platform, ignore=wanted[topic])
        done = job(switch, topic, before, after)
        assert done["code"] in ("reverted", "rejected"), (topic, done)
        assert done["settings"] == was, (topic, switch.sent)


@pytest.mark.parametrize("platform", ALL)
def test_changed_denied_and_no_undo(platform, job):
    office = drivers.switch_name(platform, "vlan", 10)
    now = iface(office, address="10.0.10.1/24", description="Office")
    then = {**now, "address": "10.0.10.2/24"}
    switch = Switch(platform)
    out = job(switch, "interfaces", {**now, "description": "Old"}, then)
    assert out["code"] == "changed" and switch.sent == []
    switch.deny = True
    assert job(switch, "interfaces", now, then)["code"] == "refused"
    assert switch.sent == []
    if platform == "eos":
        return
    switch = Switch(platform)
    switch.no_undo = True
    assert job(switch, "interfaces", now, then)["code"] == "no_undo"
    assert not any("ip address" in x for x in switch.sent)
    assert job(switch, "interfaces", now, then, undo="skip")["code"] == "applied"


def test_reading_a_configuration(job):
    switch = Switch("iosxe")
    switch.text = [
        "ip access-list standard 10",
        "ip access-list extended ODD",
        "ip default-gateway 10.0.10.254",
        "ip route 10.5.0.0 255.255.0.0 Vlan10 10.0.10.9",
        "ip route 10.6.0.0 255.255.0.0 10.0.10.9 track 5",
        "ip route static bfd Vlan10 10.0.10.9",
        "snmp-server community s3cret RO",
        "interface Vlan30",
        " vrf forwarding GUEST",
        " ip address 10.0.30.2 255.255.255.0",
        " ip address 10.0.31.2 255.255.255.0 secondary",
        " ip ospf message-digest-key 1 md5 7 s3cret",
        " standby 30 authentication s3cret",
        " shutdown",
        "interface GigabitEthernet0/0",
        " vrf forwarding Mgmt-vrf",
        " ip address 192.0.2.20 255.255.255.0",
        " negotiation auto",
        "interface Port-channel7",
        " switchport mode trunk",
        "interface TenGigabitEthernet1/1/1",
        " channel-group 7 mode active",
        "interface TenGigabitEthernet1/1/2",
        " channel-group 7 mode passive",
    ]
    switch.acls["ODD"] = {
        10: "permit tcp any host 10.1.1.1 eq www",
        20: "permit 89 any any",
    }
    out = job(switch)
    assert out["code"] == "read" and "s3cret" not in json.dumps(out)
    s = out["settings"]
    assert s["gateway"] is True and s["routing"] is False
    assert [(r["prefix"], r["locked"]) for r in s["routes"]] == [
        ("10.5.0.0/16", True),
        ("10.6.0.0/16", True),
    ]
    row = drivers.switch_item(s, "interfaces", "Vlan30")
    assert row["secondary"] == ["10.0.31.2/24"] and row["enabled"] is False
    assert row["other"] == ["ip ospf", "standby 30"]
    assert (
        drivers.switch_item(s, "interfaces", "GigabitEthernet0/0")["kind"]
        == "management"
    )
    assert s["lags"][0]["lacp"] == "mixed" and len(s["lags"][0]["members"]) == 2
    assert s["acls"] == [{"name": "ODD", "rules": None, "count": 2}]
    # Moving an interface keeps its second address.
    after = {**row, "vrf": ""}
    assert drivers.switch_lines("iosxe", "interfaces", row, after) == [
        "interface Vlan30",
        " no vrf forwarding",
        " ip address 10.0.30.2 255.255.255.0",
        " ip address 10.0.31.2 255.255.255.0 secondary",
    ]


def test_values_are_fixed():
    ok = lambda topic, after, before=None, p="iosxe": drivers.switch_valid(
        p, topic, before or {}, after
    )
    svi = iface("Vlan20", address="10.0.20.1/24")
    assert ok("interfaces", svi)
    for bad in (
        {"name": "Vlan20 ; reload"},
        {"name": "GigabitEthernet0/0", "kind": "management"},
        {"name": "Vlan20\nreload"},
        {"kind": "port"},
        {"address": "10.0.20.0/24"},
        {"address": "10.0.20.1"},
        {"address": "224.0.0.1/24"},
        {"description": "a\nb"},
        {"description": 'a"b'},
        {"vrf": "a b"},
        {"relays": ["10.0.0.1 x"]},
        {"relays": ["10.0.0.1"] * 2},
        {"acl_in": "a b"},
        {"enabled": 1},
        {"extra": 1},
    ):
        assert not ok("interfaces", {**svi, **bad}), bad
    assert ok("vlans", {"id": 20, "name": ""})
    for bad in (
        {"id": 1},
        {"id": 1002},
        {"id": True},
        {"name": "a b"},
        {"name": "a\n"},
    ):
        assert not ok("vlans", {"id": 20, "name": "", **bad}), bad
    assert ok("routes", route())
    for bad in (
        {"prefix": "10.0.0.1/8"},
        {"next_hop": "Null0"},
        {"name": "a b"},
        {"distance": 256},
        {"distance": "9"},
        {"locked": True},
        {"vrf": "x y"},
    ):
        assert not ok("routes", route(**bad)), bad
    assert not ok("routes", route(name="x"), p="aoscx")
    assert ok("lags", lag("iosxe", 1))
    for bad in (
        {"id": 0},
        {"id": 129},
        {"members": ["Vlan1"]},
        {"members": []},
        {"lacp": "auto"},
        {"mode": "routed"},
        {"allowed_vlans": "10 add 20"},
        {"native_vlan": 5000},
    ):
        assert not ok("lags", {**lag("iosxe", 1), **bad}), bad
    assert ok("acls", acl("WEB", rule(10)))
    for bad in (
        rule(1),
        rule(10, protocol="gre"),
        rule(10, source="10.0.0.1/24"),
        rule(10, port="80"),
        rule(10, protocol="tcp", port="80 any"),
        rule(10, protocol="tcp", port="90-80"),
        rule(10, protocol="udp", established=True),
    ):
        assert not ok("acls", acl("WEB", bad)), bad
    assert not ok("acls", acl("1 x", rule(10))) and not ok("acls", acl("WEB"))
    assert not ok("acls", acl("WEB", rule(20), rule(10)))
    stp = {"mode": "mst", "priority": 32768, "vlans": []}
    assert ok("stp", {**stp, "priority": 4096}, stp)
    assert not ok("stp", {**stp, "priority": 5000}, stp) and not ok("stp", stp)
    assert not ok("stp", {**stp, "mode": "none"}, stp)
    assert not ok("stp", stp, p="aoscx") and not ok("nothing", {})
    # A removal names the item and nothing else.
    assert drivers.switch_valid("iosxe", "interfaces", iface("Vlan20"), {})
    bad = iface("Vlan20 ; reload")
    assert not drivers.switch_valid("iosxe", "interfaces", bad, {})
    bad = iface("GigabitEthernet0/0", "management")
    assert not drivers.switch_valid("iosxe", "interfaces", bad, {})


def test_the_host_key_comes_first(job, monkeypatch):
    async def offer(address):
        return HOST_KEY

    switch = Switch("iosxe")
    monkeypatch.setattr(drivers, "ssh_offer", offer)
    monkeypatch.delenv("DEVICE_KNOWN_HOSTS", raising=False)
    out = job(switch, host_key=None)
    assert out["code"] == "ssh_key" and out["offer"] == HOST_KEY
    assert out["settings"] is None

    def other(*a, **k):
        raise asyncssh.HostKeyNotVerifiable("changed")

    assert drivers._port_failure(asyncssh.HostKeyNotVerifiable("x")) == "ssh_key"


# ---------------------------------------------------------------- from the console


def work(switch):
    return asyncio.run(poll.port_once(httpx.MockTransport(switch)))


@pytest.fixture
def shell(monkeypatch):
    monkeypatch.setattr(drivers, "UNDO_SETTLE", 0)

    def use(switch):
        monkeypatch.setattr(drivers, "ssh_connect", lambda *a, **k: switch)
        return switch

    return use


def opened(client, switch):
    """A switch whose configuration was read, as (url, send)."""
    uid = enroll(client, switch.platform)
    if switch.platform in ("iosxe", "ios", "aoscx"):
        with db.engine.begin() as c:
            db.run(c, "UPDATE devices SET ssh_key=:k", k=HOST_KEY)
    url = f"/devices/{uid}/switch-config"
    assert client.post(url + "/read").is_success and work(switch)
    assert client.get(url).json()["job"]["code"] == "read"

    def send(topic, values=None, key="", ok=True, **more):
        body = {"topic": topic, "key": key, "values": values or {}, **more}
        r = client.post(url, json=body)
        if not ok:
            assert r.status_code in (409, 422), r.text
            return r.json()["detail"]
        assert r.is_success, r.text
        plan = r.json()["plan"]
        sent = client.post(
            url, json={**body, "approve": plan["digest"], "confirm": True}
        )
        assert sent.is_success, sent.text
        if not sent.json().get("asked"):
            assert work(switch)
        return plan, sent.json(), client.get(url).json()

    return url, send


@pytest.mark.parametrize("platform", ALL)
def test_a_whole_setup_from_the_console(platform, client, shell):
    """What an administrator without the CLI does to add a routed network."""
    login(client)
    switch = shell(Switch(platform))
    _, send = opened(client, switch)
    name = lambda kind, n: drivers.switch_name(syntax(platform), kind, n)

    def done(*a, **k):
        plan, _, view = send(*a, **k)
        assert view["job"]["code"] == "applied", (a, view["job"], switch.sent)
        return plan, view

    plan, view = done("vlans", {"id": 20, "name": "GUESTS"})
    assert plan["undo"] == "skip" and not plan["needs_confirm"]
    svi = {"kind": "vlan", "number": 20, "address": "10.0.20.1 255.255.255.0"}
    svi["relays"] = ["10.0.10.5"]
    plan, view = done("interfaces", svi)
    assert plan["undo"] == "must" and "4 minutes" in plan["undo_note"]
    assert {"label": "Address", "before": "", "after": "10.0.20.1/24"} in plan[
        "changes"
    ]
    done("routes", {"prefix": "default", "next_hop": "10.0.10.254"})
    if "routing" in view["topics"]:
        assert any("Routing is not" in x for x in plan["warnings"])
        done("routing", {"enabled": True})
    made = {"id": 1, "members": [port(platform, 1), port(platform, 2)]}
    plan, view = done("lags", {**made, "allowed_vlans": "20, 10", "native_vlan": 10})
    assert plan["needs_confirm"] and plan["ports"] == made["members"]
    if platform != "aoscx":
        rules = [
            {"action": "permit", "protocol": "udp", "port": "53"},
            {"action": "deny", "destination": "10.0.0.0/8"},
            {"action": "permit"},
        ]
        plan, view = done("acls", {"name": "GUESTS-IN", "rules": rules})
        said = [x["after"] for x in plan["changes"]]
        assert "Allow UDP port 53 from anyone to anywhere" in said
        assert "Block all traffic from anyone to 10.0.0.0/8" in said
        svi["acl_in"] = "GUESTS-IN"
        plan, view = done("interfaces", svi, key=name("vlan", 20))
        assert "GUESTS-IN" in plan["warnings"][0] and plan["needs_confirm"]
        assert "use" in send("acls", key="GUESTS-IN", remove=True, ok=False)
        mode = view["state"]["stp"]["mode"]
        rows = [{"vlans": "10,20", "priority": 4096}]
        wanted = {"mode": mode, "vlans": rows}
        if platform == "eos":
            wanted = {"mode": mode, "priority": 4096}
        done("stp", wanted)
    routed = {"kind": "port", "port": port(platform, 3), "address": "10.2.0.0/31"}
    done("interfaces", {**routed, "vrf": "GUEST"})
    state = view["state"]
    assert drivers.switch_item(state, "vlans", "20")["name"] == "GUESTS"
    done("interfaces", key=port(platform, 3), remove=True)
    done("routes", key="|0.0.0.0/0|10.0.10.254", remove=True)
    done("interfaces", key=name("vlan", 20), remove=True)
    done("lags", key="1", remove=True)
    done("vlans", key="20", remove=True)
    with db.engine.connect() as c:
        rows = db.run(c, "SELECT result FROM port_jobs WHERE result IS NOT NULL")
        assert len(rows.all()) == 1  # Only the newest configuration is kept.
        said = str(db.run(c, "SELECT * FROM audit").all())
    assert "Switch change requested" in said and "Switch change applied" in said
    assert "10.0.20.1" not in said


def test_what_is_refused_and_why(client, shell):
    login(client)
    switch = shell(Switch("iosxe"))
    switch.vlans[30] = "USED"
    switch.text = """interface Vlan99
 ip address 192.0.2.20 255.255.255.0
interface Vlan40
 ip address 10.0.40.1 255.255.255.0
 standby 1 ip 10.0.40.2
interface GigabitEthernet0/0
 ip address 172.16.0.1 255.255.255.0
interface TenGigabitEthernet1/1/1
 channel-group 7 mode active
interface Port-channel7
 no switchport
 ip address 10.7.0.1 255.255.255.0
ip access-list extended ODD
ip default-gateway 192.0.2.1
ip route 10.5.0.0 255.255.0.0 Null0""".splitlines()
    switch.acls["ODD"] = {10: "permit 89 any any"}
    url, send = opened(client, switch)
    assert client.get(url).json()["managed"] == "Vlan99"
    no = lambda words, *a, **k: (
        words in send(*a, ok=False, **k) or pytest.fail(send(*a, ok=False, **k))
    )
    stay = {"kind": "vlan", "address": "192.0.2.20/24"}
    no("Stratum reaches", "interfaces", key="Vlan99", remove=True)
    no(
        "Stratum reaches",
        "interfaces",
        {**stay, "address": "192.0.2.9/24"},
        key="Vlan99",
    )
    no("Stratum reaches", "interfaces", {**stay, "enabled": False}, key="Vlan99")
    no("Stratum reaches", "interfaces", {**stay, "vrf": "GUEST"}, key="Vlan99")
    hsrp = {"kind": "vlan", "address": "10.0.40.1/24", "vrf": "GUEST"}
    no("standby 1", "interfaces", hsrp, key="Vlan40")
    no("management port", "interfaces", key="GigabitEthernet0/0", remove=True)
    new = {"kind": "vlan", "number": 30}
    no("Give the interface an address", "interfaces", new)
    no("with its mask", "interfaces", {**new, "address": "10.1.1.1"})
    no("can have", "interfaces", {**new, "address": "10.1.1.0/24"})
    no("Vlan10 already uses", "interfaces", {**new, "address": "10.0.10.9/24"})
    no("no VRF", "interfaces", {**new, "address": "10.1.1.1/24", "vrf": "NOPE"})
    no("no access list", "interfaces", {**new, "address": "10.1.1.1/24", "acl_in": "X"})
    no(
        "already has Vlan10",
        "interfaces",
        {"kind": "vlan", "number": 10, "address": "10.9.0.1/24"},
    )
    wired = {"kind": "port", "address": "10.1.1.1/24"}
    no(
        "belongs to port-channel 7",
        "interfaces",
        {**wired, "port": "TenGigabitEthernet1/1/1"},
    )
    no("Choose a port", "interfaces", {**wired, "port": "Gi9/9/9"})
    no("already has VLAN 10", "vlans", {"id": 10, "name": "x"})
    no("stays as it is", "vlans", {"id": 1002})
    no("already has this name", "vlans", {"id": 11, "name": "office"})
    no("IP interface", "vlans", key="10", remove=True)
    no("stays", "vlans", key="1", remove=True)
    no("Nothing has changed", "vlans", {"id": 10, "name": "OFFICE"}, key="10")
    no("no longer has this", "vlans", key="77", remove=True)
    no("Use 10.3.0.0/16", "routes", {"prefix": "10.3.1.0/16", "next_hop": "10.0.10.9"})
    no("with its mask", "routes", {"prefix": "x", "next_hop": "10.0.10.9"})
    no("IPv4 address", "routes", {"prefix": "default", "next_hop": "Null0"})
    no(
        "address of this switch",
        "routes",
        {"prefix": "default", "next_hop": "10.0.10.1"},
    )
    no("does not show", "routes", key="|10.5.0.0/16|Null0", remove=True)
    no("already belongs", "lags", {"id": 3, "members": ["TenGigabitEthernet1/1/1"]})
    no("already has port-channel 7", "lags", {"id": 7, "members": [port("iosxe", 1)]})
    no("under IP interfaces", "lags", key="7", remove=True)
    no("at least one port", "lags", {"id": 3, "members": []})
    no(
        "does not show",
        "acls",
        {"name": "ODD", "rules": [{"action": "permit"}]},
        key="ODD",
    )
    twice = {"name": "A", "rules": [{"action": "permit"}] * 2}
    no("are the same", "acls", twice)
    bare = [{"action": "permit", "port": "80"}]
    no("only TCP and UDP", "acls", {"name": "A", "rules": bare})
    no("Add a static route", "routing", {"enabled": True})
    no("multiple of 4096", "stp", {"mode": "mst", "priority": 5000})
    no(
        "listed twice",
        "stp",
        {
            "mode": "rapid-pvst",
            "vlans": [
                {"vlans": "1-5", "priority": 0},
                {"vlans": "5", "priority": 4096},
            ],
        },
    )
    no("Check this field: extra", "vlans", {"id": 5, "extra": 1})
    assert switch.sent == []


def test_review_first_and_confirm(client, shell):
    login(client)
    switch = shell(Switch("nxos"))
    url, _ = opened(client, switch)
    body = {"topic": "routes", "values": {"prefix": "default", "next_hop": "10.0.10.9"}}
    first = client.post(url, json=body).json()["plan"]
    other = {**body, "values": {**body["values"], "next_hop": "10.0.10.8"}}
    r = client.post(url, json={**other, "approve": first["digest"]})
    assert r.status_code == 409 and "Review it again" in r.json()["detail"]
    gone = {"topic": "interfaces", "key": "Vlan10", "remove": True}
    plan = client.post(url, json=gone).json()["plan"]
    r = client.post(url, json={**gone, "approve": plan["digest"]})
    assert r.status_code == 409 and "Confirm" in r.json()["detail"]
    assert not work(switch) and switch.sent == []
    client.post("/settings/device-writes", json={"enabled": False, "name": "ports"})
    assert client.get(url).json()["blocked"]
    assert client.post(url, json=body).status_code == 409


def test_a_change_that_cuts_the_switch_off(client, shell):
    login(client)
    switch = shell(Switch("iosxe"))
    url, send = opened(client, switch)
    switch.cut = lambda s: "ip access-group" in s.config()
    switch.acls["CLOSED"] = {10: "deny ip any any"}
    client.post(url + "/read")
    work(switch)
    values = {"kind": "vlan", "address": "10.0.10.1/24", "description": "Office"}
    _, _, view = send("interfaces", {**values, "acl_in": "CLOSED"}, key="Vlan10")
    assert view["job"]["code"] == "undoing" and view["job"]["state"] == "queued"
    assert client.post(url + "/read").status_code == 409
    switch.fire()
    with db.engine.begin() as c:
        db.run(c, "UPDATE port_jobs SET requested=1 WHERE state='queued'")
        db.run(c, "UPDATE port_jobs SET requested=:t WHERE state='queued'", t=db.now())
    assert work(switch)
    view = client.get(url).json()
    assert view["job"]["code"] == "undone"
    assert view["state"]["interfaces"][0]["acl_in"] == ""


def test_trusting_the_ssh_key(client, shell, monkeypatch):
    async def offer(address):
        return HOST_KEY

    monkeypatch.setattr(drivers, "ssh_offer", offer)
    monkeypatch.delenv("DEVICE_KNOWN_HOSTS", raising=False)
    login(client)
    uid = enroll(client, "iosxe")
    url = f"/devices/{uid}/switch-config"
    switch = shell(Switch("iosxe"))
    client.post(url + "/read").raise_for_status()
    assert work(switch)
    view = client.get(url).json()
    assert view["job"]["code"] == "ssh_key" and view["state"] is None
    assert view["offer"]["fingerprint"].startswith("SHA256:")
    r = client.post(url + "/trust", json={"fingerprint": "SHA256:other"})
    assert r.status_code == 409
    print_ = {"fingerprint": view["offer"]["fingerprint"]}
    client.post(url + "/trust", json=print_).raise_for_status()
    assert work(switch)
    view = client.get(url).json()
    assert view["job"]["code"] == "read" and view["offer"] is None and view["state"]
    # A key nobody offered cannot be trusted.
    assert client.post(url + "/trust", json=print_).status_code == 409


def test_a_poller_is_not_trusted(client):
    login(client)
    uid = enroll(client, "nxos")
    url = f"/devices/{uid}/switch-config"
    good, _ = drivers.switch_state("nxos", [Switch("nxos").config()])
    for settings, code in (
        ({**good, "note": "x"}, "unreadable"),
        ({**good, "vlans": [{"id": "10", "name": ""}]}, "unreadable"),
        ({**good, "vlans": [{"id": True, "name": ""}]}, "unreadable"),
        (None, "unreadable"),
        (good, "read"),
    ):
        client.post(url + "/read").raise_for_status()
        assert port_config.take_local("local")
        out = {"code": "read", "config": None, "settings": settings}
        port_config.finish_local(uid, out)
        assert client.get(url).json()["job"]["code"] == code
    # A switch without a VXLAN fabric has nothing to say about one.
    fabric = {"fabric": None, "networks": [], "tenants": []}
    assert client.get(url).json()["state"] | fabric == good


def test_a_second_administrator(team, shell):  # noqa: F811
    switch = shell(Switch("eos"))
    _, send = opened(team, switch)
    wanted = {"id": 5, "members": ["Ethernet1"]}
    plan, sent, _ = send("lags", wanted, reason="Lab")
    assert sent["asked"] and not work(switch)
    (row,) = requests(team)
    assert row["kind"] == "switch" and row["title"] == "Add port-channel 5"
    assert row["devices"][0]["lines"] == plan["lines"]
    asked = row["impact"]
    assert asked["change"]["after"]["members"] == ["Ethernet1"]
    assert team.post("/impact", json=asked).json()["ports"]["total"] == 1
    assert answer(team, "second", row["id"]).is_success
    assert work(switch) and "Port-Channel5" in switch.ifaces
    (row,) = requests(team)
    assert row["state"] == "done" and "Applied" in row["result"]


def test_other_organizations_viewers_and_devices(client):
    login(client)
    uid = enroll(client, "nxos")
    other = enroll(client, "snmp", "old", "192.0.2.21")
    view = client.get(f"/devices/{other}/switch-config").json()
    assert not view["supported"] and view["topics"] == []
    assert client.post(f"/devices/{other}/switch-config/read").status_code == 409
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
    login(client, "looker")
    url = f"/devices/{uid}/switch-config"
    view = client.get(url).json()
    assert "Administrator" in view["blocked"] and view["state"] is None
    assert client.post(url + "/read").status_code == 403
    body = {"topic": "vlans", "values": {"id": 5}}
    assert client.post(url, json=body).status_code == 403
    assert client.post(url + "/trust", json={"fingerprint": "x"}).status_code == 403
    assert client.get("/devices/unknown/switch-config").status_code == 404
