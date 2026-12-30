"""Configure a Junos, OS10, Cisco Business, ArubaOS-Switch or SONiC switch from the
console. Simulated switches only: each takes lines the way its vendor documents them."""

import asyncio
import base64
import ipaddress
import json
import re
from types import SimpleNamespace

import httpx
import pytest

import db
import drivers
import poll
from test_app import login
from test_port_config import ACCOUNT, ADDRESS, fast  # noqa: F401
from test_switch_config import HOST_KEY
from test_workflows import enroll

ALL = tuple(drivers.SWITCH_GAPS)


class Shell:
    """A command line over SSH. The subclasses are the switch behind it."""

    prompt = "sw1# "

    def __init__(self, refuse=""):
        self.refuse, self.sent, self.saved = refuse, [], 0
        self.out = "\r\n" + self.prompt
        self.stdin = self.stdout = self

    def write(self, text):
        for line in text.splitlines():
            reply = self.take(line)
            reply = reply.replace("\n", "\r\n") + "\r\n" if reply else ""
            self.out += f"{line}\r\n{reply}{self.prompt}"

    async def read(self, _):
        out, self.out = self.out, ""
        return out

    async def __aenter__(self):
        self.start()
        self.out = "\r\n" + self.prompt
        return self

    async def __aexit__(self, *_):
        return False

    def start(self):
        pass

    def create_process(self, **_):
        return self

    def refused(self, line):
        self.sent.append(line)
        return bool(self.refuse and re.search(self.refuse, line))


class Junos(Shell):
    platform = "junos"
    prompt = "admin@ex1> "

    def __init__(self, refuse="", lost=False):
        super().__init__(refuse)
        self.running = [
            "set version 21.4R3",
            'set system login message "keep; this"',
            "set vlans OFFICE vlan-id 10",
            "set vlans OFFICE l3-interface irb.10",
            "set interfaces ge-0/0/1 unit 0 family ethernet-switching",
            "set interfaces irb unit 10 family inet address 10.0.10.1/24",
            "set routing-instances GUEST instance-type virtual-router",
        ]
        self.before = None  # What an unconfirmed commit goes back to.
        self.lost = lost  # The confirming commit never takes.
        self.candidate = None

    def start(self):
        self.candidate, self.prompt = None, "admin@ex1> "

    def take(self, line):
        if line == "show configuration | display set | no-more":
            return "\n".join(self.running) + "\n\n{master:0}"
        if line == "show system commit":
            left = "commit confirmed, rollback in 2mins" if self.before else ""
            return f"0   2026-12-24 01:00:00 UTC by admin via cli {left}"
        if line.startswith("set cli "):
            return ""
        if line == "configure private":
            self.candidate = list(self.running)
            self.prompt = "[edit]\r\nadmin@ex1# "
            return "warning: uncommitted changes will be discarded on exit"
        if line == "exit":
            self.start()
            return "Exiting configuration mode"
        if line == "rollback 0":
            self.candidate = list(self.running)
            return "load complete"
        if line.startswith("commit"):
            if line == "commit":
                self.before = self.before if self.lost else None
            else:
                assert line == "commit confirmed 3"
                self.before = self.running
            self.running = self.candidate
            return "commit complete"
        assert self.candidate is not None, line
        if self.refused(line):
            return "                 ^\nsyntax error, expecting <statement>."
        verb, _, rest = line.partition(" ")
        if verb == "set":
            self.candidate.append(line)
        else:
            assert verb == "delete", line
            gone = [x for x in self.candidate if (x + " ").startswith(f"set {rest} ")]
            if not gone:
                return "warning: statement not found"
            self.candidate = [x for x in self.candidate if x not in gone]
        return ""


class Sections:
    """A configuration of sections with lines below them."""

    def __init__(self):
        self.sections = {}
        self.top = []
        self.where = None

    def line(self, line):
        off = line.startswith("no ")
        rest = line.removeprefix("no ")
        if line == "exit":
            self.where = None
        elif re.match(self.HEAD, rest):
            if off:
                assert self.sections.pop(rest, None) is not None
            else:
                self.sections.setdefault(rest, [])
                self.where = rest
        elif rest.startswith("ip route "):
            key = rest.split()[: 7 if " vrf " in rest else 5]
            size = len(key) - ("/" in rest)
            self.top = [x for x in self.top if x.split()[:size] != key[:size]]
            if not off:
                self.top.append(rest)
        elif rest == "ip routing":
            self.top = [x for x in self.top if not x.endswith("ip routing")] + [line]
        else:
            assert self.where, line
            held = self.sections[self.where]
            words = 3 if rest.startswith("ip helper") else 1
            words = 2 if re.match("ip (address|vrf)", rest) else words
            same = rest.split()[:words]
            if rest.startswith("ip vrf"):
                assert not any(x.startswith("ip address") for x in held)
            left = [x for x in held if x.removeprefix("no ").split()[:words] != same]
            if off and rest != "shutdown":
                assert left != held, line
            self.sections[self.where] = left + ([] if off else [rest])


class OS10(Sections, Shell):
    platform = "os10"
    HEAD = r"interface (vlan|loopback)\d+$"

    def __init__(self, refuse=""):
        Shell.__init__(self, refuse)
        Sections.__init__(self)
        self.sections = {
            "interface vlan1": [],
            "interface vlan10": ["description OFFICE", "ip address 10.0.10.1/24"],
            "interface mgmt1/1/1": ["ip address 192.0.2.9/24"],
        }

    def start(self):
        self.prompt, self.where = "sw1# ", None

    def take(self, line):
        if line.startswith("terminal length"):
            return ""
        if line == "show running-configuration":
            out = ["! Version 10.5.5", "ip vrf GUEST", "hostname sw1", *self.top]
            for name, lines in self.sections.items():
                out += ["!", name, *(" " + x for x in lines)]
            return "\n".join(out)
        if line == "write memory":
            self.saved += 1
            return ""
        if line in ("configure terminal", "end"):
            self.prompt = "sw1(config)# " if line != "end" else "sw1# "
            return ""
        if self.refused(line):
            return "% Error: Unrecognized command."
        self.line(line)
        self.prompt = "sw1(conf-if-vl-20)# " if self.where else "sw1(config)# "
        return ""


class Business(Sections, Shell):
    platform = "cbs"
    HEAD = r"interface vlan \d+$"
    prompt = "sw1#"

    def __init__(self, refuse=""):
        Shell.__init__(self, refuse)
        Sections.__init__(self)
        self.vlans = {10}
        self.sections = {
            "interface vlan 10": ["name OFFICE", "ip address 10.0.10.1 255.255.255.0"]
        }
        self.asked = False

    def start(self):
        self.prompt, self.where = "sw1#", None

    def take(self, line):
        if self.asked:
            assert line == "Y"
            self.asked, self.prompt = False, "sw1(config-if)#"
            return ""
        if line.startswith("terminal "):
            return ""
        if line == "show running-config":
            out = ["config-file-header", "sw1", "v3.1.1.7 / RCBS", "@", "!"]
            out += ["vlan database", f"vlan {drivers.vlan_text(self.vlans)}", "exit"]
            out += ["hostname sw1"]
            for name, lines in self.sections.items():
                out += [name, *(" " + x for x in lines), "!"]
            for x in self.top:
                # It prints the length and leaves the usual metric out.
                w = x.split()
                if w[:2] == ["ip", "route"]:
                    bits = ipaddress.IPv4Network(f"{w[2]}/{w[3]}").prefixlen
                    x = " ".join([*w[:3], f"/{bits}", *w[4:]])
                out.append(x)
            return "\n".join([*out, "exit"])
        if line in ("configure terminal", "end"):
            self.prompt = "sw1(config)#" if line != "end" else "sw1#"
            return ""
        if self.refused(line):
            return "% Unrecognized command"
        if line == "vlan database":
            self.where = "database"
        elif self.where == "database" and line != "exit":
            number = int(line.split()[-1])
            if line.startswith("no "):
                self.vlans.remove(number)
                self.sections.pop(f"interface vlan {number}", None)
            else:
                self.vlans.add(number)
        else:
            self.line(line)
            if line.startswith("ip address"):
                self.asked = True
                self.prompt = (
                    "Would you like to apply this new configuration? (Y/N)[N] "
                )
        return ""


class ArubaOS(Sections):
    platform = "aoss"
    HEAD = r"vlan \d+$"

    def __init__(self, refuse=""):
        super().__init__()
        self.refuse, self.sent, self.saved = refuse, [], 0
        self.sections = {
            "vlan 1": ['name "DEFAULT_VLAN"', "untagged 1-24", "no ip address"],
            "vlan 10": ['name "OFFICE"', "ip address 10.0.10.1 255.255.255.0"],
        }

    def __call__(self, request):
        path = request.url.path.removeprefix("/rest/v7")
        if path == "/login-sessions":
            body = {"cookie": "sessionId=abcdefgh12345"}
            return httpx.Response(200 if request.method == "POST" else 204, json=body)
        assert path == "/cli"
        line = json.loads(request.content)["cmd"]
        out = ""
        if line == "show running-config":
            rows = ["; J9729A Configuration Editor", 'hostname "sw1"', *self.top]
            for name, lines in self.sections.items():
                rows += [name, *("   " + x for x in lines), "   exit"]
            out = "\n".join(rows)
        elif line == "write memory":
            self.saved += 1
        else:
            self.sent.append(line)
            if self.refuse and re.search(self.refuse, line):
                out = "Invalid input: " + line
            else:
                self.line(line)
        return httpx.Response(
            200,
            json={
                "status": "CCS_SUCCESS",
                "result_base64_encoded": base64.b64encode(out.encode()).decode(),
            },
        )


class Sonic:
    platform = "sonic"

    def __init__(self, refuse=""):
        self.refuse, self.sent, self.saved = refuse, [], 0
        self.data = {
            "DEVICE_METADATA": {"localhost": {"hostname": "sw1"}},
            "VLAN": {"Vlan10": {"vlanid": "10"}},
            "VLAN_INTERFACE": {"Vlan10": {}, "Vlan10|10.0.10.1/24": {}},
            "LOOPBACK_INTERFACE": {},
            "MGMT_INTERFACE": {"eth0|192.0.2.9/24": {"gwaddr": "192.0.2.1"}},
            "STATIC_ROUTE": {},
            "VRF": {"VrfGuest": {}},
        }

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        return False

    async def run(self, line, **_):
        code, out = 0, ""
        if line == "show runningconfiguration all":
            out = json.dumps(self.data)
        elif line == "sudo config save -y":
            self.saved += 1
        else:
            self.sent.append(line)
            code = int(bool(self.refuse and re.search(self.refuse, line)))
            if not code:
                code = self.config(line.removeprefix("sudo config ").split())
        return SimpleNamespace(exit_status=code, stdout=out)

    def config(self, w):
        table = lambda name: self.data[
            "VLAN_INTERFACE" if name.startswith("Vlan") else "LOOPBACK_INTERFACE"
        ]
        if w[0] == "vlan":
            name = "Vlan" + w[2]
            if w[1] == "add":
                self.data["VLAN"][name] = {"vlanid": w[2]}
            elif any(k.startswith(name + "|") for k in self.data["VLAN_INTERFACE"]):
                return 2
            else:
                del self.data["VLAN"][name]
        elif w[0] == "loopback":
            held = table(w[2])
            for key in [k for k in held if k.split("|")[0] == w[2]]:
                del held[key]
            if w[1] == "add":
                held[w[2]] = {}
        elif w[:3] == ["interface", "ip", "add"]:
            table(w[3]).setdefault(w[3], {})
            table(w[3])[f"{w[3]}|{w[4]}"] = {}
        elif w[:3] == ["interface", "ip", "remove"]:
            held = table(w[3])
            del held[f"{w[3]}|{w[4]}"]
            if not held.get(w[3]):
                held.pop(w[3], None)
        elif w[:2] == ["interface", "vrf"]:
            held = table(w[3])
            for key in [k for k in held if k.split("|")[0] == w[3]]:
                del held[key]
            if w[2] == "bind":
                held[w[3]] = {"vrf_name": w[4]}
        else:
            assert w[:1] + w[2:3] == ["route", "prefix"], w
            vrf = w[4] + "|" if w[3] == "vrf" else ""
            at = 5 if vrf else 3
            key = vrf + w[at]
            assert w[at + 1] == "nexthop"
            if w[1] == "del":
                del self.data["STATIC_ROUTE"][key]
            else:
                assert key not in self.data["STATIC_ROUTE"]
                self.data["STATIC_ROUTE"][key] = {
                    "nexthop": w[at + 2],
                    "nexthop-vrf": vrf[:-1],
                    "ifname": "",
                    "distance": "0",
                    "blackhole": "false",
                }
        return 0


SWITCHES = {x.platform: x for x in (Junos, OS10, Business, ArubaOS, Sonic)}


def held(switch):
    """What the switch has, to compare."""
    if switch.platform == "junos":
        return sorted(switch.running)
    if switch.platform == "sonic":
        return json.dumps(switch.data, sort_keys=True)
    sections = {k: sorted(v) for k, v in switch.sections.items()}
    return sections, sorted(switch.top), getattr(switch, "vlans", None)


@pytest.fixture
def use(monkeypatch):
    monkeypatch.setattr(drivers, "UNDO_SETTLE", 0)

    def known(switch):
        monkeypatch.setattr(drivers, "ssh_connect", lambda *a, **k: switch)
        return switch

    return known


@pytest.fixture
def job(use):
    def send(switch, topic=None, before=None, after=None, **more):
        use(switch)
        task = {"op": "read", "kind": "switch"}
        if topic:
            task.update(
                op="apply", topic=topic, before=before, after=after, undo="skip"
            )
        transport = httpx.MockTransport(switch) if switch.platform == "aoss" else None
        return asyncio.run(
            drivers.port_run(
                switch.platform,
                ADDRESS,
                ACCOUNT,
                {"port": drivers.SWITCH, "host_key": HOST_KEY, **task, **more},
                transport,
            )
        )

    return send


def steps(platform):
    gaps = drivers.SWITCH_GAPS[platform]
    has = lambda topic, field: field not in gaps.get(topic, ())
    vrf = "VrfGuest" if platform == "sonic" else "GUEST"
    vlan = {"id": 20, "name": "GUESTS" if has("vlans", "name") else ""}
    yield "vlans", {}, vlan
    if platform not in ("junos", "sonic"):
        yield "vlans", vlan, {**vlan, "name": "VISITORS"}
        yield "vlans", {**vlan, "name": "VISITORS"}, vlan
    one = drivers._plain_row(
        platform, drivers.switch_name(platform, "vlan", 20), address="10.0.20.1/24"
    )
    if platform == "junos":
        one["other"] = ["VLAN GUESTS"]
    if has("interfaces", "relays"):
        one["relays"] = ["10.0.10.5"]
    if has("interfaces", "description"):
        one["description"] = "For guests"
    two = {**one, "address": "10.0.21.1/24"}
    if has("interfaces", "relays"):
        two["relays"] = ["10.0.10.6"]
    if has("interfaces", "enabled"):
        two["enabled"] = False
    three = {**one, "vrf": vrf} if has("interfaces", "vrf") else one
    yield "interfaces", {}, one
    yield "interfaces", one, two
    yield "interfaces", two, three
    yield "interfaces", three, {}
    if "loopback" in drivers.SWITCH_KINDS[platform]:
        loop = drivers.switch_name(platform, "loopback", 3)
        loop = drivers._plain_row(platform, loop, address="10.255.0.1/32")
        yield "interfaces", {}, loop
        yield "interfaces", loop, {**loop, "address": "10.255.0.2/32", "vrf": vrf}
        yield "interfaces", {**loop, "address": "10.255.0.2/32", "vrf": vrf}, {}
    row = lambda *a: drivers._route_row(platform, *a)
    first = row("", "0.0.0.0/0", "10.0.10.254")
    again = row("", "0.0.0.0/0", "10.0.10.253")
    if has("routes", "distance"):
        again["distance"] = 20
    yield "routes", {}, first
    yield "routes", first, again
    if has("routes", "vrf"):
        moved = row(vrf, "10.8.0.0/16", "10.0.10.9")
        yield "routes", again, moved
        yield "routes", moved, {}
    else:
        yield "routes", again, {}
    if "routing" in drivers.SWITCH_TOPICS[platform]:
        on = platform != "cbs"
        yield "routing", {"enabled": not on}, {"enabled": on}
        yield "routing", {"enabled": on}, {"enabled": not on}
    yield "vlans", vlan, {}


@pytest.mark.parametrize("platform", ALL)
def test_every_change(platform, job):
    switch = SWITCHES[platform]()
    found = job(switch)
    assert found["code"] == "read", found
    start = found["settings"]
    assert switch.sent == []
    assert "10.0.10.1/24" in [r["address"] for r in start["interfaces"]]
    assert {"id": 10, "name": "" if platform == "sonic" else "OFFICE"} in start["vlans"]
    for topic, before, after in steps(platform):
        switch.sent.clear()
        done = job(switch, topic, before, after)
        assert done["code"] == "applied", (topic, before, after, done, switch.sent)
        lines = drivers.switch_lines(platform, topic, before, after)
        assert [x.strip() for x in switch.sent] == [x.strip() for x in lines]
    end = job(switch)["settings"]
    if platform in ("cbs", "aoss"):
        start["routing"] = end["routing"]
    assert end == start
    if platform == "junos":
        assert switch.before is None


@pytest.mark.parametrize("platform", ALL)
def test_a_refused_line_puts_everything_back(platform, job):
    """Whichever line the switch refuses, it ends with what it had."""
    for number, (topic, before, after) in enumerate(steps(platform)):
        lines = drivers.switch_lines(platform, topic, before, after)
        for refused in lines:
            if refused == "exit":
                continue
            switch = SWITCHES[platform]()
            for step in list(steps(platform))[:number]:
                assert job(switch, *step)["code"] == "applied"
            was = held(switch)
            switch.refuse = f"^{re.escape(refused.strip())}$"
            done = job(switch, topic, before, after)
            assert done["code"] in ("rejected", "reverted", "partial"), done
            if done["code"] == "partial":
                # The line that would put it back is the one that is refused.
                back = drivers.switch_lines(platform, topic, after, before)
                assert refused in back, (topic, refused)
            else:
                assert held(switch) == was, (topic, refused)


def test_junos_keeps_nothing_it_could_not_confirm(job):
    switch = Junos(lost=True)
    vlan = {"id": 20, "name": "GUESTS"}
    done = job(switch, "vlans", {}, vlan)
    assert done["code"] in ("undoing", "unconfirmed"), done
    assert switch.before is not None  # Its timer still runs, and it goes back.


def test_junos_leaves_what_it_does_not_know(job):
    switch = Junos()
    switch.running += [
        "set interfaces irb unit 30 family inet address 10.0.30.2/24 vrrp-group 1",
        "set interfaces irb unit 40 family inet address 10.0.40.1/24",
        "set interfaces irb unit 40 family inet address 10.0.41.1/24",
        "deactivate interfaces irb unit 40",
        "set routing-options static route 10.1.0.0/16 next-hop 10.0.10.2",
        "set routing-options static route 10.1.0.0/16 next-hop 10.0.10.3",
        "set routing-options static route 10.2.0.0/16 discard",
        "set routing-options static route 10.3.0.0/16 next-hop 10.0.10.3",
        "set routing-options static route 10.3.0.0/16 preference 5",
    ]
    state = job(switch)["settings"]
    rows = {r["name"]: r for r in state["interfaces"]}
    assert rows["irb.30"]["other"] == ["vrrp-group"]
    assert rows["irb.40"]["secondary"] == ["10.0.41.1/24"]
    assert rows["irb.40"]["other"] == ["inactive"]
    locked = {(r["prefix"], r["next_hop"]): r["locked"] for r in state["routes"]}
    assert locked == {
        ("10.1.0.0/16", "10.0.10.2"): True,
        ("10.1.0.0/16", "10.0.10.3"): True,
        ("10.2.0.0/16", "discard"): True,
        ("10.3.0.0/16", "10.0.10.3"): False,
    }
    for name in ("irb.30", "irb.40"):
        for after in ({}, {**rows[name], "address": "10.0.99.1/24"}):
            assert not drivers.switch_valid("junos", "interfaces", rows[name], after)


@pytest.mark.parametrize("platform", ALL)
def test_values_are_fixed(platform):
    """Nothing but checked values becomes part of a command."""
    name = drivers.switch_name(platform, "vlan", 20)
    good = drivers._plain_row(platform, name, address="10.0.20.1/24")
    valid = lambda topic, after: drivers.switch_valid(platform, topic, {}, after)
    assert valid("interfaces", good)
    for bad in (
        {"address": "10.0.20.1/24; reload"},
        {"address": "10.0.20.0/24"},
        {"vrf": "a b"},
        {"vrf": "$(reboot)"},
        {"name": "vlan 20\nreload"},
        {"name": "ge-0/0/1.0"},
        {"description": 'a" b'},
        {"relays": ["10.0.0.5 x"]},
        # OS10 takes an access list on an interface; a name with a space is none.
        {"acl_in": "WEB x" if platform == "os10" else "WEB"},
        {"secondary": ["10.0.22.1/24"]},
        {"extra": 1},
    ):
        assert not valid("interfaces", {**good, **bad}), bad
    for vlan in ({"id": 20, "name": "a;b"}, {"id": 1, "name": "x"}, {"id": "20"}):
        assert not valid("vlans", vlan)
    row = drivers._route_row(platform, "", "10.0.0.0/8", "10.0.10.9")
    assert valid("routes", row)
    for bad in ({"next_hop": "`id`"}, {"prefix": "10.0.0.1/8"}, {"locked": True}):
        assert not valid("routes", {**row, **bad})
    for topic in ("lags", "stp", "acls"):
        assert not valid(topic, {"name": "x"})
    for field in drivers.SWITCH_GAPS[platform]["interfaces"]:
        value = {"enabled": False, "relays": ["10.0.0.5"]}.get(field, "GUEST")
        assert not valid("interfaces", {**good, field: value})


@pytest.mark.parametrize("platform", ALL)
def test_from_the_console(platform, client, use):
    login(client)
    switch = use(SWITCHES[platform]())
    uid = enroll(client, platform)
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET ssh_key=:k", k=HOST_KEY)
    url = f"/devices/{uid}/switch-config"
    transport = httpx.MockTransport(switch) if platform == "aoss" else None
    work = lambda: asyncio.run(poll.port_once(transport))
    assert client.post(url + "/read").is_success and work()
    view = client.get(url).json()
    assert view["job"]["code"] == "read" and not view["blocked"], view
    assert ("acls" in view["topics"]) is (platform == "os10")
    assert "port" not in view["kinds"]

    def send(topic, values=None, key="", ok=True, **more):
        body = {"topic": topic, "key": key, "values": values or {}, **more}
        r = client.post(url, json=body)
        if not ok:
            assert r.status_code in (409, 422), r.text
            return r.json()["detail"]
        assert r.is_success, r.text
        plan = r.json()["plan"]
        body.update(approve=plan["digest"], confirm=True)
        r = client.post(url, json=body)
        assert r.is_success, r.text
        assert work()
        job = client.get(url).json()["job"]
        assert job["code"] == "applied", (topic, job, switch.sent)
        return plan

    unnamed = platform == "sonic"
    if platform == "junos":
        assert "name" in send("vlans", {"id": 20}, ok=False)
    if unnamed:
        assert "names" in send("vlans", {"id": 20, "name": "GUESTS"}, ok=False)
    plan = send("vlans", {"id": 20, "name": "" if unnamed else "GUESTS"})
    assert not plan["needs_confirm"]
    svi = {"kind": "vlan", "number": 20, "address": "10.0.20.1/24"}
    plan = send("interfaces", svi)
    # Said before it is sent: only Junos takes a change back by itself.
    warned = any("cannot undo" in x for x in plan["warnings"])
    assert warned is (platform != "junos") and plan["needs_confirm"] >= warned
    assert ("4 minutes" in plan["undo_note"]) is not warned
    assert "IP interface" in send("vlans", key="20", remove=True, ok=False)
    send("routes", {"prefix": "default", "next_hop": "10.0.10.254"})
    other = {"prefix": "0.0.0.0/0", "next_hop": "10.0.10.253"}
    assert "already" in send("routes", other, ok=False)
    send("routes", other, key="|0.0.0.0/0|10.0.10.254")
    port = {"kind": "port", "port": "ge-0/0/1", "address": "10.9.0.1/30"}
    send("interfaces", port, ok=False)
    send("routes", key="|0.0.0.0/0|10.0.10.253", remove=True)
    name = drivers.switch_name(platform, "vlan", 20)
    send("interfaces", key=name, remove=True)
    send("vlans", key="20", remove=True)


@pytest.mark.parametrize("platform", ("os10", "sonic"))
def test_saving_where_only_the_shell_can(platform, job):
    switch = SWITCHES[platform]()
    vlan = {"id": 20, "name": ""}
    done = job(switch, "vlans", {}, vlan, save=True)
    assert (done["code"], done["saved"], switch.saved) == ("applied", "saved", 1)


class BusinessTree(Business):
    """Takes the spanning tree lines of the Cisco Business CLI guide."""

    def line(self, line):
        off, rest = line.startswith("no "), line.removeprefix("no ")
        if self.where or not rest.startswith("spanning-tree "):
            return super().line(line)
        stem = " ".join(rest.split()[:2])
        assert stem in ("spanning-tree mode", "spanning-tree priority"), line
        if stem.endswith("mode"):
            assert not off and rest.split()[2] in ("stp", "rstp", "mst"), line
        else:
            assert off is (len(rest.split()) == 2), line
            assert off or int(rest.split()[2]) % 4096 == 0, line
        self.top = [x for x in self.top if not x.startswith(stem)]
        if not off:
            self.top.append(rest)
        return None


def test_cisco_business_spanning_tree(job):
    switch = BusinessTree()
    start = job(switch)["settings"]["stp"]
    # Nothing in the configuration: RSTP with the normal priority.
    assert start == {"mode": "rstp", "priority": 32768, "vlans": []}
    root = {**start, "priority": 4096}
    assert drivers.switch_lines("cbs", "stp", start, root) == [
        "spanning-tree priority 4096"
    ]
    assert job(switch, "stp", start, root)["code"] == "applied"
    assert job(switch)["settings"]["stp"] == root
    mst = {**root, "mode": "mst", "priority": 32768}
    assert drivers.switch_lines("cbs", "stp", root, mst) == [
        "spanning-tree mode mst",
        "no spanning-tree priority",
    ]
    assert job(switch, "stp", root, mst)["code"] == "applied"
    assert job(switch)["settings"]["stp"] == mst
    assert not drivers.switch_valid("cbs", "stp", mst, {**mst, "mode": "rapid-pvst"})
    assert not drivers.switch_valid("cbs", "stp", mst, {**mst, "priority": 100})
    each = [{"vlans": "10", "priority": 4096}]
    assert not drivers.switch_valid("cbs", "stp", mst, {**mst, "vlans": each})
    # A tree for each VLAN, or none at all, is shown and left alone.
    for line, mode in (
        ("spanning-tree mode rapid-pvst", "rapid-pvst"),
        ("no spanning-tree", "disabled"),
    ):
        other = BusinessTree()
        other.top.append(line)
        held = job(other)["settings"]["stp"]
        assert held["mode"] == mode
        assert not drivers.switch_valid("cbs", "stp", held, {**held, "priority": 4096})


class BusinessPorts(Business):
    """Ports and the port-channels a Cisco Business switch has from the start."""

    HEAD = r"interface (vlan \d+|GigabitEthernet\d+|Port-Channel\d+)$"

    def __init__(self, **more):
        super().__init__(**more)
        self.sections.update(
            {f"interface GigabitEthernet{n}": [] for n in range(5, 9)}
            | {"interface Port-Channel1": []}
        )

    def line(self, line):
        if found := re.fullmatch(r"interface po(\d+)", line):
            line = f"interface Port-Channel{found[1]}"
        port = self.where and not self.where.startswith("interface vlan")
        if not port or line == "exit":
            return super().line(line)
        held = self.sections[self.where]
        off, rest = line.startswith("no "), line.removeprefix("no ")
        if rest.startswith("channel-group"):
            assert self.where.startswith("interface Gigabit"), line
            assert off or re.fullmatch(r"channel-group [1-8] mode (on|auto)", rest)
            assert off is any(x.startswith("channel-group") for x in held), line
        stem = rest.split()[0] if rest in ("shutdown",) else " ".join(rest.split()[:2])
        if rest.startswith("switchport trunk"):
            stem = " ".join(rest.split()[:3])
        held[:] = [x for x in held if not x.startswith(stem)]
        if not off:
            held.append(rest)
        return None


def test_cisco_business_link_aggregation(job):
    switch = BusinessPorts()
    start = job(switch)["settings"]
    assert start["lags"] == []
    assert [p["name"] for p in start["ports"]] == [
        f"GigabitEthernet{n}" for n in range(5, 9)
    ]
    lag = {
        "id": 1,
        "description": "To the core",
        "lacp": "active",
        "members": ["GigabitEthernet5", "GigabitEthernet6"],
        "mode": "trunk",
        "access_vlan": 1,
        "native_vlan": 1,
        "allowed_vlans": "10,20",
    }
    assert drivers.switch_valid("cbs", "lags", {}, lag)
    assert drivers.switch_lines("cbs", "lags", {}, lag) == [
        "interface po1",
        ' description "To the core"',
        " switchport trunk allowed vlan 10,20",
        " switchport mode trunk",
        "exit",
        "interface GigabitEthernet5",
        " channel-group 1 mode auto",
        " no shutdown",
        "exit",
        "interface GigabitEthernet6",
        " channel-group 1 mode auto",
        " no shutdown",
        "exit",
    ]
    assert job(switch, "lags", {}, lag)["code"] == "applied", switch.sent
    assert job(switch)["settings"]["lags"] == [lag]
    # One port more, one less.
    moved = {**lag, "members": ["GigabitEthernet5", "GigabitEthernet7"]}
    assert drivers.switch_lines("cbs", "lags", lag, moved) == [
        "interface GigabitEthernet6",
        " shutdown",
        " no channel-group",
        "exit",
        "interface GigabitEthernet7",
        " channel-group 1 mode auto",
        " no shutdown",
        "exit",
    ]
    assert job(switch, "lags", lag, moved)["code"] == "applied", switch.sent
    assert job(switch)["settings"]["lags"] == [moved]
    # Taken away: its ports leave, and the port-channel goes back to how it began.
    gone = drivers.switch_lines("cbs", "lags", moved, {})
    assert gone[-5:] == [
        "interface po1",
        " no description",
        " switchport trunk allowed vlan all",
        " switchport mode access",
        "exit",
    ], gone
    assert job(switch, "lags", moved, {})["code"] == "applied", switch.sent
    assert job(switch)["settings"]["lags"] == []
    # It is there by its ports, and LACP is "auto": no passive, no ninth one.
    assert not drivers.switch_valid("cbs", "lags", {}, {**lag, "members": []})
    assert not drivers.switch_valid("cbs", "lags", {}, {**lag, "lacp": "passive"})
    assert not drivers.switch_valid("cbs", "lags", {}, {**lag, "id": 9})
    assert not drivers.switch_valid(
        "cbs", "lags", {}, {**lag, "members": ["Port-channel2"]}
    )


def test_cisco_business_link_aggregation_from_the_form():
    import pytest

    import switch_config

    state = {
        "ports": [
            {
                "name": f"GigabitEthernet{n}",
                "mode": "access",
                "channel": None,
                "enabled": True,
            }
            for n in (5, 6)
        ],
        "lags": [],
    }
    form = switch_config.LagForm(
        id=2,
        members=["GigabitEthernet6", "GigabitEthernet5"],
        lacp="active",
        mode="access",
        access_vlan=10,
    )
    item = switch_config._lag_item("cbs", state, form, {})
    assert item["members"] == ["GigabitEthernet5", "GigabitEthernet6"]
    assert drivers.switch_valid("cbs", "lags", {}, item), item
    lines = drivers.switch_lines("cbs", "lags", {}, item)
    assert lines[:3] == ["interface po2", " switchport access vlan 10", "exit"], lines
    with pytest.raises(Exception, match="1 to 8"):
        switch_config._lag_item("cbs", state, form.model_copy(update={"id": 9}), {})


def test_junos_spanning_tree(job):
    import pytest

    import switch_config

    switch = Junos()
    # Nothing below protocols: no spanning tree to set a priority in.
    assert job(switch)["settings"]["stp"]["mode"] == "disabled"
    switch.running.append("set protocols rstp interface all")
    start = job(switch)["settings"]["stp"]
    assert start == {"mode": "rstp", "priority": 32768, "vlans": []}
    root = {**start, "priority": 4096}
    assert drivers.switch_lines("junos", "stp", start, root) == [
        "set protocols rstp bridge-priority 4k"
    ]
    assert job(switch, "stp", start, root)["code"] == "applied", switch.sent
    assert job(switch)["settings"]["stp"] == root
    last = {**root, "priority": 61440}
    assert drivers.switch_lines("junos", "stp", root, last) == [
        "set protocols rstp bridge-priority 60k"
    ]
    assert drivers.switch_lines("junos", "stp", root, {**root, "priority": 0}) == [
        "set protocols rstp bridge-priority 0"
    ]
    assert drivers.switch_lines("junos", "stp", root, start) == [
        "delete protocols rstp bridge-priority"
    ]
    assert job(switch, "stp", root, start)["code"] == "applied", switch.sent
    assert job(switch)["settings"]["stp"] == start
    # The protocol holds the ports: it is not changed from here.
    assert not drivers.switch_valid("junos", "stp", start, {**start, "mode": "mstp"})
    assert not drivers.switch_valid("junos", "stp", start, {**start, "priority": 100})
    form = switch_config.StpForm(mode="mstp", priority=4096, vlans=[])
    with pytest.raises(Exception, match="console"):
        switch_config._stp_item("junos", {}, form, start)
    form = switch_config.StpForm(mode="rstp", priority=8192, vlans=[])
    assert switch_config._stp_item("junos", {}, form, start)["priority"] == 8192
    # MSTP with its priority as Junos shows it; a tree for each VLAN, two protocols
    # or one that is turned off are shown and left alone.
    for lines, mode, priority in (
        (["set protocols mstp bridge-priority 16k"], "mstp", 16384),
        (["set protocols vstp vlan all"], "vstp", 32768),
        (["set protocols rstp interface all", "set protocols mstp"], "mixed", 32768),
        (
            ["set protocols rstp interface all", "deactivate protocols rstp"],
            "disabled",
            32768,
        ),
    ):
        other = Junos()
        other.running += lines
        held = job(other)["settings"]["stp"]
        assert (held["mode"], held["priority"]) == (mode, priority), lines
        if mode not in ("rstp", "mstp"):
            assert not drivers.switch_valid(
                "junos", "stp", held, {**held, "priority": 4096}
            )
