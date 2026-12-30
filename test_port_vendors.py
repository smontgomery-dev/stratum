"""Port settings on Junos, OS10, SONiC and ArubaOS-Switch (drivers "ports of Junos,
OS10, SONiC and ArubaOS-Switch"). Each simulated switch takes the documented lines
the way the vendor describes them and shows its configuration again. No real switch
is contacted."""

import asyncio
import re

import httpx
import pytest

import drivers
import port_config
from test_app import login
from test_port_config import ACCOUNT, ADDRESS, fast, ready  # noqa: F401
from test_switch_config import HOST_KEY
from test_switch_vendors import OS10, ArubaOS, Junos, Sonic, use  # noqa: F401

PORTS = {
    "junos": "ge-0/0/5",
    "os10": "ethernet1/1/5",
    "sonic": "Ethernet4",
    "aoss": "5",
}
ALL = tuple(PORTS)


class JunosPorts(Junos):
    def __init__(self, **more):
        super().__init__(**more)
        family = "set interfaces {} unit 0 family ethernet-switching"
        self.running += [
            "set vlans VOICE vlan-id 20",
            "set vlans GUESTS vlan-id 30",
            "set vlans default vlan-id 1",
            family.format("ge-0/0/5") + " interface-mode access",
            family.format("ge-0/0/5") + " vlan members OFFICE",
            family.format("ge-0/0/5") + " storm-control default",
            'set interfaces ge-0/0/6 description "Uplink to core"',
            "set interfaces ge-0/0/6 native-vlan-id 10",
            family.format("ge-0/0/6") + " interface-mode trunk",
            family.format("ge-0/0/6") + " vlan members OFFICE",
            family.format("ge-0/0/6") + " vlan members 20-21",
            "set interfaces ge-0/0/7 unit 0 family inet address 10.9.9.1/30",
            "set interfaces ge-0/0/8 ether-options 802.3ad ae0",
            "set interfaces interface-range DESKS member-range ge-0/0/10 to ge-0/0/20",
            family.format("ge-0/0/12") + " vlan members OFFICE",
            family.format("ge-0/0/9") + " vlan members NOWHERE",
        ]


class OS10Ports(OS10):
    HEAD = (
        r"(interface (vlan|loopback|ethernet|port-channel)[\d/]+|ip access-list \S+)$"
    )

    def __init__(self, **more):
        super().__init__(**more)
        self.sections.update(
            {
                "interface ethernet1/1/5": [
                    "no shutdown",
                    "switchport access vlan 10",
                ],
                "interface ethernet1/1/6": [
                    "description Uplink to core",
                    "no shutdown",
                    "switchport mode trunk",
                    "switchport access vlan 10",
                    "switchport trunk allowed vlan 20-21",
                ],
                "interface ethernet1/1/7": ["no shutdown", "no switchport"],
                "interface ethernet1/1/8": ["no shutdown", "switchport access vlan 1"],
                "interface ethernet1/1/9": ["shutdown", "switchport access vlan 1"],
                "interface ethernet1/1/10": [
                    "no shutdown",
                    "no switchport",
                    "channel-group 3 mode active",
                ],
                "interface port-channel3": [
                    "description To the firewall",
                    "no shutdown",
                    "switchport mode trunk",
                    "switchport access vlan 10",
                    "switchport trunk allowed vlan 20",
                ],
            }
        )

    def tree(self, line):
        """Spanning tree lines of the whole switch, as the Dell role writes them."""
        off, rest = line.startswith("no "), line.removeprefix("no ")
        words = rest.split()
        held = [x for x in self.top if not x.startswith("spanning-tree")]
        mine = [x for x in self.top if x.startswith("spanning-tree")]
        if words[1] == "mode":
            assert not off and words[2] in ("rstp", "mst", "rapid-pvst")
            mine = [x for x in mine if not x.startswith("spanning-tree mode")]
            mine.append(rest)
        elif words[1] == "vlan":
            assert words[3] == "priority" and len(words) == (4 if off else 5)
            each = {}
            for x in mine:
                if x.startswith("spanning-tree vlan"):
                    each.update(
                        dict.fromkeys(drivers.vlan_members(x.split()[2]), x.split()[4])
                    )
            for vlan in drivers.vlan_members(words[2]):
                each.pop(vlan, None)
                if not off:
                    assert int(words[4]) % 4096 == 0
                    each[vlan] = words[4]
            mine = [x for x in mine if not x.startswith("spanning-tree vlan")]
            # One line for each VLAN, as OS10 shows them.
            mine += [
                f"spanning-tree vlan {v} priority {p}" for v, p in sorted(each.items())
            ]
        else:
            stem = " ".join(words[: 3 if words[1] == "rstp" else 4])
            assert stem in (
                "spanning-tree rstp priority",
                "spanning-tree mst 0 priority",
            )
            mine = [x for x in mine if not x.startswith(stem)]
            if not off:
                mine.append(rest)
        self.top = held + mine

    def line(self, line):
        if line.removeprefix("no ").startswith("spanning-tree ") and not self.where:
            return self.tree(line)
        off, rest = line.startswith("no "), line.removeprefix("no ")
        if self.where and (rest.startswith(("seq ", "ip access-group "))):
            held = self.sections[self.where]
            if rest.startswith("seq "):
                assert self.where.startswith("ip access-list "), line
                key = lambda x: x.split()[:2]
                assert not off or len(rest.split()) == 2
                assert rest.split()[2:3] != ["established"] and "log" not in rest
            else:
                assert self.where.startswith("interface vlan"), line
                name = rest.split()[2]
                assert off or f"ip access-list {name}" in self.sections, "no such list"
                key = lambda x: (x.split()[:2], x.split()[-1])
            left = [x for x in held if key(x) != key(rest)]
            assert not off or left != held, line
            self.sections[self.where] = left + ([] if off else [rest])
            if rest.startswith("seq "):
                # The switch keeps the rules of a list in the order of their numbers.
                self.sections[self.where].sort(key=lambda x: int(x.split()[1]))
            return
        if line.startswith("no ip access-list "):
            used = [
                k
                for k, v in self.sections.items()
                if any(x.startswith(f"ip access-group {rest.split()[-1]} ") for x in v)
            ]
            assert not used, "in use"
        if line.startswith("no interface port-channel "):
            # As the Dell role writes it, with a space. A port-channel in use stays.
            name = "interface port-channel" + line.split()[-1]
            assert not self.members(name), "still has members"
            del self.sections[name]
            return
        if line.startswith("interface port-channel") and line not in self.sections:
            self.sections[line] = ["no shutdown", "switchport access vlan 1"]
        ports = ("interface ethernet", "interface port-channel")
        if not self.where or not self.where.startswith(ports):
            return super().line(line)
        if line == "exit":
            self.where = None
            return
        held = self.sections[self.where]
        off, rest = line.startswith("no "), line.removeprefix("no ")
        if rest.startswith("channel-group"):
            joined = [x for x in held if x.startswith("channel-group")]
            if off:
                assert joined, "not a member"
                held[:] = [x for x in held if x not in (*joined, "no switchport")]
                held.append("switchport access vlan 1")
                return
            number, _, mode = rest.split()[1:]
            assert mode in ("on", "active", "passive") and not joined
            assert f"interface port-channel{number}" in self.sections
            # A port with VLANs of its own is refused.
            assert not any(x.startswith("switchport trunk") for x in held), held
            held[:] = [x for x in held if not x.startswith("switchport")]
            held += ["no switchport", rest]
            return
        assert not any(x.startswith("channel-group") for x in held) or rest in (
            "shutdown",
            "description",
        ), "a member takes its VLANs from the port-channel"
        if rest.startswith("spanning-tree "):
            # On a port: an edge port, and BPDU guard by "enable" or "disable".
            assert rest == "spanning-tree port type edge" or (
                not off and re.fullmatch(r"spanning-tree bpduguard (en|dis)able", rest)
            ), line
            stem = " ".join(rest.split()[:2])
            held[:] = [x for x in held if not x.startswith(stem)]
            if not off:
                held.append(rest)
            return
        allowed = "switchport trunk allowed vlan "
        if rest.startswith(allowed):
            # The list is added to, and taken from with "no".
            now = set()
            for x in held:
                if x.startswith(allowed):
                    now |= drivers.vlan_members(x.removeprefix(allowed))
            change = drivers.vlan_members(rest.removeprefix(allowed))
            mode = "switchport mode trunk" in held
            assert mode, "allowed VLANs need trunk mode"
            # A VLAN cannot be the access and a trunk VLAN of one port.
            access = next(
                (int(x.split()[-1]) for x in held if x.startswith("switchport access")),
                1,
            )
            assert off or access not in change
            now = now - change if off else now | change
            held[:] = [x for x in held if not x.startswith(allowed)]
            if now:
                held.append(allowed + drivers.vlan_text(now))
            return
        if rest.startswith("switchport mode "):
            assert not off
            if rest.endswith("access"):
                assert not any(x.startswith(allowed) for x in held)
            held[:] = [x for x in held if not x.startswith("switchport mode")]
            if rest.endswith("trunk"):
                held.append(rest)
            return
        if rest.startswith("switchport access vlan "):
            number = int(rest.split()[-1])
            for x in held:
                if x.startswith(allowed):
                    assert number not in drivers.vlan_members(x.removeprefix(allowed))
            held[:] = [x for x in held if not x.startswith("switchport access")]
            held.append(rest)
            return
        key = rest.split()[0]
        assert key in ("description", "shutdown", "mtu"), line
        held[:] = [x for x in held if x.removeprefix("no ").split()[0] != key]
        if key == "shutdown" or not off:
            held.append(line)

    def members(self, name):
        number = name.removeprefix("interface port-channel")
        return [
            k.removeprefix("interface ")
            for k, v in self.sections.items()
            if any(x.startswith(f"channel-group {number} ") for x in v)
        ]

    def take(self, line):
        if line == "end":
            self.where = None
        out = super().take(line)
        if self.where and self.where.startswith("interface ethernet"):
            self.prompt = "sw1(conf-if-eth1/1/5)# "
        return out


class SonicPorts(Sonic):
    def __init__(self, modes=True, **more):
        super().__init__(**more)
        mode = lambda m: {"mode": m} if modes else {}
        self.data["VLAN"].update(
            {"Vlan20": {"vlanid": "20"}, "Vlan21": {"vlanid": "21"}}
        )
        self.data["PORT"] = {
            "Ethernet4": {
                "admin_status": "up",
                "speed": "25000",
                "mtu": "9100",
                **mode("access"),
            },
            "Ethernet8": {"admin_status": "up", **mode("trunk")},
            "Ethernet12": {"admin_status": "down", **mode("routed")},
            "Ethernet16": {"admin_status": "up", **mode("routed")},
        }
        self.data["VLAN_MEMBER"] = {
            "Vlan10|Ethernet4": {"tagging_mode": "untagged"},
            "Vlan20|Ethernet8": {"tagging_mode": "tagged"},
            "Vlan21|Ethernet8": {"tagging_mode": "tagged"},
        }
        self.data["INTERFACE"] = {"Ethernet16": {}, "Ethernet16|10.9.9.1/30": {}}
        self.data["PORTCHANNEL_MEMBER"] = {}

    def config(self, w):
        ports, members = self.data["PORT"], self.data["VLAN_MEMBER"]
        if w[0] == "interface" and w[1] in ("startup", "shutdown"):
            ports[w[2]]["admin_status"] = "up" if w[1] == "startup" else "down"
        elif w[:2] == ["interface", "mtu"]:
            ports[w[2]]["mtu"] = str(int(w[3]))
        elif w[:2] == ["switchport", "mode"]:
            port = ports[w[3]]
            if "mode" not in port:
                return 2  # A release without the command.
            mine = [k for k in members if k.endswith("|" + w[3])]
            if w[2] == "access" and any(
                members[k]["tagging_mode"] == "tagged" for k in mine
            ):
                return 2
            port["mode"] = w[2]
        elif w[:2] == ["vlan", "member"]:
            untagged = "-u" in w
            number, port = [x for x in w[3:] if x != "-u"]
            key = f"Vlan{number}|{port}"
            if w[2] == "del":
                del members[key]
            else:
                assert "Vlan" + number in self.data["VLAN"] and key not in members
                mode = ports[port].get("mode")
                if mode == "routed" or (mode == "access" and not untagged):
                    return 2
                if untagged:
                    assert not any(
                        k.endswith("|" + port)
                        and members[k]["tagging_mode"] == "untagged"
                        for k in members
                    )
                members[key] = {"tagging_mode": "untagged" if untagged else "tagged"}
        else:
            return super().config(w)
        return 0


class ArubaPorts(ArubaOS):
    HEAD = r"(vlan \d+|interface \S+)$"

    def __init__(self, **more):
        super().__init__(**more)
        self.top = ["trunk 23-24 trk1 lacp"]
        self.sections = {
            "interface 6": ['name "Uplink to core"'],
            "interface 7": ["disable"],
            "vlan 1": ['name "DEFAULT_VLAN"', "no untagged 5-6", "untagged 1-4,7-24"],
            "vlan 10": [
                'name "OFFICE"',
                "untagged 5-6",
                "ip address 10.0.10.1 255.255.255.0",
            ],
            "vlan 20": ['name "VOICE"', "tagged 6,A1-A2"],
            "vlan 21": ["tagged 6"],
        }

    def line(self, line):
        off, rest = line.startswith("no "), line.removeprefix("no ")
        word = rest.split()[0]
        if not self.where and re.fullmatch(
            r"spanning-tree \d+ (admin-edge-port|bpdu-protection)", rest
        ):
            self.top = [x for x in self.top if x != rest] + ([] if off else [rest])
            return None
        if not self.where or word not in (
            "untagged",
            "tagged",
            "name",
            "enable",
            "disable",
        ):
            return super().line(line)
        port = rest.split()[-1]
        held = self.sections[self.where]
        if self.where.startswith("interface"):
            if word == "name":
                held[:] = [x for x in held if not x.startswith("name")]
                if not off:
                    held.append(rest)
            else:
                held[:] = [x for x in held if x != "disable"]
                if word == "disable":
                    held.append("disable")
            return
        if word == "name":
            return super().line(line)

        def take(section, kind):
            rows = self.sections[section]
            for x in list(rows):
                if x.split()[0] == kind:
                    left = [p for p in ports(x) if p != port]
                    rows.remove(x)
                    if left:
                        rows.append(f"{kind} " + ",".join(left))

        if off:
            assert port in members(self, self.where, word), line
            others = [
                s
                for s in self.sections
                if s.startswith("vlan")
                and s != self.where
                and (
                    port in members(self, s, "tagged")
                    or port in members(self, s, "untagged")
                )
            ]
            assert others, "a port stays in one VLAN"
            take(self.where, word)
            return
        if word == "untagged":
            for section in self.sections:
                if section.startswith("vlan"):
                    take(section, "untagged")
        take(self.where, "tagged")
        take(self.where, "untagged")
        held.append(f"{word} {port}")


def ports(line):
    out = []
    for item in line.split(None, 1)[1].split(","):
        a, _, b = item.partition("-")
        if b and a.isdecimal():
            out += [str(n) for n in range(int(a), int(b) + 1)]
        elif b:
            out += [a[0] + str(n) for n in range(int(a[1:]), int(b[1:]) + 1)]
        else:
            out.append(a)
    return out


def members(switch, section, kind):
    return [
        p for x in switch.sections[section] if x.split()[0] == kind for p in ports(x)
    ]


SWITCHES = {x.platform: x for x in (JunosPorts, OS10Ports, SonicPorts, ArubaPorts)}


@pytest.fixture
def job(use):  # noqa: F811
    def send(switch, port=None, kind="read", **more):
        use(switch)
        transport = httpx.MockTransport(switch) if switch.platform == "aoss" else None
        return asyncio.run(
            drivers.port_job(
                switch.platform,
                ADDRESS,
                ACCOUNT,
                {
                    "kind": kind,
                    "port": port or PORTS[switch.platform],
                    "host_key": HOST_KEY,
                    **more,
                },
                transport,
            )
        )

    return send


def change(job, switch, port=None, **values):
    before = job(switch, port)["config"]
    after = drivers.port_settled(switch.platform, {**before, **values})
    done = job(switch, port, "apply", before=before, after=after)
    return before, after, done


@pytest.mark.parametrize("platform", ALL)
def test_read_an_access_port_and_a_trunk(job, platform):
    switch = SWITCHES[platform]()
    c = job(switch)
    assert c["code"] == "read"
    c = c["config"]
    assert (c["mode"], c["access_vlan"], c["enabled"]) == ("access", 10, True)
    assert c["description"] == (None if platform == "sonic" else "")
    assert c["voice_vlan"] is None and c["speed"] is None and c["channel"] is None
    trunk = {
        "junos": "ge-0/0/6",
        "os10": "ethernet1/1/6",
        "sonic": "Ethernet8",
        "aoss": "6",
    }
    t = job(switch, trunk[platform])["config"]
    assert t["mode"] == "trunk" and t["allowed_vlans"] == "20-21"
    # SONiC keeps a trunk without an untagged VLAN.
    assert t["native_vlan"] == (None if platform == "sonic" else 10)
    if platform != "sonic":
        assert t["description"] == "Uplink to core"
    assert not switch.sent


@pytest.mark.parametrize("platform", ALL)
def test_change_an_access_port_and_put_it_back(job, platform):
    switch = SWITCHES[platform]()
    text = {} if platform == "sonic" else {"description": "Printer room 2"}
    before, after, done = change(job, switch, access_vlan=20, enabled=False, **text)
    assert done == {"code": "applied", "config": after}, switch.sent
    assert after["access_vlan"] == after["native_vlan"] == 20
    again = job(switch, None, "apply", before=before, after=after)
    assert again["code"] == "changed"
    back = job(switch, None, "apply", before=after, after=before)
    assert back == {"code": "applied", "config": before}
    same = job(switch, None, "apply", before=before, after=before)
    assert same["code"] == "unchanged"


@pytest.mark.parametrize("platform", ALL)
def test_access_to_trunk_and_back(job, platform):
    switch = SWITCHES[platform]()
    before, after, done = change(job, switch, mode="trunk", allowed_vlans="10,20-21")
    # The untagged VLAN stays what it was and is not also carried tagged.
    assert done == {"code": "applied", "config": after}, switch.sent
    assert (after["native_vlan"], after["allowed_vlans"]) == (10, "20-21")
    _, wider, done = change(job, switch, native_vlan=20, allowed_vlans="10,21")
    assert done["code"] == "applied", switch.sent
    assert (wider["native_vlan"], wider["allowed_vlans"]) == (20, "10,21")
    _, flat, done = change(job, switch, mode="access", access_vlan=10)
    assert done["code"] == "applied", switch.sent
    assert flat == before


def test_lines_are_the_documented_ones():
    lines = drivers.port_lines
    access = lambda p, **v: drivers.port_settled(
        p, {**drivers.port_defaults(p), "mode": "access", "access_vlan": 10, **v}
    )
    trunk = lambda p: access(p, mode="trunk", native_vlan=10, allowed_vlans="20-21")
    assert lines("os10", "ethernet1/1/5", access("os10"), trunk("os10")) == [
        "interface ethernet1/1/5",
        " switchport mode trunk",
        " switchport trunk allowed vlan 20-21",
    ]
    assert lines(
        "os10", "ethernet1/1/5", trunk("os10"), access("os10", enabled=False)
    ) == [
        "interface ethernet1/1/5",
        " no switchport trunk allowed vlan 20-21",
        " switchport mode access",
        " shutdown",
    ]
    family = "interfaces ge-0/0/5 unit 0 family ethernet-switching"
    assert lines("junos", "ge-0/0/5", access("junos"), trunk("junos")) == [
        f"delete {family} vlan members",
        f"set {family} interface-mode trunk",
        "set interfaces ge-0/0/5 native-vlan-id 10",
        f"set {family} vlan members 10",
        f"set {family} vlan members 20",
        f"set {family} vlan members 21",
    ]
    assert lines(
        "junos", "ge-0/0/5", trunk("junos"), access("junos", description="Desk 5")
    ) == [
        'set interfaces ge-0/0/5 description "Desk 5"',
        f"delete {family} vlan members",
        f"set {family} interface-mode access",
        "delete interfaces ge-0/0/5 native-vlan-id",
        f"set {family} vlan members 10",
    ]
    assert lines("sonic", "Ethernet4", access("sonic"), trunk("sonic")) == [
        "sudo config switchport mode trunk Ethernet4",
        "sudo config vlan member add 20 Ethernet4",
        "sudo config vlan member add 21 Ethernet4",
    ]
    assert lines(
        "sonic",
        "Ethernet4",
        access("sonic"),
        access("sonic", access_vlan=20, enabled=False),
    ) == [
        "sudo config vlan member del 10 Ethernet4",
        "sudo config vlan member add -u 20 Ethernet4",
        "sudo config interface shutdown Ethernet4",
    ]
    assert lines("aoss", "5", access("aoss"), trunk("aoss")) == [
        "vlan 20", " tagged 5", "exit", "vlan 21", " tagged 5", "exit",
    ]  # fmt: skip
    assert lines("aoss", "5", trunk("aoss"), access("aoss", access_vlan=20, description="Desk 5")) == [
        "interface 5", ' name "Desk 5"', "exit",
        "vlan 20", " untagged 5", "exit", "vlan 21", " no tagged 5", "exit",
    ]  # fmt: skip
    for platform, port in PORTS.items():
        assert drivers.port_name(platform, port) == port
        for bad in ("Vlan10", "irb.10", "vlan 10", "5; reload", "Trk1", "lo0.0", ""):
            assert drivers.port_name(platform, bad) is None


def test_what_stratum_cannot_tell_is_left_alone(job):
    switch = JunosPorts()
    read = lambda port: job(switch, port)["config"]
    assert read("ge-0/0/7")["mode"] == "routed"
    assert read("ge-0/0/8")["channel"] == "ae0"
    # A port of an interface range, a VLAN nobody defined, a port without switching.
    for port in ("ge-0/0/12", "ge-0/0/9", "ge-0/0/3"):
        c = read(port)
        assert c["mode"] == "other", port
        assert not drivers.other_port_valid("junos", c, {**c, "mode": "access"})
        assert drivers.other_port_valid("junos", c, {**c, "description": "x"})
    assert "mode" not in port_config.editable("junos", read("ge-0/0/12"))
    assert job(OS10Ports(), "ethernet1/1/7")["config"]["mode"] == "routed"
    old = SonicPorts(modes=False)
    # Before SONiC 202311 a port has no mode to set, so only on and off is offered.
    c = job(old)["config"]
    assert c["mode"] == "other" and c["enabled"]
    assert job(SonicPorts(), "Ethernet16")["config"]["mode"] == "routed"
    assert job(ArubaPorts(), "23")["config"]["channel"] == "trk1"
    assert job(ArubaPorts(), "A2")["config"]["allowed_vlans"] == "20"
    assert job(ArubaPorts(), "7")["config"]["enabled"] is False


@pytest.mark.parametrize("platform", ALL)
def test_a_refused_line_leaves_the_port_as_it_was(job, platform):
    switch = SWITCHES[platform](refuse="2[01]")
    kept = job(switch)["config"]
    _, _, done = change(job, switch, mode="trunk", allowed_vlans="20-21")
    assert done["code"] in ("rejected", "reverted"), done
    assert done["config"] == kept


def test_junos_takes_a_cut_off_change_back(job):
    """Every Junos change is committed with a timer, so a link is guarded."""
    switch = JunosPorts(lost=True)
    before = job(switch, "ge-0/0/6")["config"]
    after = drivers.port_settled("junos", {**before, "allowed_vlans": "20"})
    done = job(switch, "ge-0/0/6", "apply", before=before, after=after, undo="must")
    assert "commit confirmed 3" not in switch.sent  # commits are not counted as lines
    assert done["undo"] == "armed" and done["code"] != "applied"
    assert switch.before is not None  # The switch still holds the way back.
    for platform in ("os10", "sonic", "aoss"):
        other = SWITCHES[platform]()
        b = job(other)["config"]
        a = drivers.port_settled(platform, {**b, "enabled": False})
        out = job(other, None, "apply", before=b, after=a, undo="must")
        assert out["code"] == "no_undo" and not other.sent


@pytest.mark.parametrize("platform", ALL)
def test_bounce(job, platform, monkeypatch):
    monkeypatch.setattr(drivers, "BOUNCE_WAIT", 0)
    switch = SWITCHES[platform]()
    before = job(switch)["config"]
    done = job(switch, None, "bounce")
    assert done == {"code": "applied", "config": before}
    words = ("disable", "enable", "shutdown", "startup")
    # Off, and on again.
    assert sum(any(w in x for w in words) for x in switch.sent) == 2


@pytest.mark.parametrize("platform", ALL)
def test_review_in_the_console(client, platform):
    login(client)
    port = PORTS[platform]
    uid = ready(client, platform, [{"port": port, "vlan": "10"}])
    view = client.get(f"/devices/{uid}/port-config", params={"port": port}).json()
    assert view["supported"] and not view["blocked"]
    assert ("description" in view["features"]) is (platform != "sonic")
    before = drivers.port_settled(
        platform,
        {
            **drivers.port_defaults(platform),
            "mode": "access",
            "access_vlan": 10,
        },
    )
    plan = lambda **s: port_config.plan(
        platform, port, {}, before, port_config.Settings(**s), vlans=[10, 20, 21]
    )
    made = plan(mode="trunk", allowed_vlans="10,20-21")
    assert made["after"]["native_vlan"] == 10
    assert made["after"]["allowed_vlans"] == "20-21"
    assert [c["field"] for c in made["changes"]] == [
        "mode",
        "native_vlan",
        "allowed_vlans",
    ][::1] or [c["field"] for c in made["changes"]] == ["mode", "allowed_vlans"]
    assert made["lines"]
    with pytest.raises(Exception, match="at least one allowed VLAN"):
        plan(mode="trunk", allowed_vlans="10")
    if platform == "junos":
        assert (
            plan(mode="trunk", allowed_vlans="all")["after"]["allowed_vlans"] == "all"
        )
    else:
        with pytest.raises(Exception, match="List the VLANs"):
            plan(mode="trunk", allowed_vlans="all")


def test_edge_port_and_bpdu_guard(job):
    """OS10 and ArubaOS-Switch, each in the words of its own guide."""
    said = {
        "os10": (
            ["spanning-tree port type edge", "spanning-tree bpduguard enable"],
            ["no spanning-tree port type edge", "spanning-tree bpduguard disable"],
        ),
        "aoss": (
            ["spanning-tree 5 admin-edge-port", "spanning-tree 5 bpdu-protection"],
            [
                "no spanning-tree 5 admin-edge-port",
                "no spanning-tree 5 bpdu-protection",
            ],
        ),
    }
    for platform, (on, off) in said.items():
        switch = SWITCHES[platform]()
        before, after, done = change(job, switch, edge=True, bpdu_guard="on")
        assert (before["edge"], before["bpdu_guard"]) == (False, "off"), platform
        assert done == {"code": "applied", "config": after}, switch.sent
        assert all(line in switch.sent for line in on), switch.sent
        del switch.sent[:]
        _, back, done = change(job, switch, edge=False, bpdu_guard="off")
        assert done == {"code": "applied", "config": back} and back == before
        assert all(line in switch.sent for line in off), switch.sent
        # On or off: one port has no "as the switch decides" here.
        assert not drivers.port_valid(
            platform, after, {**after, "bpdu_guard": "default"}
        )
    for platform in ("junos", "sonic"):
        assert job(SWITCHES[platform]())["config"]["edge"] is None
    # A list of ports on one line, as ArubaOS-Switch writes them.
    switch = SWITCHES["aoss"]()
    switch.top.append("spanning-tree 1-8 admin-edge-port bpdu-protection")
    held = job(switch)["config"]
    assert (held["edge"], held["bpdu_guard"]) == (True, "on")
    switch.top[-1] = "spanning-tree 9-24 admin-edge-port"
    assert job(switch)["config"]["edge"] is False


def test_mtu(job):
    """A number everywhere; back to the switch default only where the vendor says how."""
    from test_port_config import NX_ALL, XE_1712, Catalyst, Cli
    from test_port_config import job as plain

    was = {"junos": "default", "os10": "default", "sonic": 9100}
    for platform, old in was.items():
        switch = SWITCHES[platform]()
        before, after, done = change(job, switch, mtu=9000)
        assert before["mtu"] == old, platform
        assert done == {"code": "applied", "config": after}, switch.sent
        assert after["mtu"] == 9000
        line = {
            "junos": "set interfaces ge-0/0/5 mtu 9000",
            "os10": "mtu 9000",
            "sonic": "sudo config interface mtu Ethernet4 9000",
        }[platform]
        assert line in switch.sent, switch.sent
        back = drivers.port_settled(platform, {**after, "mtu": "default"})
        assert drivers.other_port_valid(platform, after, back) is (platform != "sonic")
        assert not drivers.port_valid(platform, after, {**after, "mtu": 900})
        assert not drivers.port_valid(platform, after, {**after, "mtu": "9000"})
    switch = SWITCHES["junos"]()
    _, after, _ = change(job, switch, mtu=9000)
    _, after, done = change(job, switch, mtu="default")
    assert done["code"] == "applied" and "delete interfaces ge-0/0/5 mtu" in switch.sent
    assert job(SWITCHES["aoss"]())["config"]["mtu"] is None

    nexus = Cli("nxos", "Ethernet1/5", [*NX_ALL, "mtu 1500"])
    before = plain("nxos", "Eth1/5", nexus.nxapi)["config"]
    assert before["mtu"] == 1500
    after = dict(before, mtu=9216)
    done = plain("nxos", "Eth1/5", nexus.nxapi, "apply", before=before, after=after)
    assert done == {"code": "applied", "config": after} and nexus.sent == ["mtu 9216"]
    assert not drivers.port_valid("nxos", after, dict(after, mtu="default"))

    cat = Catalyst(XE_1712)
    before = plain("iosxe", "Gi1/0/5", cat, release="17.12.4")["config"]
    assert before["mtu"] == "default"
    after = dict(before, mtu=9000)
    done = plain(
        "iosxe", "Gi1/0/5", cat, "apply", before=before, after=after, release="17.12.4"
    )
    assert done == {"code": "applied", "config": after}
    assert cat.entry["mtu"] == 9000
    done = plain(
        "iosxe", "Gi1/0/5", cat, "apply", before=after, after=before, release="17.12.4"
    )
    assert done["code"] == "applied" and "mtu" not in cat.entry
    assert drivers.port_lines("iosxe", "Gi1/0/5", before, after) == [
        "interface Gi1/0/5",
        " mtu 9000",
    ]
    for platform in ("ios", "eos", "aoscx", "cbs", "fortiswitch", "aoss"):
        assert "mtu" not in drivers.PORT_FEATURES[platform]


def test_mtu_in_the_review():
    before = drivers.port_settled(
        "sonic", {**drivers.port_defaults("sonic"), "access_vlan": 10, "mtu": 9100}
    )
    plan = lambda p, b, **s: port_config.plan(
        p, PORTS[p], {}, b, port_config.Settings(**s), vlans=[10]
    )
    made = plan("sonic", before, mtu=1500)
    assert made["lines"] == ["sudo config interface mtu Ethernet4 1500"]
    assert any("other end" in w for w in made["warnings"])
    with pytest.raises(Exception, match="needs a number"):
        plan("sonic", before, mtu="default")
    with pytest.raises(Exception, match="1280 to 9216"):
        plan("sonic", before, mtu=600)
    junos = drivers.port_settled(
        "junos", {**drivers.port_defaults("junos"), "access_vlan": 10, "mtu": 9000}
    )
    assert plan("junos", junos, mtu="default")["after"]["mtu"] == "default"


# ---------------------------------------------------------------- port-channels


@pytest.fixture
def whole(use):  # noqa: F811
    """A job on the whole switch, as the Configure page sends it."""

    def send(switch, topic=None, before=None, after=None):
        use(switch)
        task = {"op": "read", "kind": "switch"}
        if topic:
            task.update(
                op="apply", topic=topic, before=before, after=after, undo="skip"
            )
        return asyncio.run(
            drivers.port_run(
                switch.platform,
                ADDRESS,
                ACCOUNT,
                {"port": drivers.SWITCH, "host_key": HOST_KEY, **task},
                None,
            )
        )

    return send


def test_os10_port_channels(whole):
    switch = OS10Ports()
    start = whole(switch)["settings"]
    assert start["lags"] == [
        {
            "id": 3,
            "description": "To the firewall",
            "lacp": "active",
            "members": ["ethernet1/1/10"],
            "mode": "trunk",
            "access_vlan": 10,
            "native_vlan": 10,
            "allowed_vlans": "20",
        }
    ]
    ports = {p["name"]: p for p in start["ports"]}
    assert ports["ethernet1/1/10"]["channel"] == 3
    assert ports["ethernet1/1/8"] == {
        "name": "ethernet1/1/8",
        "mode": "access",
        "channel": None,
        "enabled": True,
    }
    assert ports["ethernet1/1/7"]["mode"] == "routed"
    new = {
        "id": 5,
        "description": "Storage",
        "lacp": "active",
        "members": ["ethernet1/1/8", "ethernet1/1/9"],
        "mode": "trunk",
        "access_vlan": 10,
        "native_vlan": 10,
        "allowed_vlans": "20-21",
    }
    assert drivers.switch_valid("os10", "lags", {}, new)
    assert drivers.switch_lines("os10", "lags", {}, new) == [
        "interface port-channel5",
        " description Storage",
        " switchport mode trunk",
        " switchport access vlan 10",
        " switchport trunk allowed vlan 20-21",
        " no shutdown",
        "exit",
        "interface ethernet1/1/8",
        " channel-group 5 mode active",
        " no shutdown",
        "exit",
        "interface ethernet1/1/9",
        " channel-group 5 mode active",
        " no shutdown",
        "exit",
    ]
    done = whole(switch, "lags", {}, new)
    assert done["code"] == "applied", (done, switch.sent)
    assert new in whole(switch)["settings"]["lags"]
    # One port leaves, and is shut so that two cables cannot form a loop.
    fewer = {**new, "members": ["ethernet1/1/8"], "description": ""}
    assert drivers.switch_lines("os10", "lags", new, fewer) == [
        "interface ethernet1/1/9",
        " shutdown",
        " no channel-group",
        "exit",
        "interface port-channel5",
        " no description",
        "exit",
    ]
    assert whole(switch, "lags", new, fewer)["code"] == "applied"
    held = switch.sections["interface ethernet1/1/9"]
    assert "shutdown" in held and "channel-group 5 mode active" not in held
    # Its VLANs are changed as those of a port.
    assert not drivers.switch_valid("os10", "lags", fewer, {**fewer, "mode": "access"})
    assert drivers.switch_lines("os10", "lags", fewer, {}) == [
        "interface ethernet1/1/8",
        " shutdown",
        " no channel-group",
        "exit",
        "no interface port-channel 5",
    ]
    assert whole(switch, "lags", fewer, {})["code"] == "applied"
    end = whole(switch)["settings"]
    assert end["lags"] == start["lags"]
    for bad in (
        {**new, "id": 129},
        {**new, "members": ["ethernet1/1/8; reload"]},
        {**new, "lacp": "auto"},
        {**new, "description": "x\ny"},
    ):
        assert not drivers.switch_valid("os10", "lags", {}, bad), bad
    # A port that joined something else since the review is not taken.
    taken = {**new, "members": ["ethernet1/1/10"]}
    assert whole(switch, "lags", {}, taken)["code"] == "changed"


def test_os10_port_channel_settings_and_refusal(whole, job):
    switch = OS10Ports()
    _, after, done = change(job, switch, "port-channel3", allowed_vlans="20-21")
    assert done == {"code": "applied", "config": after}, switch.sent
    assert switch.sent[0] == "interface port-channel3"
    # The switch refuses the second member: the first is taken out again.
    switch = OS10Ports(refuse="ethernet1/1/9")
    start = whole(switch)["settings"]
    new = {
        "id": 5,
        "description": "",
        "lacp": "on",
        "members": ["ethernet1/1/8", "ethernet1/1/9"],
        "mode": "access",
        "access_vlan": 20,
        "native_vlan": 20,
        "allowed_vlans": "none",
    }
    done = whole(switch, "lags", {}, new)
    # The way back needs that port too, so Stratum says that part of it stayed.
    assert done["code"] == "partial", done
    left = next(x for x in whole(switch)["settings"]["lags"] if x["id"] == 5)
    assert left["members"] == [] and len(start["lags"]) == 1
    assert "shutdown" in switch.sections["interface ethernet1/1/8"]


def test_os10_port_channel_from_the_form():
    import switch_config

    state = {
        "ports": [
            {
                "name": f"ethernet1/1/{n}",
                "mode": "access",
                "channel": None,
                "enabled": True,
            }
            for n in (8, 9)
        ],
        "lags": [],
    }
    form = switch_config.LagForm(
        id=5,
        members=["ethernet1/1/9", "ethernet1/1/8"],
        lacp="active",
        mode="trunk",
        native_vlan=10,
        allowed_vlans="10,20-21",
    )
    item = switch_config._lag_item("os10", state, form, {})
    assert (item["native_vlan"], item["allowed_vlans"]) == (10, "20-21")
    assert item["access_vlan"] == 10 and drivers.switch_valid("os10", "lags", {}, item)
    for bad in ("all", "10"):
        with pytest.raises(Exception, match="VLAN"):
            switch_config._lag_item(
                "os10", state, form.model_copy(update={"allowed_vlans": bad}), {}
            )
    one = switch_config._lag_item(
        "os10", state, form.model_copy(update={"mode": "access", "access_vlan": 20}), {}
    )
    assert (one["access_vlan"], one["native_vlan"], one["allowed_vlans"]) == (
        20,
        20,
        "none",
    )
    with pytest.raises(Exception, match="1 to 128"):
        switch_config._lag_item("os10", state, form.model_copy(update={"id": 200}), {})


def test_junos_port_channels(whole, job):
    switch = JunosPorts()
    family = "set interfaces {} unit 0 family ethernet-switching"
    switch.running += [
        "set chassis aggregated-devices ethernet device-count 2",
        'set interfaces ae0 description "To the firewall"',
        "set interfaces ae0 aggregated-ether-options lacp active",
        family.format("ae0") + " interface-mode trunk",
        family.format("ae0") + " vlan members VOICE",
        "set interfaces ae1 unit 0 family inet address 10.8.8.1/30",
        family.format("ge-0/0/20") + " interface-mode access",
        family.format("ge-0/0/21") + " interface-mode access",
    ]
    start = whole(switch)["settings"]
    first = start["lags"][0]
    assert first == {
        "id": 0,
        "description": "To the firewall",
        "lacp": "active",
        "members": ["ge-0/0/8"],
        "mode": "trunk",
        "access_vlan": 1,
        "native_vlan": None,
        "allowed_vlans": "20",
    }
    assert start["lags"][1]["mode"] == "routed" and start["lag_count"] == 2
    ports = {p["name"]: p for p in start["ports"]}
    assert ports["ge-0/0/8"]["channel"] == 0 and ports["ge-0/0/20"]["channel"] is None
    assert "ae0" not in ports
    new = {
        "id": 4,
        "description": "Storage",
        "lacp": "active",
        "members": ["ge-0/0/20", "ge-0/0/21"],
        "mode": "trunk",
        "access_vlan": 10,
        "native_vlan": 10,
        "allowed_vlans": "20-21",
    }
    assert drivers.switch_valid("junos", "lags", {}, new)
    unit = "interfaces ae4 unit 0 family ethernet-switching"
    assert drivers.switch_lines("junos", "lags", {}, new) == [
        'set interfaces ae4 description "Storage"',
        "set interfaces ae4 aggregated-ether-options lacp active",
        f"set {unit} interface-mode trunk",
        "set interfaces ae4 native-vlan-id 10",
        f"set {unit} vlan members 10",
        f"set {unit} vlan members 20",
        f"set {unit} vlan members 21",
        "delete interfaces ge-0/0/20 unit 0",
        "set interfaces ge-0/0/20 ether-options 802.3ad ae4",
        "delete interfaces ge-0/0/21 unit 0",
        "set interfaces ge-0/0/21 ether-options 802.3ad ae4",
    ]
    # Room for ae4 is made, and never taken away: with room it is left alone.
    room = "set chassis aggregated-devices ethernet device-count 5"
    assert drivers.switch_room("junos", start, "lags", {}, new) == [room]
    assert drivers.switch_room("junos", {"lag_count": 8}, "lags", {}, new) == []
    assert (
        drivers.switch_room("junos", start, "lags", new, {**new, "description": ""})
        == []
    )
    done = whole(switch, "lags", {}, new)
    assert done["code"] == "applied", (done, switch.sent)
    assert switch.sent[0] == room
    now = whole(switch)["settings"]
    assert new in now["lags"] and now["lag_count"] == 5
    fewer = {**new, "members": ["ge-0/0/20"]}
    assert drivers.switch_lines("junos", "lags", new, fewer) == [
        "delete interfaces ge-0/0/21 ether-options 802.3ad",
        "set interfaces ge-0/0/21 disable",
    ]
    assert whole(switch, "lags", new, fewer)["code"] == "applied"
    # Its VLANs are those of a port.
    _, after, done = change(job, switch, "ae4", allowed_vlans="20")
    assert done == {"code": "applied", "config": after}
    fewer = {**fewer, "allowed_vlans": "20"}
    assert drivers.switch_lines("junos", "lags", fewer, {}) == [
        "delete interfaces ge-0/0/20 ether-options 802.3ad",
        "set interfaces ge-0/0/20 disable",
        "delete interfaces ae4",
    ]
    assert whole(switch, "lags", fewer, {})["code"] == "applied"
    end = whole(switch)["settings"]
    assert end["lags"] == start["lags"] and end["lag_count"] == 5
    static = {**new, "lacp": "on", "id": 0}
    assert not any(
        "lacp" in x for x in drivers.switch_lines("junos", "lags", {}, static)
    )
    for bad in (
        {**new, "id": 128},
        {**new, "id": -1},
        {**new, "members": ["ae0"]},
        {**new, "members": ['ge-0/0/20" ; x']},
    ):
        assert not drivers.switch_valid("junos", "lags", {}, bad), bad


def test_junos_port_channel_from_the_form():
    import switch_config

    state = {
        "ports": [
            {"name": f"ge-0/0/{n}", "mode": "access", "channel": None, "enabled": True}
            for n in (20, 21)
        ],
        "lags": [],
        "lag_count": 0,
    }
    form = switch_config.LagForm(
        id=0, members=["ge-0/0/20"], lacp="on", mode="trunk", allowed_vlans="all"
    )
    item = switch_config._lag_item("junos", state, form, {})
    assert item["id"] == 0 and item["allowed_vlans"] == "all"
    assert drivers.switch_valid("junos", "lags", {}, item)
    with pytest.raises(Exception, match="1 to 128"):
        switch_config._lag_item("os10", state, form, {})


def test_os10_spanning_tree(whole):
    switch = OS10Ports()
    start = whole(switch)["settings"]
    # Nothing in the configuration: Rapid PVST+ with the normal priority everywhere.
    assert start["stp"] == {"mode": "rapid-pvst", "priority": 32768, "vlans": []}
    root = {
        "mode": "rapid-pvst",
        "priority": 32768,
        "vlans": [{"vlans": "10,20", "priority": 4096}],
    }
    assert drivers.switch_lines("os10", "stp", start["stp"], root) == [
        "spanning-tree vlan 10,20 priority 4096"
    ]
    assert whole(switch, "stp", start["stp"], root)["code"] == "applied"
    assert whole(switch)["settings"]["stp"] == root
    # One tree for all VLANs: the mode, and its own priority said with it.
    one = {**root, "mode": "rstp", "priority": 8192}
    assert drivers.switch_lines("os10", "stp", root, one) == [
        "spanning-tree mode rstp",
        "spanning-tree rstp priority 8192",
    ]
    assert whole(switch, "stp", root, one)["code"] == "applied"
    plain = {**one, "priority": 32768}
    assert drivers.switch_lines("os10", "stp", one, plain) == [
        "no spanning-tree rstp priority"
    ]
    assert whole(switch, "stp", one, plain)["code"] == "applied"
    mst = {**plain, "mode": "mst", "priority": 4096}
    assert drivers.switch_lines("os10", "stp", plain, mst) == [
        "spanning-tree mode mst",
        "spanning-tree mst 0 priority 4096",
    ]
    assert whole(switch, "stp", plain, mst)["code"] == "applied"
    # Back to one tree for each VLAN: the priority of the switch is not said.
    back = {"mode": "rapid-pvst", "priority": 32768, "vlans": []}
    now = whole(switch)["settings"]["stp"]
    assert now == mst
    assert not drivers.switch_valid("os10", "stp", now, {**now, "mode": "pvst"})
    assert not drivers.switch_valid("os10", "stp", now, {**now, "priority": 100})
    assert drivers.switch_lines("os10", "stp", root, back) == [
        "no spanning-tree vlan 10,20 priority"
    ]
    # A switch with spanning tree turned off is shown and left alone.
    off = OS10Ports()
    off.top.append("spanning-tree disable")
    assert whole(off)["settings"]["stp"]["mode"] == "disabled"
    held = whole(off)["settings"]["stp"]
    assert not drivers.switch_valid("os10", "stp", held, {**held, "priority": 4096})


def test_os10_spanning_tree_from_the_form():
    import switch_config

    before = {"mode": "rstp", "priority": 8192, "vlans": []}
    form = switch_config.StpForm(mode="rapid-pvst", priority=8192, vlans=[])
    item = switch_config._stp_item("os10", {}, form, before)
    assert item == {"mode": "rapid-pvst", "priority": 32768, "vlans": []}
    assert drivers.switch_lines("os10", "stp", before, item) == [
        "spanning-tree mode rapid-pvst"
    ]
    kept = switch_config._stp_item(
        "os10", {}, switch_config.StpForm(mode="mst", priority=4096, vlans=[]), before
    )
    assert kept["priority"] == 4096


def test_os10_access_lists(whole):
    switch = OS10Ports()
    switch.sections["ip access-list OLD"] = [
        "seq 10 permit tcp any 10.0.10.0/24 eq 443",
        "seq 20 deny ip any any count",
    ]
    switch.sections["ip access-list GUESTS"] = [
        "seq 10 deny ip 10.0.30.0/24 10.0.10.0/24",
        "seq 20 permit udp any host 10.0.10.5 range 67 68",
        "seq 30 permit ip any any",
    ]
    switch.sections["interface vlan10"].append("ip access-group GUESTS in")
    start = whole(switch)["settings"]
    lists = {a["name"]: a for a in start["acls"]}
    # A rule with a word Stratum has no field for: the list is shown and left alone.
    assert lists["OLD"] == {"name": "OLD", "rules": None, "count": 2}
    assert [r["seq"] for r in lists["GUESTS"]["rules"]] == [10, 20, 30]
    assert lists["GUESTS"]["rules"][1] | {"seq": 0} == {
        "seq": 0,
        "action": "permit",
        "protocol": "udp",
        "source": "any",
        "destination": "10.0.10.5/32",
        "port": "67-68",
        "established": False,
        "log": False,
    }
    vlan10 = next(r for r in start["interfaces"] if r["name"] == "vlan10")
    assert vlan10["acl_in"] == "GUESTS" and vlan10["acl_out"] == ""
    rule = lambda seq, **more: {
        "seq": seq,
        "action": "permit",
        "protocol": "ip",
        "source": "any",
        "destination": "any",
        "port": "",
        "established": False,
        "log": False,
        **more,
    }
    new = {
        "name": "PRINTERS",
        "count": 2,
        "rules": [
            rule(10, protocol="tcp", destination="10.0.10.9/32", port="9100"),
            rule(20, action="deny"),
        ],
    }
    assert drivers.switch_valid("os10", "acls", {}, new)
    assert drivers.switch_lines("os10", "acls", {}, new) == [
        "ip access-list PRINTERS",
        " seq 10 permit tcp any host 10.0.10.9 eq 9100",
        " seq 20 deny ip any any",
        "exit",
    ]
    assert whole(switch, "acls", {}, new)["code"] == "applied"
    # A list in use is changed with everything allowed for a moment.
    more = {
        **new,
        "count": 3,
        "rules": [*new["rules"][:1], rule(15, protocol="icmp"), new["rules"][1]],
    }
    assert drivers.switch_lines("os10", "acls", new, more) == [
        "ip access-list PRINTERS",
        " seq 1 permit ip 0.0.0.0/1 any",
        " seq 2 permit ip 128.0.0.0/1 any",
        " seq 15 permit icmp any any",
        " no seq 1",
        " no seq 2",
        "exit",
    ]
    assert whole(switch, "acls", new, more)["code"] == "applied"
    # On the VLAN's interface, and off again.
    bound = {**vlan10, "acl_out": "PRINTERS"}
    assert drivers.switch_valid("os10", "interfaces", vlan10, bound)
    assert drivers.switch_lines("os10", "interfaces", vlan10, bound) == [
        "interface vlan10",
        " ip access-group PRINTERS out",
        "exit",
    ]
    assert whole(switch, "interfaces", vlan10, bound)["code"] == "applied"
    assert whole(switch, "interfaces", bound, vlan10)["code"] == "applied"
    assert drivers.switch_lines("os10", "acls", more, {}) == [
        "no ip access-list PRINTERS"
    ]
    assert whole(switch, "acls", more, {})["code"] == "applied"
    assert whole(switch)["settings"] == start
    for bad in (
        {**new, "rules": [rule(10, log=True)], "count": 1},
        {**new, "rules": [rule(10, protocol="tcp", established=True)], "count": 1},
        {**new, "name": "x y"},
        {**new, "rules": [rule(2)], "count": 1},
    ):
        assert not drivers.switch_valid("os10", "acls", {}, bad), bad
    # The other four have no access lists here, on an interface either.
    row = {**vlan10, "name": "irb.10", "acl_in": "GUESTS"}
    assert not drivers.switch_valid("junos", "interfaces", {**row, "acl_in": ""}, row)
