"""Copy the firewall's switch port to the box: port mirrors (SPAN) on every platform, what
the review refuses and warns about, and whether the copy arrives. Simulated switches only."""

import asyncio
import copy
import json
import re

import httpx
import pytest

import db
import drivers
import packet_probe
import port_mirror
from test_app import login
from test_approvals import answer, requests, team  # noqa: F401
from test_decrypted import intake
from test_fortinet import GATE, SW1, TOKEN, Gate
from test_port_config import ACCOUNT, ADDRESS, fast  # noqa: F401
from test_switch_config import HOST_KEY, Switch, job, opened, shell, work  # noqa: F401
from test_switch_vendors import ArubaOS, Business, Junos
from test_unifi_config import Way, allow, ready
from test_unifi_config import work as send_unifi

PLAIN = ("iosxe", "ios", "nxos", "eos", "aoscx")
NAMES = {
    "iosxe": "GigabitEthernet1/0/{}",
    "ios": "GigabitEthernet1/0/{}",
    "nxos": "Ethernet1/{}",
    "eos": "Ethernet{}",
    "aoscx": "1/1/{}",
    "cbs": "GigabitEthernet{}",
    "aoss": "{}",
    "junos": "ge-0/0/{}",
    "fortiswitch": "port{}",
    "unifi-device": "Port {}",
}
ALL = tuple(p for p, t in drivers.SWITCH_TOPICS.items() if "mirrors" in t)


class Cbs(Business):
    def line(self, line):
        if "monitor session" not in line:
            return super().line(line)
        if line.startswith("no "):
            assert (
                line.split()[1:3] == ["monitor", "session"] and len(line.split()) == 4
            )
            self.top = [x for x in self.top if not x.startswith(line[3:] + " ")]
        else:
            self.top.append(line)


class Aoss(ArubaOS):
    HEAD = r"(vlan|interface) \d+$"

    def line(self, line):
        if re.match(r"(no )?mirror ", line):
            name = line.removeprefix("no ").split()[1]
            self.top = [x for x in self.top if not x.startswith(f"mirror {name} ")]
            if not line.startswith("no "):
                self.top.append(line)
            return
        super().line(line)
        # A port without settings is not in the configuration.
        self.sections = {
            k: v
            for k, v in self.sections.items()
            if v or k == self.where or "vlan" in k
        }


class Forti(Gate):
    def write(self, method, path, body):
        head, _, name = path.partition("/mirror")
        assert head.endswith("/" + self.config[0]["switch-id"])
        rows = self.config[0].setdefault("mirror", [])
        if method == "POST":
            assert not name
            return rows.append(dict(body))
        row = next(m for m in rows if "/" + m["name"] == name)
        if method == "DELETE":
            return rows.remove(row)
        return row.update(body)

    def __call__(self, request):
        if request.method == "DELETE" and not request.content:
            request = httpx.Request(
                "DELETE", request.url, headers=request.headers, json={}
            )
        return super().__call__(request)


def port(platform, n):
    return NAMES[platform].format(n)


def mirror(platform, source, target, name=None, way="both"):
    to = port(platform, target)
    if platform == "unifi-device":
        name = to
    elif name is None:
        name = "1" if drivers._syntax(platform) in drivers.MIRROR_MAX else "stratum"
    return {"name": name, "sources": [port(platform, source)], "way": way, "target": to, "locked": False}  # fmt: skip


class Lab:
    """One switch of each platform behind the same two calls."""

    def __init__(self, platform, monkeypatch, refuse=""):
        self.platform, self.way = platform, None
        monkeypatch.setattr(drivers, "UNDO_SETTLE", 0)
        account, address, extra = ACCOUNT, ADDRESS, {}
        if platform == "unifi-device":
            self.way = Way("console")
            return
        if platform == "fortiswitch":
            self.sim = Forti()
            self.sim.deny_write = bool(refuse)
            account = ("stratum", f"a\nb\n{TOKEN}")
            address, extra = GATE, {"member": SW1}
        elif platform in PLAIN:
            self.sim = Switch(platform, refuse=refuse)
        else:
            self.sim = {"cbs": Cbs, "aoss": Aoss, "junos": Junos}[platform](
                refuse=refuse
            )
        monkeypatch.setattr(drivers, "ssh_connect", lambda *a, **k: self.sim)
        self.args = (account, address, extra)

    def run(self, before=None, after=None, op="apply"):
        task = {"kind": "switch", "op": op, "port": drivers.SWITCH}
        if op == "apply":
            task |= {
                "topic": "mirrors",
                "before": before,
                "after": after,
                "undo": "try",
            }
        if self.way:
            w = self.way
            return asyncio.run(
                drivers.port_job("unifi-device", w.address, w.account, {**task, "member": w.member}, w.sim.transport())
            )  # fmt: skip
        account, address, extra = self.args
        known = {} if self.platform == "fortiswitch" else {"host_key": HOST_KEY}
        over = httpx.MockTransport(self.sim) if callable(self.sim) else None
        return asyncio.run(
            drivers.port_job(
                self.platform, address, account, {**task, **known, **extra}, over
            )
        )

    def mirrors(self):
        found = self.run(op="read")
        assert found["code"] == "read", found
        return found["settings"]["mirrors"]


# ------------------------------------------------------------------ on the switch


@pytest.mark.parametrize("platform", ALL)
def test_a_mirror_is_set_changed_and_removed(platform, monkeypatch):
    lab = Lab(platform, monkeypatch)
    assert lab.mirrors() == []
    first = mirror(platform, 1, 3)
    done = lab.run({}, first)
    assert done["code"] == "applied", (
        (done, getattr(lab.sim, "sent", "")) if not lab.way else done
    )
    assert lab.mirrors() == [first]
    # Another port to copy, then another port that gets it.
    second = mirror(platform, 2, 3)
    assert lab.run(first, second)["code"] == "applied"
    assert lab.mirrors() == [second]
    if platform != "unifi-device":  # There the port is the mirror.
        third = mirror(platform, 2, 4)
        assert lab.run(second, third)["code"] == "applied"
        assert lab.mirrors() == [third]
        second = third
    # What somebody changed at the switch meanwhile is not overwritten.
    assert lab.run(first, {})["code"] == "changed"
    assert lab.run(second, {})["code"] == "applied"
    assert lab.mirrors() == []


@pytest.mark.parametrize("platform", [p for p in ALL if p != "unifi-device"])
def test_a_refusal_leaves_the_switch_as_it_was(platform, monkeypatch):
    lab = Lab(platform, monkeypatch, refuse="destination|output|mirror 1 port")
    whole = lambda: json.dumps(
        lab.sim.state() if platform in PLAIN else [lab.sim.config] if platform == "fortiswitch" else [sorted(lab.sim.running)] if platform == "junos" else [lab.sim.sections, lab.sim.top],
        sort_keys=True,
    )  # fmt: skip
    before = whole()
    done = lab.run({}, mirror(platform, 1, 3))
    assert done["code"] not in ("applied", "read"), done
    assert whole() == before


def test_a_nexus_port_is_a_normal_port_again(monkeypatch):
    lab = Lab("nxos", monkeypatch)
    one, two = mirror("nxos", 1, 3), mirror("nxos", 1, 4)
    lab.run({}, one)
    assert lab.sim.ifaces["Ethernet1/3"] == ["switchport monitor"]
    lab.run(one, two)
    assert lab.sim.ifaces["Ethernet1/3"] == []
    assert lab.sim.ifaces["Ethernet1/4"] == ["switchport monitor"]


CONFIGS = [
    # As a Catalyst prints them: short names, ranges, and both directions left out.
    ("ios", "monitor session 1 source interface Gi1/0/1 - 2\nmonitor session 1 destination interface Gi1/0/9", (["GigabitEthernet1/0/1", "GigabitEthernet1/0/2"], "both", "GigabitEthernet1/0/9", False)),
    ("ios", "monitor session 1 source interface Te1/1/1 rx\nmonitor session 1 destination interface Gi1/0/9", (["TenGigabitEthernet1/1/1"], "rx", "GigabitEthernet1/0/9", False)),
    # What Stratum cannot write back is shown and left alone.
    ("ios", "monitor session 1 source vlan 10\nmonitor session 1 destination interface Gi1/0/9", ([], "both", "GigabitEthernet1/0/9", True)),
    ("ios", "monitor session 1 source interface Gi1/0/1\nmonitor session 1 destination remote vlan 99", (["GigabitEthernet1/0/1"], "both", "", True)),
    ("ios", "monitor session 1 source interface Gi1/0/1\nmonitor session 1 destination interface Gi1/0/9 encapsulation replicate", (["GigabitEthernet1/0/1"], "both", "GigabitEthernet1/0/9", True)),
    ("ios", "monitor session 1 source interface Gi1/0/1\nmonitor session 1 filter vlan 5\nmonitor session 1 destination interface Gi1/0/9", (["GigabitEthernet1/0/1"], "both", "GigabitEthernet1/0/9", True)),
    ("nxos", "monitor session 1\n  source interface Ethernet1/1 both\n  destination interface Ethernet1/9", (["Ethernet1/1"], "both", "Ethernet1/9", True)),
    ("nxos", "monitor session 1 type erspan-source\n  source interface Ethernet1/1 both\n  no shut", (["Ethernet1/1"], "both", "", True)),
    ("eos", "monitor session tap source Ethernet1\nmonitor session tap destination Ethernet9", (["Ethernet1"], "both", "Ethernet9", False)),
    ("aoscx", "mirror session 1\n    enable\n    source interface 1/1/1 both\n    destination interface 1/1/9", (["1/1/1"], "both", "1/1/9", False)),
    ("aoscx", "mirror session 1\n    source interface 1/1/1 both\n    destination interface 1/1/9", (["1/1/1"], "both", "1/1/9", True)),
]  # fmt: skip


@pytest.mark.parametrize("platform,text,wanted", CONFIGS)
def test_what_is_there_already(platform, text, wanted):
    (found,) = drivers.mirror_state(platform, drivers._sections(text))
    assert (found["sources"], found["way"], found["target"], found["locked"]) == wanted


def test_values_are_fixed():
    good = mirror("ios", 1, 3)
    assert drivers.mirror_ok("ios", good)
    for bad in (
        {"target": "GigabitEthernet1/0/3\nreload"},
        {"target": good["sources"][0]},
        {"target": "Port-channel1"},
        {"sources": []},
        {"sources": ["Vlan10"]},
        {"name": "1 | x"},
        {"way": "none"},
        {"locked": True},
    ):
        assert not drivers.mirror_ok("ios", {**good, **bad}), bad
    assert not drivers.mirror_ok("junos", mirror("junos", 1, 3) | {"target": "ae0"})


# ------------------------------------------------------------------ the review

FIREWALL, OTHER, BOX = (port("ios", n) for n in (1, 5, 3))


def line(name, state="connected", speed="1000", **more):
    return {"port": name, "state": state, "speed": speed, **more}


LATEST = {
    "ports": [
        line("Gi1/0/1", rx_bps=4e6, tx_bps=2e6),
        line("Gi1/0/3"),
        line("Gi1/0/4", mac_count=1),
        line("Gi1/0/5", mac_count=7),
        line("Gi1/0/6", state="notconnect"),
        line("Gi1/0/7", speed="100"),
        line("Te1/1/1", speed="10G", rx_bps=9e8, tx_bps=6e8),
        line("Te1/1/2", speed="10G", uplink=True),
        line("Gi1/0/8"),
    ],
    "neighbors": [
        {"port": "Gi1/0/1", "remote_name": "FGT-60F"},
        {"port": "Gi1/0/8", "remote_name": "ap-lobby"},
    ],
}


def judged(after=None, before=None, others=(), **latest):
    state = drivers._plain_state([], [], [], []) | {
        "mirrors": [*others, *([before] if before else [])],
        "ports": [
            {"name": port("ios", 9), "mode": "trunk", "channel": 1, "enabled": True}
        ],
    }
    return port_mirror.judge(
        "ios", state, {**LATEST, **latest}, before or {}, after or {}
    )


def copies(source, target, name="1"):
    return {
        "name": name,
        "sources": [source],
        "way": "both",
        "target": target,
        "locked": False,
    }


def test_a_spare_port_as_fast_as_the_firewalls():
    said, serious = judged(copies(FIREWALL, BOX))
    assert not serious
    assert "Make sure that the cable leads to the relay" in said[0]
    assert "stops being a normal port" in said[1]
    assert "holds both directions" in said[2] and "1 Gb/s" in said[2]


@pytest.mark.parametrize(
    "target,why",
    [
        (port("ios", 8), "leads to ap-lobby"),
        (OTHER, "in use by 7 devices"),
        ("TenGigabitEthernet1/1/2", "is an uplink"),
        (port("ios", 9), "did not report"),
    ],
)
def test_a_port_in_use_is_refused(target, why):
    with pytest.raises(port_mirror.HTTPException) as e:
        judged(copies(FIREWALL, target))
    assert why in e.value.detail


def test_a_member_of_a_port_channel_and_the_boxs_own_port_are_refused():
    ports = [*LATEST["ports"], line("Gi1/0/9")]
    with pytest.raises(port_mirror.HTTPException, match="port-channel"):
        judged(copies(FIREWALL, port("ios", 9)), ports=ports)
    places = {drivers.xe_port("Gi1/0/3"): [{"name": "stratum-box", "box": True}]}
    with pytest.raises(port_mirror.HTTPException, match="would be cut off"):
        judged(copies(FIREWALL, BOX), places=places)


def test_one_device_on_the_port_and_an_empty_port_are_said():
    said, serious = judged(copies(FIREWALL, port("ios", 4)))
    assert serious and "One device uses" in said[0]
    said, serious = judged(copies(FIREWALL, port("ios", 6)))
    assert not serious and "Nothing is connected" in said[0]


def test_a_port_too_slow_for_the_firewall_is_said():
    ten = "TenGigabitEthernet1/1/1"
    said, serious = judged(copies(ten, BOX))
    assert serious and "carries 1.5 Gb/s right now" in said[-1]
    said, serious = judged(copies(FIREWALL, port("ios", 7)))
    assert serious and "runs at 100 Mb/s" in said[-1]
    # Room for both directions together: nothing to say about the speed.
    said, serious = judged(copies(FIREWALL, ten))
    assert not serious and len(said) == 2


def test_a_mirror_in_use_is_never_replaced_quietly():
    old = copies(OTHER, BOX)
    said, serious = judged(copies(FIREWALL, BOX), before=old)
    assert (
        serious and "replaces a mirror that is in use" in said[0] and OTHER in said[0]
    )
    # A second one beside it, with its own port only.
    said, serious = judged(copies(FIREWALL, port("ios", 6), "2"), others=[old])
    assert any("1 other port mirror" in x for x in said)
    with pytest.raises(port_mirror.HTTPException, match="already gets a copy"):
        judged(copies(FIREWALL, BOX, "2"), others=[old])
    with pytest.raises(
        port_mirror.HTTPException, match="settings Stratum does not show"
    ):
        judged(copies(FIREWALL, BOX), before={**old, "locked": True})
    said, serious = judged(None, before=old)
    assert serious and "The copy stops" in said[0]


@pytest.mark.parametrize(
    "text,wanted",
    [("1000", 1000), ("1G", 1000), ("10 Gb/s", 10000), ("2.5G", 2500), ("100M", 100), ("1000000000", 1000), ("auto", None), ("", None), (None, None)],
)  # fmt: skip
def test_speeds(text, wanted):
    assert port_mirror.mbps(text) == wanted


# ------------------------------------------------------------------ from the console


def poll_says(uid, **latest):
    with db.engine.begin() as c:
        held = json.loads(
            db.run(c, "SELECT latest FROM devices WHERE id=:i", i=uid).scalar() or "{}"
        )
        db.run(
            c,
            "UPDATE devices SET latest=:l WHERE id=:i",
            l=json.dumps({**held, **latest}),
            i=uid,
        )


def overview(client, site):
    r = client.get("/port-mirrors", params={"site": site})
    assert r.status_code == 200, r.text
    return r.json()


@pytest.fixture
def catalyst(client, shell):  # noqa: F811
    login(client)
    switch = shell(Switch("iosxe"))
    url, send = opened(client, switch)
    poll_says(url.split("/")[2], **copy.deepcopy(LATEST))
    with db.engine.connect() as c:
        site = db.run(
            c, "SELECT site FROM devices WHERE id=:i", i=url.split("/")[2]
        ).scalar()
    intake(site=site)
    return client, switch, url, send, site


def test_the_whole_way(catalyst):
    client, switch, _, send, site = catalyst
    (row,) = overview(client, site)["switches"]
    assert row["able"] and row["source"] == "Gi1/0/1"
    ports = {p["name"]: p for p in row["ports"]}
    assert (
        ports["Gi1/0/1"]["firewall"] == "neighbor" and ports["Gi1/0/1"]["speed"] == 1000
    )
    assert ports["Gi1/0/3"]["free"] and not ports["Gi1/0/5"]["free"]
    assert ports["Gi1/0/3"]["full"] == BOX
    form = {"sources": ["Gi1/0/1"], "target": "Gi1/0/3"}
    plan, _, view = send("mirrors", form)
    assert plan["title"] == f"Add port mirror to {BOX}" and plan["ports"] == [BOX]
    assert plan["lines"] == [
        f"monitor session 1 source interface {FIREWALL} both",
        f"monitor session 1 destination interface {BOX}",
    ]
    assert view["job"]["code"] == "applied"
    assert view["state"]["mirrors"] == [copies(FIREWALL, BOX)]
    assert overview(client, site)["switches"][0]["mirrors"] == [copies(FIREWALL, BOX)]
    assert "already gets a copy" in send("mirrors", form, ok=False)
    # Without Stratum Intake no mirror is set up, and the one that is there can go.
    intake(False, site=site)
    assert "Stratum Intake" in send("mirrors", form, ok=False)
    plan, _, view = send("mirrors", key="1", remove=True)
    assert plan["title"].startswith("Remove port mirror") and plan["needs_confirm"]
    assert not view["state"]["mirrors"] and not switch.mirrors


@pytest.mark.parametrize(
    "values",
    [
        {"sources": ["Gi1/0/1"], "target": "Gi1/0/1"},
        {"sources": [], "target": "Gi1/0/3"},
        {"sources": ["Gi1/0/1"], "target": "Vlan10"},
        {"sources": ["Gi1/0/1"], "target": "Gi1/0/3\nreload"},
        {"sources": ["Gi1/0/1"], "target": "Gi1/0/3", "name": "7"},
    ],
)
def test_other_values_are_refused(catalyst, values):
    _, switch, _, send, _ = catalyst
    sent = len(switch.sent)
    assert send("mirrors", values, ok=False)
    assert len(switch.sent) == sent


def test_the_gateways_port_leads_to_a_firewall_nobody_knows(catalyst):
    client, _, url, _, site = catalyst
    uid = url.split("/")[2]
    poll_says(uid, neighbors=[])
    assert overview(client, site)["switches"][0]["source"] == ""
    with db.engine.begin() as c:
        db.run(
            c,
            """INSERT INTO arp_bindings(tenant,site,ip,mac,role,label,learned,last_seen)
            VALUES('default',:s,'10.0.10.254','02:00:00:00:00:01','gateway','',:n,:n)""",
            s=site, n=db.now(),
        )  # fmt: skip
        db.run(
            c,
            """INSERT INTO client_places(tenant,site,device,port,mac,ip,kind,how,since,last_seen)
            VALUES('default',:s,:d,'Gi1/0/1','02:00:00:00:00:01','10.0.10.254','wired','learned',:n,:n)""",
            s=site, d=uid, n=db.now(),
        )  # fmt: skip
    (row,) = overview(client, site)["switches"]
    assert row["source"] == "Gi1/0/1"
    assert {p["name"]: p["firewall"] for p in row["ports"]}["Gi1/0/1"] == "gateway"


def test_who_may_see_it(client, shell):  # noqa: F811
    login(client)
    opened(client, shell(Switch("iosxe")))
    assert client.get("/port-mirrors", params={"site": "nowhere"}).status_code == 404
    client.post("/logout")
    assert client.get("/port-mirrors", params={"site": "HQ"}).status_code == 401
    login(client, "viewer")
    assert client.get("/port-mirrors", params={"site": "HQ"}).status_code == 403


def test_a_second_administrator(team, shell):  # noqa: F811
    switch = shell(Switch("iosxe"))
    url, send = opened(team, switch)
    poll_says(url.split("/")[2], **copy.deepcopy(LATEST))
    with db.engine.connect() as c:
        intake(site=db.run(c, "SELECT site FROM devices").scalar())
    sent = len(switch.sent)
    _, asked, _ = send(
        "mirrors", {"sources": ["Gi1/0/1"], "target": "Gi1/0/3"}, reason="IDS"
    )
    assert asked["asked"] and len(switch.sent) == sent
    (held,) = requests(team)
    assert answer(team, "second", held["id"]).is_success
    assert work(switch) and switch.mirrors


def test_a_unifi_switch_from_the_console(client):
    login(client)
    way = Way("console")
    uid = ready(client, way)
    allow(client)
    intake(site="hq")
    row = next(s for s in overview(client, "hq")["switches"] if s["id"] == uid)
    assert row["able"] and row["guide"] == "unifi"
    url = f"/devices/{uid}/switch-config"
    assert client.get(url).json()["topics"] == ["mirrors"]
    assert client.post(url + "/read").status_code == 200
    send_unifi(way)
    body = {"topic": "mirrors", "values": {"sources": ["Port 1"], "target": "Port 7"}}
    plan = client.post(url, json=body).json()["plan"]
    sent = client.post(url, json={**body, "approve": plan["digest"], "confirm": True})
    assert sent.status_code == 200, sent.text
    send_unifi(way)
    view = client.get(url).json()
    assert view["job"]["code"] == "applied", view["job"]
    entry = way.entry(7)
    assert (entry["op_mode"], f"Port {entry['mirror_port_idx']}") == (
        "mirror",
        "Port 1",
    )


def test_every_guide_names_both_ports():
    assert set(port_mirror.GUIDE_OF.values()) <= set(port_mirror.GUIDES)
    for name, guide in port_mirror.GUIDES.items():
        text = guide.get("commands") or " ".join(guide["steps"])
        assert "{source}" in text and "{target}" in text, name


# ------------------------------------------------------------------ at the box


def card(name="eth1", **more):
    return {"name": name, "up": True, "address": "", "physical": True, "speed": 1000, "mac": None, "copied": None, **more}  # fmt: skip


def test_the_card_that_gets_the_copy():
    main = card("eth0", address="10.0.0.5", copied=None)
    shown, notes = port_mirror.arrives([main, card(copied=3)], [], 600)
    assert [(k["name"], k["copy"], k["spare"]) for k in shown] == [("eth0", False, False), ("eth1", True, True)]  # fmt: skip
    assert notes == []
    # A cable in the wrong switch port: only broadcasts.
    _, notes = port_mirror.arrives([main, card()], [], 600)
    assert "only broadcasts arrive" in notes[0]
    # No cable, or a card of an older connector: nothing to say.
    old = {k: v for k, v in card().items() if k != "copied"}
    assert port_mirror.arrives([main, card(up=False)], [], 600)[1] == []
    assert port_mirror.arrives([old], [], 600) == ([], [])


def test_a_card_that_is_full():
    full = [[db.now() - 600, 0, 0, 10, int(0.9 * 1e9 / 8 * 600)]]
    _, notes = port_mirror.arrives([card(copied=1)], full, 600)
    assert "90% full" in notes[0]
    assert port_mirror.arrives([card(copied=1, speed=10000)], full, 600)[1] == []


def test_cards_say_what_they_are(monkeypatch):
    monkeypatch.setattr(packet_probe, "COPIED", {})
    for k in packet_probe.cards():
        assert k["copy"] is None and (k["speed"] is None or k["speed"] > 0)
