"""A site-to-site VPN between two firewalls (site_vpn.py and the two ends).

The firewalls are simulations built from the vendors' documentation of their APIs. Nothing
here was captured from a device, and no key here opens anything."""

import asyncio
import copy
import json
import re
import threading
import typing
import xml.etree.ElementTree as ET
from types import SimpleNamespace
from urllib.parse import parse_qsl, unquote

import httpx
import pytest

import connection_checks
import db
import fortigate_setup as setup
import site_vpn
import site_vpn_fortigate as fg
import site_vpn_paloalto as pa
from flare_paloalto import RULES, VSYS
from test_app import login

KEY = "onlyfortestingkey0123"
ADMIN = ("admin", "only-for-testing")
ACCOUNT = ("stratum", "authentication-one\nprivacy-password-2\n" + KEY)
FORTI, PALO = "192.0.2.10", "192.0.2.20"
WAN = {FORTI: "8.8.4.10", PALO: "8.8.8.20"}


class Forti:
    """A FortiGate's REST API, over tables."""

    KEYS: typing.ClassVar = {fg.ONE: "name", fg.TWO: "name", fg.ADDRESS: "name", fg.POLICY: "policyid", fg.ROUTE: "seq-num", fg.SERVICE: "name"}  # fmt: skip

    def __init__(self, wan=WAN[FORTI], lan="10.1.0", name="austin-fw"):
        self.name, self.glob, self.own, self.boss = name, {"vdom-mode": "no-vdom"}, {"ngfw-mode": "profile-based"}, {"type": "none"}  # fmt: skip
        self.links = [
            {"name": "wan1", "ip": f"{wan} 255.255.255.0", "type": "physical", "role": "wan", "status": "up", "mode": "static"},
            {"name": "internal", "ip": f"{lan}.1 255.255.255.0", "type": "hard-switch", "role": "lan", "status": "up"},
            {"name": "voice", "ip": f"{lan[:-1]}9.1 255.255.255.0", "type": "vlan", "role": "lan", "status": "up"},
            {"name": "ssl.root", "ip": "0.0.0.0 0.0.0.0", "type": "tunnel", "status": "up"},
        ]  # fmt: skip
        self.zones = [{"name": "inside", "interface": [{"interface-name": "voice"}]}]
        self.live = [
            {"ip_mask": "0.0.0.0/0", "interface": "wan1", "type": "static"},
            {"ip_mask": f"{lan}.0/24", "interface": "internal", "type": "connect"},
            {"ip_mask": f"{lan[:-1]}9.0/24", "interface": "voice", "type": "connect"},
        ]
        self.tables = {k: [] for k in self.KEYS}
        self.tables[fg.POLICY] = [{"policyid": 3, "name": "stratum-flare-in"}, {"policyid": 7, "name": "deny all"}]  # fmt: skip
        self.tables[fg.ROUTE] = [{"seq-num": 1, "dst": "0.0.0.0 0.0.0.0", "device": "wan1"}]  # fmt: skip
        self.sent, self.refused, self.lost, self.readonly = [], set(), None, False
        self.up, self.signed = False, 0

    def state(self):
        return json.loads(json.dumps(self.tables))

    def __call__(self, request):
        path = unquote(request.url.path).removeprefix("/api/v2/")
        good = request.headers.get("authorization")
        if path == "authentication":
            if request.method == "DELETE":
                return httpx.Response(200)
            body = json.loads(request.content)
            if (body["username"], body["password"]) != ADMIN:
                return httpx.Response(200, json={"status_code": -1, "status_message": "LOGIN_FAILED"})  # fmt: skip
            self.signed += 1
            return httpx.Response(200, json={"status_message": "LOGIN_SUCCESS", "session_key": "asadmin"})  # fmt: skip
        if good not in ("Bearer " + KEY, "Bearer asadmin"):
            return httpx.Response(401)
        if request.method == "GET":
            found = {
                "cmdb/system/global": self.glob,
                "cmdb/system/settings": self.own,
                "cmdb/system/central-management": self.boss,
                "cmdb/system/interface": self.links,
                "cmdb/system/zone": self.zones,
                "monitor/system/interface": {x["name"]: {"name": x["name"], "ip": x["ip"].split()[0], "mask": 24} for x in self.links},
                "monitor/router/ipv4": self.live,
                "monitor/vpn/ipsec": [{"name": x["name"], "proxyid": [{"status": "up" if self.up else "down"}]} for x in self.tables[fg.ONE]],
                **self.tables,
            }.get(path)  # fmt: skip
            if found is None:
                return httpx.Response(404)
            reply = {"results": found, "vdom": "root", "status": "success"}
            return httpx.Response(200, json=[reply] if request.url.params.get("vdom") == "*" else reply)  # fmt: skip
        self.sent.append((request.method, path))
        table = max((t for t in self.tables if path.startswith(t)), key=len)
        if (self.readonly and good != "Bearer asadmin") or (request.method, table) in self.refused:  # fmt: skip
            return httpx.Response(403)
        rows, uid, key = self.tables[table], self.KEYS[table], path.removeprefix(table).strip("/")  # fmt: skip
        row = next((r for r in rows if str(r[uid]) == key), None)
        body = json.loads(request.content or b"null")
        if request.method == "POST":
            if any(r[uid] == body[uid] for r in rows):
                return httpx.Response(500, json={"status": "error"})
            if table == fg.POLICY:  # a policy names a service that is there
                known = {"ALL", *(r["name"] for r in self.tables[fg.SERVICE])}
                assert {x["name"] for x in body["service"]} <= known, body["service"]
            if table == fg.SERVICE:
                assert set(body) <= {"name", "tcp-portrange", "udp-portrange", "comment"} and len(body) > 2, body  # fmt: skip
                assert all(re.fullmatch(r"\d+(-\d+)?( \d+(-\d+)?)*", v) for k, v in body.items() if k.endswith("portrange")), body  # fmt: skip
            rows.append(body)
        elif row is None:
            return httpx.Response(404)
        elif request.method == "DELETE":
            others = json.dumps([v for k, v in self.tables.items() if k != table])
            if uid == "name" and table != fg.TWO and f'"{key}"' in others:  # in use
                return httpx.Response(500, json={"status": "error"})
            rows.remove(row)
        else:
            assert request.url.params["action"] == "move"
            before = next(r for r in rows if str(r[uid]) == request.url.params["before"])  # fmt: skip
            rows.remove(row)
            rows.insert(rows.index(before), row)
        if self.lost == (request.method, table):
            self.lost = None
            raise httpx.ReadTimeout("gone")
        return httpx.Response(200, json={"status": "success"})


START = """<config><devices><entry name="localhost.localdomain">
<deviceconfig><setting/></deviceconfig>
<network><interface><ethernet><entry name="ethernet1/1"><layer3/></entry><entry name="ethernet1/2"><layer3/></entry></ethernet>
<tunnel><units><entry name="tunnel.1"/></units></tunnel></interface>
<virtual-router><entry name="default"><interface><member>ethernet1/1</member><member>ethernet1/2</member></interface></entry></virtual-router></network>
<vsys><entry name="vsys1"><import><network><interface><member>ethernet1/1</member></interface></network></import>
<zone><entry name="untrust"/><entry name="trust"/></zone>
<rulebase><security><rules><entry name="stratum-flare-in"><action>deny</action></entry>
<entry name="out"><action>allow</action><log-setting>to-stratum</log-setting></entry></rules></security></rulebase>
</entry></vsys></entry></devices></config>"""
OK = '<response status="success" code="20"><msg>command succeeded</msg></response>'


def said(text):
    return f'<response status="success"><result>{text}</result></response>'


def error(code, text):
    return f'<response status="error" code="{code}"><msg><line>{text}</line></msg></response>'


class Palo:
    """A Palo Alto firewall's XML API: a running and a candidate configuration."""

    def __init__(self):
        self.running = ET.fromstring(re.sub(r">\s+<", "><", START))
        self.candidate = copy.deepcopy(self.running)
        self.lock, self.edited, self.jobs, self.polls, self.outcome = None, False, {}, 0, "OK"  # fmt: skip
        self.sent, self.refused, self.lost, self.readonly = [], set(), None, False
        self.up, self.signed, self.advanced = False, 0, False

    def text(self, which="running"):
        """The configuration without the empty tables a set leaves behind."""
        root = copy.deepcopy(getattr(self, which))
        for _ in range(8):
            for node in root.iter():
                for kid in list(node):
                    if not len(kid) and not kid.text and not kid.attrib:
                        node.remove(kid)
        return ET.tostring(root).decode()

    def __call__(self, request):
        q = dict(parse_qsl(request.content.decode()))
        if q["type"] == "keygen":
            if (q["user"], q["password"]) != ADMIN:
                return httpx.Response(403)
            self.signed += 1
            return httpx.Response(200, text=said("<key>asadmin</key>"))
        key = request.headers["x-pan-key"]
        assert key in (KEY, "asadmin") and not request.url.query
        kind = q["type"] if q["type"] != "config" else q["action"]
        cmd = q.get("cmd", "")
        change = kind in ("set", "edit", "delete", "move", "commit") or "config-lock" in cmd or "<load>" in cmd  # fmt: skip
        if change:
            self.sent.append((kind, q.get("xpath") or cmd))
            if (self.readonly and key == KEY) or kind in self.refused:
                return httpx.Response(200, text=error(16, "Unauthorized request"))
            if self.lock not in (None, key):
                return httpx.Response(200, text=error(13, "Config is currently locked by bob"))  # fmt: skip
        reply = self.op(cmd, key) if kind == "op" else self.commit() if kind == "commit" else self.config(kind, q)  # fmt: skip
        if self.lost == kind:
            self.lost = None
            raise httpx.ReadTimeout("gone")
        return httpx.Response(200, text=reply)

    def op(self, cmd, key):
        if "<system>" in cmd:
            return said("<system><hostname>dallas</hostname><multi-vsys>off</multi-vsys></system>")  # fmt: skip
        if "panorama-status" in cmd:
            return said("")
        if "high-availability" in cmd:
            return said("<enabled>no</enabled>")
        if "<routing>" in cmd:
            row = "<entry><virtual-router>default</virtual-router><destination>{}</destination><nexthop>0.0.0.0</nexthop><flags>{}</flags><interface>{}</interface></entry>"  # fmt: skip
            return said("<flags>x</flags>" + row.format("0.0.0.0/0", "A S", "ethernet1/1") + row.format("10.2.0.0/24", "A C", "ethernet1/2") + row.format("10.2.0.1/32", "A H", "") + row.format("10.2.8.0/22", "A S", "ethernet1/2"))  # fmt: skip
        if "<show><interface>" in cmd:
            row = (
                "<entry><name>{}</name><zone>{}</zone><fwd>{}</fwd><ip>{}</ip></entry>"
            )
            return said("<ifnet>" + row.format("ethernet1/1", "untrust", "vr:default", WAN[PALO] + "/24") + row.format("ethernet1/2", "trust", "vr:default", "10.2.0.1/24") + row.format("tunnel.1", "vpn", "vr:default", "169.254.1.1/30") + row.format("ha1", "", "ha", "N/A") + "</ifnet>")  # fmt: skip
        if "pending-changes" in cmd:
            waits = self.edited or self.text() != self.text("candidate")
            return said("yes" if waits else "no")
        if "<processing>" in cmd:
            return said("")
        if "<jobs><id>" in cmd:
            job = re.search(r"<id>(\d+)</id>", cmd)[1]
            self.jobs[job] -= 1
            if self.jobs[job] >= 0:
                return said(f"<job><id>{job}</id><status>ACT</status><result>PEND</result></job>")  # fmt: skip
            if self.outcome == "OK":
                self.running, self.lock = copy.deepcopy(self.candidate), None
            return said(f"<job><id>{job}</id><status>FIN</status><result>{self.outcome}</result></job>")  # fmt: skip
        if "ipsec-sa" in cmd:
            return said("<ntun>1</ntun><entries>" + "<entry><name>x</name></entry>" * self.up + "</entries>")  # fmt: skip
        if "<load>" in cmd:
            assert self.lock == key and "running-config.xml" in cmd
            self.candidate, self.edited = copy.deepcopy(self.running), False
            return OK
        assert "config-lock" in cmd
        if "<remove>" in cmd and self.lock is None:
            return error(13, "Config is not currently locked")
        self.lock = key if "<add>" in cmd else None
        return OK

    def commit(self):
        self.jobs["4"] = self.polls
        return said("<msg><line>Commit job enqueued with jobid 4</line></msg><job>4</job>")  # fmt: skip

    def config(self, kind, q):
        path = q["xpath"].removeprefix("/config/")
        member = re.search(r"/member\[text\(\)='([^']+)'\]$", path)
        steps = re.findall(r"([\w-]+)(?:\[@name='([^']+)'\])?", path[: member.start()] if member else path)  # fmt: skip
        node, above = self.running if kind == "show" else self.candidate, None
        for tag, name in steps:
            above = node
            node = next((e for e in above if e.tag == tag and e.get("name") == (name or None)), None)  # fmt: skip
            if node is None:
                if kind == "show":
                    return error("", "No such node")
                if kind in ("get", "delete"):
                    return '<response status="success" code="7"><result/></response>'
                node = ET.SubElement(above, tag, {"name": name} if name else {})
        if member:
            above, node = node, next(m for m in node if m.text == member[1])
        if kind in ("show", "get"):
            out = ET.tostring(node).decode()
            return f'<response status="success" code="19"><result>{out}</result></response>'  # fmt: skip
        if kind == "delete":
            above.remove(node)
        elif kind == "move":
            above.remove(node)
            assert q["where"] == "before"
            above.insert([e.get("name") for e in above].index(q["dst"]), node)
        else:
            assert kind == "set"
            for part in ET.fromstring(f"<x>{q['element']}</x>"):
                node.append(part)
        return OK

    def get(self, path):
        return self.running.find(path.removeprefix("/config/").replace("[text()=", "[.="))  # fmt: skip


@pytest.fixture(autouse=True)
def allowed(monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    monkeypatch.setattr(pa, "PAUSE", 0)


TASK = {
    "name": "st-aus-dal-4f1a",
    "public": WAN[FORTI],
    "peer": WAN[PALO],
    "local": ["10.1.0.0/24", "10.1.9.0/24"],
    "remote": ["10.2.0.0/24", "10.2.8.0/22"],
    "pairs": [["0.0.0.0/0", "0.0.0.0/0"]],
    "dh": 20,
    "link": "wan1",
    "key": "presharedkeyfortestingonly",
}
OTHER = {**TASK, "public": TASK["peer"], "peer": TASK["public"], "local": TASK["remote"], "remote": TASK["local"], "link": "ethernet1/1"}  # fmt: skip


def run(box, op, task=None, **more):
    make, base = ("fortigate", TASK) if isinstance(box, Forti) else ("panos", OTHER)
    job = {**base, "make": make, "op": "vpn-" + op, "approve": "", **(task or {}), **more}  # fmt: skip
    address = FORTI if make == "fortigate" else PALO
    return asyncio.run(setup.run(address, ACCOUNT, job, httpx.MockTransport(box)))


def apply(box, **more):
    found = run(box, "read", **more)
    assert found["status"] == "online", found
    module, base = (fg, TASK) if isinstance(box, Forti) else (pa, OTHER)
    lines = module.lines(found["vpn"], {**base, **more})
    return run(box, "apply", approve=setup.digest(lines), **more)


def both(box, **more):
    found = apply(box, **more)
    return run(box, "watch", job=found["job"]) if found.get("job") else found


# ---------------------------------------------------------------- each end


def test_an_end_on_a_fortigate():
    box = Forti()
    before = box.state()
    assert run(box, "read")["status"] == "online" and not box.sent
    found = apply(box)
    assert {x["state"] for x in found["setup"]} == {"done"}, found
    one = box.tables[fg.ONE][0]
    assert one["remote-gw"] == WAN[PALO] and one["interface"] == "wan1"
    assert one["localid"] == WAN[FORTI] and one["psksecret"] == TASK["key"]
    assert len(one["name"]) <= 15  # the longest FortiOS takes
    assert box.tables[fg.TWO][0]["src-subnet"] == "0.0.0.0 0.0.0.0"
    names = [r["name"] for r in box.tables[fg.POLICY]]
    assert names == ["stratum-flare-in", "st-aus-dal-4f1a-out", "st-aus-dal-4f1a-in", "deny all"]  # fmt: skip
    out = box.tables[fg.POLICY][1]
    assert out["srcintf"] == [
        {"name": "inside"},
        {"name": "internal"},
    ]  # a zone by name
    assert out["nat"] == "disable" and len(out["dstaddr"]) == 2
    routes = box.tables[fg.ROUTE][1:]
    assert [(r["dst"], r.get("device"), r.get("distance")) for r in routes[:2]] == [
        ("10.2.0.0 255.255.255.0", one["name"], None),
        ("10.2.0.0 255.255.255.0", None, 254),
    ]
    assert [r["seq-num"] for r in routes] == [2, 3, 4, 5]
    assert run(box, "state")["setup"][0]["detail"] == "down"
    box.up = True
    assert run(box, "state")["setup"][0]["detail"] == "up"
    assert run(box, "remove")["status"] == "online"
    assert box.state() == before
    assert run(box, "state")["setup"][0]["detail"] == "gone"
    assert "Nothing of this tunnel" in run(box, "remove")["setup"][0]["detail"]


@pytest.mark.parametrize("table", [fg.ONE, fg.TWO, fg.ADDRESS, fg.POLICY, fg.ROUTE])
@pytest.mark.parametrize("how", ["refused", "lost"])
def test_a_fortigate_that_fails_is_left_as_it_was(table, how):
    box = Forti()
    before = box.state()
    if how == "refused":
        box.refused = {("POST", table)}
    else:
        box.lost = ("POST", table)
    found = apply(box)
    assert found["status"] == "error" and found["left"] is False, found
    assert box.state() == before
    if how == "refused":
        assert "needs Read/Write on" in found["reason"]


def test_a_fortigate_that_cannot_be_cleaned_says_so():
    box = Forti()
    box.refused = {("POST", fg.ROUTE), ("DELETE", fg.ADDRESS)}
    found = apply(box)
    assert found["left"] is True and "could not take all" in found["reason"]


def test_an_end_on_a_palo_alto_firewall():
    box = Palo()
    before = box.text()
    assert run(box, "read")["vpn"]["place"] == {"unit": 2, "log": "to-stratum"}
    assert not box.sent
    found = apply(box)
    assert found["job"] == 4 and box.lock == KEY and box.text() == before, found
    assert run(box, "watch", job=4)["setup"][0]["state"] == "done" and box.lock is None
    name = OTHER["name"]
    gateway = box.get(pa.at(pa.GATEWAY, name))
    assert gateway.findtext("peer-address/ip") == WAN[FORTI]
    assert gateway.findtext("local-id/id") == WAN[PALO]
    assert gateway.findtext("authentication/pre-shared-key/key") == TASK["key"]
    assert box.get(pa.at(pa.TUNNEL, name)).findtext("tunnel-interface") == "tunnel.2"
    assert box.get(pa.at(pa.TUNNEL, name)).find("auto-key/proxy-id") is None
    router = box.get(pa.at(pa.ROUTERS, "default"))
    assert [m.text for m in router.find("interface")][-1] == "tunnel.2"
    ways = router.find("routing-table/ip/static-route")
    assert [w.get("name") for w in ways][:2] == [name + "-1", name + "-1-down"]
    rules = [r.get("name") for r in box.get(RULES)]
    assert rules == ["stratum-flare-in", name + "-out", name + "-in", name + "-ike", "out"]  # fmt: skip
    rule = box.get(RULES)[1]
    assert rule.findtext("from/member") == "trust" and rule.findtext("to/member") == name  # fmt: skip
    assert box.get(VSYS + "/zone")[-1].findtext("network/layer3/member") == "tunnel.2"
    assert run(box, "state")["setup"][0]["detail"] == "down"
    box.up = True
    assert run(box, "state")["setup"][0]["detail"] == "up"
    # And all of it goes again.
    gone = run(box, "remove")
    assert gone["job"] == 4 and run(box, "watch", job=4)["job"] is None
    assert box.text() == before
    assert "Nothing of this tunnel" in run(box, "remove")["setup"][0]["detail"]


@pytest.mark.parametrize("fault", ["set", "move", "commit"])
@pytest.mark.parametrize("how", ["refused", "lost"])
def test_a_palo_alto_firewall_that_fails_is_left_as_it_was(fault, how):
    box = Palo()
    before = box.text()
    if how == "refused":
        box.refused = {fault}
    else:
        box.lost = fault
    found = apply(box)
    assert found["status"] == "error", found
    if (fault, how) == ("commit", "lost"):  # it may have started
        assert found["left"] is True
        return
    assert found["left"] is False and box.lock is None
    assert box.text() == box.text("candidate") == before


def test_a_refused_commit_is_taken_back():
    box = Palo()
    before, box.outcome = box.text(), "FAIL"
    found = both(box)
    assert "refused the commit" in found["reason"] and found["left"] is False
    assert box.text("candidate") == before and box.lock is None


def test_a_try_that_lost_the_firewall_is_cleared_by_the_removal():
    box = Palo()
    before = box.text()
    apply(box)  # changes and the lock are there, and say nobody heard of the commit
    box.jobs.clear()
    assert box.text("candidate") != before
    assert "Nothing of this tunnel" in run(box, "remove")["setup"][0]["detail"]
    assert box.text("candidate") == before and box.lock is None


def test_nothing_of_somebody_else_is_committed_or_reverted():
    box = Palo()
    box.edited = True
    assert "Changes are waiting" in apply(box)["reason"]
    box.edited = False
    both(box)
    box.edited = True
    assert "Changes are waiting" in run(box, "remove")["reason"]
    assert box.edited and box.lock is None


@pytest.mark.parametrize(
    ("change", "text"),
    [
        (lambda b: b.glob.update({"vdom-mode": "multi-vdom"}), "VDOMs"),
        (lambda b: b.boss.update({"type": "fortimanager"}), "FortiManager"),
        (lambda b: b.own.update({"ngfw-mode": "policy-based"}), "policy-based"),
    ],
)
def test_a_fortigate_that_does_not_fit(change, text):
    box = Forti()
    change(box)
    assert text in run(box, "read")["reason"]


def test_the_firewall_changed_after_the_review():
    for box in (Forti(), Palo()):
        found = run(box, "apply", approve="0" * 64)
        assert "changed since you checked it" in found["reason"] and not box.sent


def test_what_is_in_the_way():
    found = run(Forti(), "read")["vpn"]
    cases = (
        ({"remote": ["10.1.0.0/16"]}, "different addresses at both sites"),
        ({"local": ["10.7.0.0/24"]}, "no route to 10.7.0.0/24"),
        ({"link": "wan2"}, "no interface wan2"),
    )
    for more, text in cases:
        with pytest.raises(setup.Problem, match=text):
            fg.lines(found, {**TASK, **more})
    found["routes"].append({"to": "10.2.8.0/24", "link": "old-vpn"})
    with pytest.raises(setup.Problem, match="already has a route to 10.2.8.0/24"):
        fg.lines(found, TASK)


def test_a_selector_for_each_pair_when_the_other_end_is_another_make():
    pairs = [[a, b] for a in TASK["local"] for b in TASK["remote"]]
    box = Forti()
    assert apply(box, pairs=pairs, dh=14)["status"] == "online"
    two = box.tables[fg.TWO]
    assert [t["name"] for t in two][:2] == ["st-aus-dal-4f1a", "st-aus-dal-4f1a-2"]
    assert two[1]["dst-subnet"] == "10.2.8.0 255.255.252.0" and len(two) == 4
    assert run(box, "remove")["status"] == "online" and not box.tables[fg.TWO]
    box = Palo()
    pairs = [[b, a] for a, b in pairs]
    assert both(box, pairs=pairs, dh=14)["status"] == "online"
    assert len(box.get(pa.at(pa.TUNNEL, TASK["name"])).find("auto-key/proxy-id")) == 4


def test_with_an_administrator():
    for box in (Forti(), Palo()):
        box.readonly = True
        found = apply(box)
        assert site_vpn._refused(found) and found["left"] is False
        found = run(box, "apply", sign=["admin", "wrong"])
        assert site_vpn._refused(found), found
        assert apply(box, sign=list(ADMIN))["status"] == "online"
        assert box.signed


# ---------------------------------------------------------------- both ends


def add(name, site, platform, address, tenant="default", key=KEY):
    uid = (name.encode().hex() + "0" * 24)[:24]
    secret = ("stratum", ACCOUNT[1] if key else "a\nb")
    with db.engine.begin() as c:
        db.run(c, "INSERT INTO sites(tenant,name) VALUES(:t,:s) ON CONFLICT DO NOTHING", t=tenant, s=site)  # fmt: skip
        db.run(
            c,
            """INSERT INTO devices(id,name,address,site,platform,secret,tenant,collector,due)
            VALUES(:i,:n,:a,:s,:p,:x,:t,'local',0)""",
            i=uid,
            n=name,
            a=address,
            s=site,
            p=platform,
            x=db.vault().encrypt(json.dumps(secret).encode()).decode(),
            t=tenant,
        )
    return uid


@pytest.fixture
def pair(client, monkeypatch):
    """Two sites with a firewall each, behind a worker as in production."""
    login(client)
    at = SimpleNamespace(boxes={FORTI: Forti(), PALO: Palo()}, client=client, tasks=[])
    at.forti = add("austin-fw", "Austin", "fortigate", FORTI)
    at.palo = add("dallas-fw", "Dallas", "panos", PALO)
    monkeypatch.setattr(site_vpn.port_config, "enabled", lambda c: True)
    monkeypatch.setattr(connection_checks, "WAIT_FOR_WORKER", 60)
    real = setup.run

    async def run(address, account, task, transport=None, opener=None):
        at.tasks.append((address, task))
        return await real(address, account, task, httpx.MockTransport(at.boxes[address]))  # fmt: skip

    monkeypatch.setattr(setup, "run", run)
    with db.engine.begin() as c:  # the tests ask more often than people do
        db.run(c, "DELETE FROM audit WHERE action='test connection'")
    stop = threading.Event()

    def worker():
        while not stop.is_set():
            asyncio.run(connection_checks.once())
            with db.engine.begin() as c:
                db.run(c, "UPDATE audit SET stamp=stamp-100 WHERE action='test connection' AND stamp>:t", t=db.now() - 50)  # fmt: skip
            stop.wait(0.02)

    side = threading.Thread(target=worker)
    side.start()
    yield at
    stop.set()
    side.join()


def post(at, path, **body):
    r = at.client.post("/site-vpn" + path, json=body)
    assert r.is_success, r.text
    return r.json()


def wanted(at, **more):
    return {
        "sides": [
            {"device": at.palo, "link": "ethernet1/1", "public": WAN[PALO], "networks": ["10.2.0.0/24", "10.2.8.0/22"]},
            {"device": at.forti, "link": "wan1", "public": WAN[FORTI], "networks": ["10.1.0.0/24"]},
        ],
        **more,
    }  # fmt: skip


def build(at, body=None, sign=None):
    body = body or wanted(at)
    seen = post(at, "/plan", **body)
    assert seen["ready"], seen
    for side, found in zip(body["sides"], seen["sides"], strict=True):
        side["approve"] = found["approve"]
    return post(at, "", **body, name=seen["name"])


def go(at, uid, sign=None):
    for _ in range(12):
        now = post(at, f"/{uid}/step", **({"sign": sign} if sign else {}))
        if now["state"] in ("active", "removed") or "need" in now or now.get("stuck"):
            return now
    raise AssertionError(now)


def stored():
    with db.engine.connect() as c:
        return db.run(c, "SELECT * FROM site_vpns").mappings().all()


def test_one_button_builds_both_ends(pair):
    forti, palo = pair.boxes[FORTI], pair.boxes[PALO]
    before = forti.state(), palo.text()
    page = pair.client.get("/site-vpn").json()
    assert [(f["name"], f["why"]) for f in page["firewalls"]] == [("austin-fw", ""), ("dallas-fw", "")]  # fmt: skip
    first = post(pair, "/read", device=pair.forti)
    assert "error" not in first, first
    assert first["links"] == [{"name": "wan1", "address": WAN[FORTI], "moves": False, "open": True}]  # fmt: skip
    assert [(n["network"], n["ticked"]) for n in first["networks"]] == [("10.1.0.0/24", True), ("10.1.9.0/24", True)]  # fmt: skip
    second = post(pair, "/read", device=pair.palo)
    assert "error" not in second, second
    assert [n["network"] for n in second["networks"]] == ["10.2.0.0/24", "10.2.8.0/22"]
    made = build(pair)
    assert made["state"] == "building" and made["key"] is None
    assert re.fullmatch(r"st-dal-aus-[0-9a-f]{4}", made["name"])
    assert not forti.sent and not palo.sent  # noted, not started
    done = go(pair, made["id"])
    assert done["state"] == "active", done
    # Both have the same key, and Stratum kept none.
    key = forti.tables[fg.ONE][0]["psksecret"]
    assert len(key) == 40
    assert palo.get(pa.at(pa.GATEWAY, made["name"])).findtext("authentication/pre-shared-key/key") == key  # fmt: skip
    row = stored()[0]
    assert row["secret"] is None and key not in str(dict(row)) and key not in json.dumps(done)  # fmt: skip
    with db.engine.connect() as c:
        audit = str(db.run(c, "SELECT * FROM audit").all())
    assert "Site-to-site VPN built" in audit and key not in audit
    # The list knows what the poll calls the tunnel on each firewall.
    names = {s["name"]: s["tunnels"] for s in done["sides"]}
    assert names["dallas-fw"] == [made["name"], "tunnel.2"]
    forti.up = palo.up = True
    assert [s["state"] for s in post(pair, f"/{made['id']}/test")["sides"]] == ["up", "up"]  # fmt: skip
    assert post(pair, f"/{made['id']}/remove")["state"] == "removing"
    assert go(pair, made["id"]) == {"id": made["id"], "name": made["name"], "state": "removed", "error": ""}  # fmt: skip
    assert (forti.state(), palo.text()) == before and not stored()


def test_when_one_end_fails_the_other_is_taken_back(pair):
    forti, palo = pair.boxes[FORTI], pair.boxes[PALO]
    before, palo.outcome = forti.state(), "FAIL"
    made = build(pair)
    end = go(pair, made["id"])
    assert end["state"] == "removed" and "refused the commit" in end["error"]
    assert forti.sent and forti.state() == before and not stored()


def test_an_end_that_cannot_be_taken_back_stays_on_the_list(pair):
    forti, palo = pair.boxes[FORTI], pair.boxes[PALO]
    palo.outcome = "FAIL"
    forti.refused = {("DELETE", fg.ONE)}
    made = build(pair)
    end = go(pair, made["id"])
    assert end["state"] == "undoing" and "need" in end
    assert forti.tables[fg.ONE] and stored()
    forti.refused = set()
    assert go(pair, made["id"])["state"] == "removed" and not forti.tables[fg.ONE]


def test_a_key_that_may_only_read_asks_for_a_sign_in(pair):
    forti, palo = pair.boxes[FORTI], pair.boxes[PALO]
    forti.readonly = palo.readonly = True
    palo.polls = 2
    made = build(pair)
    now = go(pair, made["id"])
    assert now["need"] == 0 and now["sides"][0]["name"] == "austin-fw"
    assert "needs Read/Write on VPN" in now["why"] and "vpngrp" in now["rights"]
    assert now["state"] == "building" and not forti.tables[fg.ONE]
    sign = {"username": ADMIN[0], "password": ADMIN[1]}
    now = post(pair, f"/{made['id']}/step", sign=sign)
    assert forti.tables[fg.ONE] and now["sides"][0]["stage"] == "done"
    now = go(pair, made["id"])
    assert now["need"] == 1 and "under XML API" in now["why"]
    now = post(pair, f"/{made['id']}/step", sign=sign)
    assert now["sides"][1]["stage"] == "commit"
    # The administrator started the commit and holds the lock, so it takes them to follow.
    assert "Sign in again" in go(pair, made["id"])["why"]
    assert go(pair, made["id"], sign)["state"] == "active"
    assert ADMIN[1] not in str([dict(r) for r in stored()])


def test_an_interrupted_build_is_taken_back(pair):
    made = build(pair)
    with db.engine.begin() as c:
        sides = json.loads(stored()[0]["sides"])
        sides[0]["stage"] = "busy"
        db.run(c, "UPDATE site_vpns SET sides=:s,lease=:l", s=json.dumps(sides), l=db.now() + 50)  # fmt: skip
    r = pair.client.post(f"/site-vpn/{made['id']}/step", json={})
    assert r.status_code == 409 and "for somebody" in r.text
    with db.engine.begin() as c:
        db.run(c, "UPDATE site_vpns SET lease=0")
    end = go(pair, made["id"])
    assert end["state"] == "removed" and "interrupted" in end["error"]


def test_the_other_end_by_hand(pair):
    body = {
        "sides": [wanted(pair)["sides"][1]],
        "other": {"name": "Partner", "public": "9.9.9.9", "networks": ["172.16.0.0/16", "172.20.0.0/24"]},
    }  # fmt: skip
    made = build(pair, body)
    assert len(made["key"]) == 40 and made["other"]["public"] == "9.9.9.9"
    assert go(pair, made["id"])["state"] == "active"
    forti = pair.boxes[FORTI]
    assert forti.tables[fg.ONE][0]["psksecret"] == made["key"]
    assert forti.tables[fg.ONE][0]["dhgrp"] == "14" and len(forti.tables[fg.TWO]) == 2
    assert "key" not in pair.client.get("/site-vpn").json()["vpns"][0]


def test_what_is_refused_before_anything_is_read(pair):
    def refused(change):
        body = wanted(pair)
        change(body)
        r = pair.client.post("/site-vpn/plan", json=body)
        assert r.status_code == 422, r.text
        return r.text

    assert "overlap" in refused(
        lambda b: b["sides"][0].update(networks=["10.1.0.0/16"])
    )
    assert "two different" in refused(lambda b: b["sides"].reverse() or b["sides"][1].update(device=pair.forti))  # fmt: skip
    assert "same internet address" in refused(lambda b: b["sides"][0].update(public=WAN[FORTI]))  # fmt: skip
    assert "two firewalls" in refused(lambda b: b["sides"].pop())
    assert "run through itself" in refused(lambda b: b["sides"][0].update(networks=["8.8.8.0/24"]))  # fmt: skip
    refused(lambda b: b["sides"][0].update(networks=["0.0.0.0/0"]))
    refused(lambda b: b["sides"][0].update(networks=["10.2.0.0/24;x"]))
    assert not pair.tasks
    r = pair.client.post("/site-vpn", json=wanted(pair, name="st-a-b-0000"))
    assert r.status_code == 422 and "Review" in r.text


def test_who_may_and_when(pair, monkeypatch):
    made = build(pair)
    monkeypatch.setattr(site_vpn.port_config, "enabled", lambda c: False)
    assert "turned off" in pair.client.get("/site-vpn").json()["why"]
    for path in ("/plan", "", f"/{made['id']}/step", f"/{made['id']}/remove"):
        body = wanted(pair, name=made["name"]) if path in ("/plan", "") else {}
        assert pair.client.post("/site-vpn" + path, json=body).status_code == 409
    monkeypatch.setattr(site_vpn.port_config, "enabled", lambda c: True)
    monkeypatch.setattr(site_vpn.approvals, "required", lambda c, t: True)
    assert "second administrator" in pair.client.post("/site-vpn/plan", json=wanted(pair)).text  # fmt: skip
    monkeypatch.setattr(site_vpn.approvals, "required", lambda c, t: False)
    # An administrator of one site sees neither the tunnel nor the other firewall.
    one = {"name": "x", "role": "admin", "tenant": "default", "scope": "Austin"}
    assert [f["name"] for f in site_vpn.listing(one)["firewalls"]] == ["austin-fw"]
    assert site_vpn.listing(one)["vpns"] == []
    with pytest.raises(Exception, match="gone"):
        site_vpn.remove(one, made["id"])
    other = one | {"tenant": "somebody-else", "scope": ""}
    with pytest.raises(Exception, match="gone"):
        site_vpn.remove(other, made["id"])
    viewer = one | {"role": "viewer", "scope": ""}
    assert site_vpn.listing(viewer)["firewalls"] == []
    with pytest.raises(Exception, match=r".+"):
        site_vpn.remove(viewer, made["id"])
    assert not pair.boxes[FORTI].sent


def test_an_older_relay_is_not_mistaken(pair, monkeypatch):
    async def old(*_, **__):
        return {"status": "online", "setup": [{"part": "user", "state": "change", "detail": "x"}]}  # fmt: skip

    monkeypatch.setattr(connection_checks, "run_check", old)
    assert "too old" in post(pair, "/read", device=pair.forti)["error"]


def test_the_answer_of_a_relay_is_accepted():
    import remote_results

    for box in (Forti(), Palo()):
        for found in (run(box, "read"), apply(box), run(box, "apply")):
            remote_results.Check.model_validate(json.loads(json.dumps(found)))


def test_a_firewall_that_left_stratum_does_not_block_the_removal(pair):
    import offboard

    made = build(pair)
    assert go(pair, made["id"])["state"] == "active"
    with db.engine.begin() as c:
        offboard.purge(c, pair.palo)
    assert pair.client.get("/site-vpn").json()["vpns"][0]["sides"][1]["device"] is None
    post(pair, f"/{made['id']}/remove")
    assert go(pair, made["id"])["state"] == "removed"
    assert not pair.boxes[FORTI].tables[fg.ONE]


# ------------------------------------------------------------------- Advanced


def test_advanced_choices_reach_both_firewalls(pair):
    forti, palo = pair.boxes[FORTI], pair.boxes[PALO]
    before = forti.state(), palo.text()
    own = "MyOwnKey0123456789abcdefXYZ"
    chosen = {
        "pairs": [["10.2.0.0/24", "10.1.0.0/24"]],
        "dh": 14,
        "life": [4, 2],
        "key": own,
        "cipher": 128,
        "hash": 384,
    }
    body = wanted(pair, advanced=chosen)
    body["sides"][0]["networks"] = ["10.2.0.0/24"]
    body["sides"][1]["networks"] = ["10.1.0.0/24", "10.1.9.0/24"]
    r = pair.client.post("/site-vpn/plan", json=body)
    assert (
        r.status_code == 422 and "10.1.9.0/24 reaches no network" in r.json()["detail"]
    )
    chosen["pairs"] = [["10.2.0.0/24", "10.1.0.0/24"], ["10.2.8.0/22", "10.1.9.0/24"]]
    body["sides"][0]["networks"] = ["10.2.0.0/24", "10.2.8.0/22"]
    seen = post(pair, "/plan", **body)
    assert seen["ready"], seen
    assert seen["advanced"] == [
        "Only these networks reach each other: 10.2.0.0/24 and 10.1.0.0/24; 10.2.8.0/22 and 10.1.9.0/24. The tunnel carries nothing else, whatever the rules on the firewalls allow.",
        "Key exchange with Diffie-Hellman group 14.",
        "Encryption with AES-128 and SHA-384 in both phases, on both firewalls.",
        "The IKE keys are renewed every 4 hours, the IPsec keys every 2 hours.",
        "With the pre-shared key you entered. Stratum keeps it only until the tunnel is built.",
    ]  # fmt: skip
    assert own not in json.dumps(seen)
    for side, found in zip(body["sides"], seen["sides"], strict=True):
        side["approve"] = found["approve"]
    made = post(pair, "", **body, name=seen["name"])
    assert own not in json.dumps(made)
    done = go(pair, made["id"])
    assert done["state"] == "active", done
    # Each firewall has its own network first, and only the two pairs.
    one = forti.tables[fg.ONE][0]
    assert (one["psksecret"], one["dhgrp"], one["keylife"]) == (own, "14", 4 * 3600)
    two = forti.tables[fg.TWO]
    assert [(x["src-subnet"], x["dst-subnet"], x["keylifeseconds"]) for x in two] == [("10.1.0.0 255.255.255.0", "10.2.0.0 255.255.255.0", 7200), ("10.1.9.0 255.255.255.0", "10.2.8.0 255.255.252.0", 7200)]  # fmt: skip
    text = palo.text()
    assert "<local>10.2.0.0/24</local><remote>10.1.0.0/24</remote>" in text.replace("\n", "").replace(" ", "")  # fmt: skip
    assert "<local>10.2.8.0/22</local><remote>10.1.9.0/24</remote>" in text.replace("\n", "").replace(" ", "")  # fmt: skip
    assert "<local>10.2.0.0/24</local><remote>10.1.9.0/24</remote>" not in text.replace("\n", "").replace(" ", "")  # fmt: skip
    assert one["proposal"] == "aes128-sha384" and {x["proposal"] for x in two} == {"aes128-sha384"}  # fmt: skip
    assert text.count("<member>aes-128-cbc</member>") == 2 and text.count("<member>sha384</member>") == 2 and "aes-256-cbc" not in text  # fmt: skip
    assert text.count("<hours>4</hours>") == 1 and text.count("<hours>2</hours>") == 1
    assert palo.get(pa.at(pa.GATEWAY, made["name"])).findtext("authentication/pre-shared-key/key") == own  # fmt: skip
    row = stored()[0]
    assert row["secret"] is None and own not in str(dict(row))
    # The page gets what was chosen, to show it and to change it.
    (shown,) = pair.client.get("/site-vpn").json()["vpns"]
    assert (shown["dh"], shown["life"], shown["cipher"], shown["hash"]) == (14, [4, 2], 128, 384)  # fmt: skip
    # The firewall that is listed first has its network first.
    assert shown["sides"][0]["name"] == "austin-fw"
    assert shown["pairs"] == [["10.1.0.0/24", "10.2.0.0/24"], ["10.1.9.0/24", "10.2.8.0/22"]]  # fmt: skip
    post(pair, f"/{made['id']}/remove")
    assert go(pair, made["id"])["state"] == "removed"
    assert (forti.state(), palo.text()) == before


def test_without_advanced_nothing_changes(pair):
    seen = post(pair, "/plan", **wanted(pair))
    assert seen["advanced"] == []
    every = [[a, "10.1.0.0/24"] for a in ("10.2.0.0/24", "10.2.8.0/22")]
    same = post(pair, "/plan", **wanted(pair, name=seen["name"], advanced={"pairs": every}))  # fmt: skip
    assert same["advanced"] == [] and [s["approve"] for s in same["sides"]] == [s["approve"] for s in seen["sides"]]  # fmt: skip
    made = build(pair)
    assert go(pair, made["id"])["state"] == "active"
    (shown,) = pair.client.get("/site-vpn").json()["vpns"]
    assert (shown["dh"], shown["life"], shown["pairs"]) == (20, [8, 1], None)


@pytest.mark.parametrize(
    "advanced, said",
    [
        ({"pairs": [["10.2.0.0/24", "10.9.0.0/24"]]}, "among the networks of the two sites"),
        ({"life": [1, 8]}, "not later than the IKE keys"),
        ({"life": [30, 1]}, "1 to 24 hours"),
        ({"key": "short"}, "20 to 64 letters and digits"),
        ({"key": "a" * 30 + '" ; reboot'}, "20 to 64 letters and digits"),
        ({"dh": 21}, "Invalid field: dh"),
        ({"speed": 1}, "Invalid field: speed"),
    ],
)  # fmt: skip
def test_advanced_takes_only_what_it_knows(pair, advanced, said):
    r = pair.client.post("/site-vpn/plan", json=wanted(pair, advanced=advanced))
    assert r.status_code == 422 and said in r.text, r.text
    assert not pair.tasks or all(t["op"] == "vpn-read" for _, t in pair.tasks)


def test_what_two_makes_cannot_do_is_said():
    from types import SimpleNamespace as N

    plan = lambda **adv: site_vpn.Plan(sides=[{"device": "a", "link": "x", "public": "8.8.4.1", "networks": ["10.1.0.0/24"]}, {"device": "b", "link": "x", "public": "8.8.4.2", "networks": ["10.2.0.0/24"]}], advanced=adv)  # fmt: skip
    with pytest.raises(site_vpn.HTTPException, match="does not offer Diffie-Hellman group 20"):  # fmt: skip
        site_vpn._routed(plan(dh=20), [N(platform="fortigate"), N(platform="opnsense")])
    pairs = [["10.1.0.0/24", "10.2.0.0/24"]]
    with pytest.raises(site_vpn.HTTPException, match="cannot keep single pairs apart"):
        site_vpn._routed(plan(pairs=pairs), [N(platform="sophos"), N(platform="meraki-mx")])  # fmt: skip
    assert site_vpn._routed(plan(pairs=pairs), [N(platform="sophos"), N(platform="asa")]) == (False, False, [False, False])  # fmt: skip
    with pytest.raises(site_vpn.HTTPException, match="Neither of these two"):
        site_vpn._routed(plan(ports=["tcp/443"]), [N(platform="asa"), N(platform="mikrotik")])  # fmt: skip
    assert site_vpn._routed(plan(ports=["tcp/443"]), [N(platform="asa"), N(platform="srx")])[2] == [False, True]  # fmt: skip


def test_only_the_chosen_ports_pass(pair):
    forti, palo = pair.boxes[FORTI], pair.boxes[PALO]
    before = forti.state(), palo.text()
    ports = ["tcp/443", "udp/5060-5061", "tcp/22", "tcp/8000-8100"]
    body = wanted(pair, advanced={"ports": ports})
    seen = post(pair, "/plan", **body)
    assert seen["ready"], seen
    assert seen["advanced"] == ["Only TCP 22, 443, 8000-8100 and UDP 5060-5061 pass, whichever site opens the connection. Nothing else does, not even ping. dallas-fw and austin-fw hold the ports in their rules."]  # fmt: skip
    said = {s["name"]: s["lines"][2]["detail"] for s in seen["sides"]}
    assert all(x.startswith("Allow only TCP 22, 443, 8000-8100 and UDP 5060-5061 between") for x in said.values())  # fmt: skip
    for side, found in zip(body["sides"], seen["sides"], strict=True):
        side["approve"] = found["approve"]
    made = post(pair, "", **body, name=seen["name"])
    assert go(pair, made["id"])["state"] == "active"
    name = made["name"]
    assert forti.tables[fg.SERVICE] == [{"name": f"{name}-ports", "tcp-portrange": "22 443 8000-8100", "udp-portrange": "5060-5061", "comment": forti.tables[fg.SERVICE][0]["comment"]}]  # fmt: skip
    rules = [p for p in forti.tables[fg.POLICY] if p["name"].startswith(name)]
    assert [p["service"] for p in rules] == [[{"name": f"{name}-ports"}]] * 2
    text = palo.text().replace("\n", "").replace(" ", "")
    assert f'<entryname="{name}-tcp"><protocol><tcp><port>22,443,8000-8100</port></tcp></protocol>' in text  # fmt: skip
    assert f'<entryname="{name}-udp"><protocol><udp><port>5060-5061</port></udp></protocol>' in text  # fmt: skip
    assert text.count(f"<service><member>{name}-tcp</member><member>{name}-udp</member></service>") == 2  # fmt: skip
    (shown,) = pair.client.get("/site-vpn").json()["vpns"]
    assert shown["ports"] == ["tcp/22", "tcp/443", "tcp/8000-8100", "udp/5060-5061"]
    post(pair, f"/{made['id']}/remove")
    assert go(pair, made["id"])["state"] == "removed"
    assert (forti.state(), palo.text()) == before


@pytest.mark.parametrize("ports", [["tcp/0"], ["tcp/70000"], ["tcp/90-80"], ["icmp/1"], ["443"], []])  # fmt: skip
def test_a_port_is_a_port(pair, ports):
    r = pair.client.post("/site-vpn/plan", json=wanted(pair, advanced={"ports": ports}))
    assert r.status_code == 422, r.text
