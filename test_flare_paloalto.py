"""Stratum Flare set up on a Palo Alto firewall over its XML API (flare_paloalto.py).

The firewall is a simulation built from Palo Alto's documentation of its API: a running and
a candidate configuration, locks and commits. Nothing here was captured from a device."""

import asyncio
import copy
import json
import re
import xml.etree.ElementTree as ET
from urllib.parse import parse_qsl

import httpx
import pytest

import connection_checks
import db
import flare_link
import flare_paloalto as pa
import flare_setup
import fortigate_setup as setup
from test_app import login
from test_connectors import SITE
from test_flare import add
from test_flare_fortigate import ask, states, writes

KEY = "only-for-testing-key"
ACCOUNT = ("stratum", "authentication-one\nprivacy-password-2\n" + KEY)
HOST = "192.0.2.200"
START = """<vsys><rulebase><security><rules>
<entry name="web in"><from><member>untrust</member></from><to><member>dmz</member></to>
<source><member>any</member></source><destination><member>web &amp; mail</member></destination>
<action>allow</action><log-setting>to-stratum</log-setting></entry>
<entry name="out"><source><member>any</member></source><action>allow</action></entry>
</rules></security></rulebase></vsys>"""
OK = '<response status="success" code="20"><msg>command succeeded</msg></response>'


class Palo:
    def __init__(self):
        self.running, self.candidate = ET.fromstring(START), ET.fromstring(START)
        self.multi, self.panorama, self.ha = "off", "", "<enabled>no</enabled>"
        self.jobs, self.busy, self.lock, self.outcome = {}, False, None, "OK"
        self.sent, self.refused, self.lost, self.polls = [], set(), None, 1
        self.edited = False  # somebody else's change that waits for a commit

    def text(self, which="running"):
        return ET.tostring(getattr(self, which)).decode()

    def names(self, which="running"):
        root = getattr(self, which)
        return (
            [e.get("name") for e in root.findall("external-list/entry")],
            [e.get("name") for e in root.findall("rulebase/security/rules/entry")],
        )

    def __call__(self, request):
        assert request.headers["x-pan-key"] == KEY and request.url.path == "/api/"
        assert KEY not in str(request.url) and not request.url.query
        q = dict(parse_qsl(request.content.decode()))
        kind = q["type"] if q["type"] != "config" else q["action"]
        cmd = q.get("cmd", "")
        change = kind in ("set", "edit", "delete", "move", "commit") or "config-lock" in cmd  # fmt: skip
        if change:
            self.sent.append((kind, q.get("xpath") or cmd))
        if kind in self.refused:
            return httpx.Response(200, text='<response status="error" code="16"><msg><line>Unauthorized request</line></msg></response>')  # fmt: skip
        if change and self.lock == "somebody":
            return httpx.Response(200, text='<response status="error" code="13"><msg><line>Config for scope shared is currently locked by bob</line></msg></response>')  # fmt: skip
        reply = self.op(cmd) if kind == "op" else self.commit() if kind == "commit" else self.config(kind, q)  # fmt: skip
        if self.lost == kind:
            self.lost = None
            raise httpx.ReadTimeout("gone")
        return httpx.Response(200, text=reply)

    def op(self, cmd):
        def said(text):
            return f'<response status="success"><result>{text}</result></response>'

        if "system" in cmd:
            return said(f"<system><hostname>pa</hostname><multi-vsys>{self.multi}</multi-vsys></system>")  # fmt: skip
        if "panorama-status" in cmd:
            return said(self.panorama)
        if "high-availability" in cmd:
            return said(self.ha)
        if "pending-changes" in cmd:
            waits = self.edited or self.text() != self.text("candidate")
            return said("yes" if waits else "no")
        if "<processing>" in cmd:
            return said("<job><id>2</id><type>Commit</type><status>ACT</status></job>" if self.busy else "")  # fmt: skip
        if "<jobs><id>" in cmd:
            job = re.search(r"<id>(\d+)</id>", cmd)[1]
            self.jobs[job] -= 1
            if self.jobs[job] >= 0:
                return said(f"<job><id>{job}</id><status>ACT</status><result>PEND</result></job>")  # fmt: skip
            if self.outcome == "OK":
                self.running, self.edited = copy.deepcopy(self.candidate), False
            return said(f"<job><id>{job}</id><status>FIN</status><result>{self.outcome}</result></job>")  # fmt: skip
        self.lock = "stratum" if "<add>" in cmd else None
        return OK

    def commit(self):
        if not self.edited and self.text() == self.text("candidate"):
            return '<response status="success" code="19"><msg>There are no changes to commit.</msg></response>'
        self.jobs["4"] = self.polls
        return '<response status="success" code="19"><result><msg><line>Commit job enqueued with jobid 4</line></msg><job>4</job></result></response>'

    def config(self, kind, q):
        assert q["xpath"].startswith(pa.VSYS + "/")
        steps = re.findall(r"([\w-]+)(?:\[@name='([^']+)'\])?", q["xpath"][len(pa.VSYS) :])  # fmt: skip
        node, above = self.running if kind == "show" else self.candidate, None
        for tag, name in steps:
            above = node
            node = next((e for e in above if e.tag == tag and e.get("name") == (name or None)), None)  # fmt: skip
            if node is None:
                if kind == "show":
                    return '<response status="error"><msg><line>No such node</line></msg></response>'
                if kind in ("get", "delete"):
                    return '<response status="success" code="7"><result/></response>'
                node = ET.SubElement(above, tag, {"name": name} if name else {})
        if kind in ("show", "get"):
            out = copy.deepcopy(node)
            if kind == "get":  # the marks of the candidate configuration
                for e in out.iter():
                    e.attrib |= {"admin": "bob", "dirtyId": "3", "time": "2026/12/29"}
            return f'<response status="success" code="19"><result total-count="1">{ET.tostring(out).decode()}</result></response>'
        if kind == "delete":
            if node.tag == "entry" and above.tag == "external-list" and f"<member>{pa.NAME}</member>" in self.text("candidate"):  # fmt: skip
                return '<response status="error" code="10"><msg><line>cannot be deleted because of references</line></msg></response>'
            above.remove(node)
        elif kind == "move":
            above.remove(node)
            rows = [e.get("name") for e in above]
            above.insert(0 if q["where"] == "top" else rows.index(q["dst"]) + 1, node)
        elif kind == "set":
            for part in ET.fromstring(f"<x>{q['element']}</x>"):
                node.append(part)
        else:
            new = ET.fromstring(q["element"])
            assert new.tag == node.tag and new.get("name") == node.get("name")
            place = list(above).index(node)
            above.remove(node)
            above.insert(place, new)
        return OK


@pytest.fixture(autouse=True)
def allowed(monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")


def run(gate, op="read", **task):
    job = {"op": "paloalto-" + op, "remove": False, "approve": "", "resource": "https://192.0.2.5:6516/feeds/flare.txt?a&b", "shown": "the Stratum Relay", "pause": 0, **task}  # fmt: skip
    return asyncio.run(setup.run(HOST, ACCOUNT, job, httpx.MockTransport(gate)))


def begin(gate, **task):
    found = run(gate, **task)
    assert "setup" in found, found
    return run(gate, "apply", approve=setup.digest(found["setup"]), **task)


def both(gate, **task):
    found = begin(gate, **task)
    return run(gate, "watch", job=found["job"]) if found.get("job") else found


def test_the_list_and_the_rules():
    gate = Palo()
    before = gate.text()
    seen = run(gate)
    assert states(seen) == dict.fromkeys(("list", "inbound", "outbound", "commit"), "change")  # fmt: skip
    assert "profile to-stratum" in seen["setup"][1]["detail"] and not gate.sent
    found = begin(gate)
    assert found["job"] == 4 and gate.lock is None and gate.text() == before
    # Locked before the first change and until the commit has started.
    kinds = [k for k, _ in gate.sent]
    assert kinds[0] == kinds[-1] == "op" and kinds[-2] == "commit"
    assert states(run(gate, "watch", job=4)) == {"commit": "done"}
    assert gate.names() == ([pa.NAME], [f"{pa.NAME}-in", f"{pa.NAME}-out", "web in", "out"])  # fmt: skip
    into, out = gate.running.findall("rulebase/security/rules/entry")[:2]
    assert into.findtext("source/member") == pa.NAME == out.findtext("destination/member")  # fmt: skip
    assert into.findtext("action") == out.findtext("action") == "deny"
    assert into.findtext("log-setting") == "to-stratum"
    assert gate.running.findtext("external-list/entry/type/ip/url").endswith("?a&b")
    assert set(states(run(gate)).values()) == {"ready"}
    # And all of it goes again, the rules before the list they use.
    assert states(both(gate, remove=True)) == {"commit": "done"}
    assert gate.names() == ([], ["web in", "out"])
    assert states(run(gate, remove=True)) == {"list": "ready"}


def test_a_long_commit_is_followed_in_parts(monkeypatch):
    monkeypatch.setattr(pa, "WATCH", -1)
    gate = Palo()
    gate.polls = 2
    assert begin(gate)["job"] == 4
    assert [run(gate, "watch", job=4)["job"] for _ in range(3)] == [4, 4, None]


@pytest.mark.parametrize("fault", ["move", "commit", "edit-url"])
@pytest.mark.parametrize("how", ["refused", "lost"])
def test_a_failure_leaves_nothing_behind(fault, how):
    gate = Palo()
    if fault == "edit-url":
        assert both(gate)["status"] == "online"
        gate.running.find("external-list/entry/type/ip/url").text = "https://old/"
        gate.candidate = copy.deepcopy(gate.running)
        fault = "edit"
    if (fault, how) == ("commit", "lost"):
        return  # below: it may have started
    before = gate.text()
    if how == "lost":
        gate.lost = fault
    else:
        gate.refused = {fault}
    found = begin(gate)
    assert found["status"] == "error" and gate.lock is None
    if fault != "edit" or how == "lost":  # restoring takes an edit too
        assert "took its changes back" in found["reason"], found
        assert gate.text() == gate.text("candidate") == before
    else:
        assert "could not take all" in found["reason"]
    if how == "refused":
        assert "under XML API" in found["reason"]


def test_a_commit_that_fails_is_taken_back():
    gate = Palo()
    gate.outcome = "FAIL"
    before = gate.text()
    found = both(gate)
    assert "refused the commit, so nothing changed. Stratum took its changes back" in found["reason"]  # fmt: skip
    assert "Job 4" in found["reason"]
    assert gate.text() == gate.text("candidate") == before


def test_what_an_unwatched_failure_left_is_cleared_first():
    gate = Palo()
    gate.outcome = "FAIL"
    begin(gate)
    gate.jobs.clear()
    gate.outcome = "OK"
    assert gate.text() != gate.text("candidate")
    seen = run(gate)
    assert "earlier try" in seen["setup"][-1]["detail"]
    assert states(both(gate)) == {"commit": "done"}
    assert gate.names()[1][:2] == [f"{pa.NAME}-in", f"{pa.NAME}-out"]
    # With somebody else's changes beside the leftovers it stops, and keeps theirs.
    gate = Palo()
    begin(gate)
    ET.SubElement(gate.candidate.find("rulebase/security/rules"), "entry", {"name": "bob"})  # fmt: skip
    found = begin(gate)
    assert "Commit or revert them there first" in found["reason"]
    assert gate.names("candidate") == ([], ["web in", "out", "bob"]) and gate.lock is None  # fmt: skip


def test_nobody_elses_changes_are_committed():
    gate = Palo()
    gate.edited = True
    assert "Commit or revert them there first" in run(gate)["reason"]
    # Made between the review and the change.
    gate.edited = False
    lines = run(gate)["setup"]
    ET.SubElement(gate.candidate.find("rulebase/security/rules"), "entry", {"name": "bob"})  # fmt: skip
    found = run(gate, "apply", approve=setup.digest(lines))
    assert "Commit or revert" in found["reason"] and not gate.sent
    gate = Palo()
    lines = run(gate)["setup"]
    gate.lock = "somebody"
    found = run(gate, "apply", approve=setup.digest(lines))
    assert "holds a lock" in found["reason"] and gate.names("candidate")[0] == []


def test_where_it_does_not_start():
    for name, value, word in (
        ("multi", "on", "several virtual systems"),
        ("panorama", "Panorama Server 1 : 192.0.2.9 Connected : no", "Panorama"),
        ("ha", "<enabled>yes</enabled><group><local-info><state>passive</state></local-info></group>", "not the active one"),
        ("busy", True, "A commit is running"),
        ("refused", {"op"}, "Operational Requests"),
        ("refused", {"show"}, "Configuration"),
    ):  # fmt: skip
        gate = Palo()
        setattr(gate, name, value)
        assert word in run(gate)["reason"]
        assert not gate.sent
    gate = Palo()
    gate.ha = "<enabled>yes</enabled><group><local-info><state>active-primary</state></local-info></group>"
    assert "setup" in run(gate)


def test_what_somebody_made_stays():
    gate = Palo()
    for root in (gate.running, gate.candidate):
        rules = root.find("rulebase/security/rules")
        entry = ET.SubElement(rules, "entry", {"name": f"{pa.NAME}-in"})
        ET.SubElement(entry, "action").text = "allow"
    seen = states(run(gate))
    assert seen["inbound"] == "skip" and seen["outbound"] == "change"
    both(gate)
    assert gate.names()[1] == [f"{pa.NAME}-out", "web in", "out", f"{pa.NAME}-in"]
    lines = run(gate, remove=True)["setup"]
    gate.running = ET.fromstring(START)
    gate.candidate = ET.fromstring(START)
    found = run(gate, "apply", approve=setup.digest(lines), remove=True)
    assert "changed since you checked" in found["reason"]


def test_the_key_never_reaches_an_unknown_certificate(monkeypatch):
    class Other(httpx.MockTransport):
        async def handle_async_request(self, request):
            raise httpx.ConnectError("certificate verify failed")

    job = {"op": "paloalto-read", "remove": False}
    found = asyncio.run(setup.run(HOST, ACCOUNT, job, Other(lambda r: None)))
    assert found["status"] == "error" and KEY not in json.dumps(found)
    assert "outside the permitted" in asyncio.run(setup.run("8.8.8.8", ACCOUNT, job))["reason"]  # fmt: skip


# ------------------------------------------------------------------ through Stratum


@pytest.fixture
def edge(client, monkeypatch):
    gate, real = Palo(), setup.run

    async def simulated(address, account, task):
        return await real(address, account, {**task, "pause": 0}, httpx.MockTransport(gate))  # fmt: skip

    monkeypatch.setattr(setup, "run", simulated)
    monkeypatch.setattr(flare_link, "origin", lambda: "https://stratum.example.net")
    login(client)
    client.post("/sites", json={"name": SITE})
    body = {"name": "pa-edge", "address": HOST, "site": SITE, "platform": "panos", "username": ACCOUNT[0], "password": ACCOUNT[1]}  # fmt: skip
    answer = client.post("/devices", json=body)
    assert answer.is_success, answer.text
    gate.uid = answer.json()["id"]
    add(client)
    writes(monkeypatch)
    return gate


def audit():
    with db.engine.connect() as c:
        return str(db.run(c, "SELECT * FROM audit").all())


def test_from_the_page(client, edge):
    assert client.get("/flare").json()["sites"][0]["firewalls"] == [{"id": edge.uid, "name": "pa-edge", "platform": "panos"}]  # fmt: skip
    seen = ask(client, edge).json()
    assert "stratum/flare/" not in json.dumps(seen) and not edge.sent
    made = ask(client, edge, approve=seen["approve"]).json()
    assert made["job"] == 4, made
    assert "Flare committed" not in audit()
    done = ask(client, edge, job=4).json()
    assert done["job"] is None and done["lines"][0]["state"] == "done"
    link = edge.running.findtext("external-list/entry/type/ip/url")
    assert client.get(link.removeprefix("https://stratum.example.net")).status_code != 404  # fmt: skip
    assert "Stratum Flare committed on a Palo Alto firewall" in audit()
    assert link.split("/")[-2] not in audit()
    assert {x["state"] for x in ask(client, edge).json()["lines"]} == {"ready"}
    gone = ask(client, edge, remove=True).json()
    ask(client, edge, remove=True, approve=gone["approve"])
    # The address opens the list until the firewall no longer asks for it.
    assert client.get("/flare").json()["sites"][0]["link"]
    assert ask(client, edge, remove=True, job=4).json()["job"] is None
    assert client.get("/flare").json()["sites"][0]["link"] is None


def test_a_refusal_says_what_the_key_needs(client, edge):
    edge.refused = {"set"}
    seen = ask(client, edge).json()
    failed = ask(client, edge, approve=seen["approve"]).json()
    assert "under XML API" in failed["error"] and "Admin Roles" in failed["rights"]
    edge.refused, edge.outcome = set(), "FAIL"
    ask(client, edge, approve=ask(client, edge).json()["approve"])
    failed = ask(client, edge, job=4).json()
    assert "refused the commit" in failed["error"] and failed["rights"] is None
    assert "not committed on a Palo Alto" in audit()


def test_an_older_relay_is_not_mistaken(client, edge, monkeypatch):
    for reply in (
        {"status": "error", "reason": "Nothing answers. The FortiGate must allow it."},
        {"status": "online", "steps": [], "setup": None},
    ):

        async def old(*_, _reply=reply, **__):
            return _reply

        monkeypatch.setattr(connection_checks, "run_check", old)
        body = {"device": edge.uid}
        assert "too old" in client.post("/flare/firewall", json=body).json()["error"]


def test_the_relay_may_send_the_job_back():
    import remote_results

    found = begin(Palo())
    kept = remote_results.Check.model_validate(found).model_dump()
    assert kept["job"] == 4 and kept["setup"][-1]["part"] == "commit"
    assert flare_setup.PARTS >= {x["part"] for x in kept["setup"]}
