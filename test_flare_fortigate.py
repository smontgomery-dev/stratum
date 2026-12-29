"""Stratum Flare set up on a FortiGate over its API (flare_fortigate.py).

The FortiGate is a simulation built from Fortinet's documentation of its API. Nothing here
was captured from a device."""

import asyncio
import json
from urllib.parse import unquote

import httpx
import pytest

import connection_checks
import db
import firewall_feeds as ff
import flare
import flare_fortigate as fg
import flare_link
import flare_setup
import fortigate_setup as setup
from test_app import login
from test_connectors import SITE
from test_flare import add
from test_fortinet import GATE, TOKEN

ACCOUNT = ("stratum", "authentication-one\nprivacy-password-2\n" + TOKEN)
URL = "https://192.0.2.5:6516/feeds/flare.txt"
ALLOW = {"policyid": 7, "name": "lan-out", "action": "accept", "status": "enable", "srcaddr": [{"name": "all"}]}  # fmt: skip


class Forti:
    def __init__(self, version="v7.4.4", several=False):
        self.version, self.several = version, several
        self.glob, self.own, self.boss = {"vdom-mode": "no-vdom"}, {"ngfw-mode": "profile-based"}, {"type": "none"}  # fmt: skip
        self.tables = {fg.FEED: [], fg.POLICY: [dict(ALLOW)], fg.LOCAL: []}
        self.sent, self.refused, self.lost = [], set(), None

    def state(self):
        return json.loads(json.dumps(self.tables))

    def __call__(self, request):
        path = unquote(request.url.path).removeprefix("/api/v2/")
        assert request.headers["authorization"] == "Bearer " + TOKEN
        if request.method == "GET":
            found = {
                "monitor/system/status": {"hostname": "edge-fw"},
                "cmdb/system/global": self.glob,
                "cmdb/system/settings": self.own,
                "cmdb/system/central-management": self.boss,
                **self.tables,
            }.get(path)
            if found is None:
                return httpx.Response(404)
            reply = {"results": found, "vdom": "root", "status": "success", "version": self.version}  # fmt: skip
            every = request.url.params.get("vdom") == "*"
            return httpx.Response(200, json=[reply] if every else reply)
        self.sent.append((request.method, path))
        table = next(t for t in self.tables if path.startswith(t))
        if (request.method, table) in self.refused:
            return httpx.Response(403)
        rows, key = self.tables[table], path.removeprefix(table).strip("/")
        body = json.loads(request.content or b"null")
        uid = "name" if table == fg.FEED else "policyid"
        row = next((r for r in rows if str(r[uid]) == key), None)
        if request.method == "POST":
            if table == fg.LOCAL and isinstance(body["intf"], list) != self.several:
                return httpx.Response(500, json={"status": "error"})
            rows.append(body)
        elif row is None:
            return httpx.Response(404)
        elif request.method == "DELETE":
            used = json.dumps([self.tables[fg.POLICY], self.tables[fg.LOCAL]])
            if table == fg.FEED and fg.NAME + '"}' in used:
                return httpx.Response(500, json={"status": "error"})
            rows.remove(row)
        elif request.url.params.get("action") == "move":
            before = next(r for r in rows if str(r[uid]) == request.url.params["before"])  # fmt: skip
            rows.remove(row)
            rows.insert(rows.index(before), row)
        else:
            row.update(body)
        if self.lost == (request.method, table):
            raise httpx.ReadTimeout("gone")
        return httpx.Response(200, json={"status": "success"})


@pytest.fixture(autouse=True)
def allowed(monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")


def go(gate, op="flare-read", **task):
    job = {"op": op, "remove": False, "approve": "", "resource": URL, "shown": "the Stratum Relay", **task}  # fmt: skip
    return asyncio.run(setup.run(GATE, ACCOUNT, job, httpx.MockTransport(gate)))


def both(gate, **task):
    lines = go(gate, **task)["setup"]
    return go(gate, "flare-apply", approve=setup.digest(lines), **task)


def states(found):
    return {x["part"]: x["state"] for x in found["setup"]}


@pytest.mark.parametrize("several", [False, True])
def test_the_list_and_the_rules(several):
    gate = Forti(several=several)
    before = gate.state()
    assert set(states(go(gate)).values()) == {"change"} and not gate.sent
    assert gate.state() == before
    assert set(states(both(gate)).values()) == {"done"}
    feed = gate.tables[fg.FEED][0]
    assert feed["resource"] == URL and feed["refresh-rate"] == 5
    out, into, own = gate.tables[fg.POLICY]
    assert own == ALLOW  # untouched, below both
    assert into["srcaddr"] == [{"name": fg.NAME}] and into["match-vip"] == "enable"
    assert out["dstaddr"] == [{"name": fg.NAME}] and "match-vip" not in out
    assert into["action"] == out["action"] == "deny"
    assert gate.tables[fg.LOCAL][0]["srcaddr"] == [{"name": fg.NAME}]
    # A second look finds nothing to do.
    assert set(states(go(gate)).values()) == {"ready"}
    # And all of it goes again, the rules before the list they use.
    assert set(states(both(gate, remove=True)).values()) == {"done"}
    assert gate.state() == before
    assert states(go(gate, remove=True)) == {"list": "ready"}


@pytest.mark.parametrize(
    "fault",
    [
        {"refused": {("POST", fg.POLICY)}},
        {"refused": {("POST", fg.LOCAL)}},
        {"refused": {("PUT", fg.POLICY)}},
        {"lost": ("POST", fg.POLICY)},
        {"lost": ("POST", fg.LOCAL)},
    ],
)
def test_a_failure_leaves_nothing_behind(fault):
    gate = Forti()
    before = gate.state()
    for name, value in fault.items():
        setattr(gate, name, value)
    found = both(gate)
    assert found["status"] == "error" and "took its changes back" in found["reason"]
    assert gate.state() == before
    if fault.get("refused"):
        assert "Read/Write on Firewall" in found["reason"]


def test_what_somebody_made_stays():
    gate = Forti()
    theirs = {"policyid": 3, "name": f"{fg.NAME}-in", "action": "deny", "status": "disable"}  # fmt: skip
    gate.tables[fg.POLICY].insert(0, dict(theirs))
    found = both(gate)
    assert states(found)["inbound"] == "skip" and states(found)["outbound"] == "done"
    assert theirs in gate.tables[fg.POLICY]
    # A list that reads from elsewhere is changed, and set back when something fails.
    gate = Forti()
    old = {"name": fg.NAME, "type": "address", "resource": "https://old.example.net/x", "refresh-rate": 60, "status": "enable"}  # fmt: skip
    gate.tables[fg.FEED].append(dict(old))
    gate.refused = {("POST", fg.POLICY)}
    assert "took its changes back" in both(gate)["reason"]
    assert gate.tables[fg.FEED] == [old]


def test_changed_since_the_review():
    gate = Forti()
    lines = go(gate)["setup"]
    gate.tables[fg.POLICY].insert(0, {"policyid": 9, "name": f"{fg.NAME}-in", "action": "accept"})  # fmt: skip
    found = go(gate, "flare-apply", approve=setup.digest(lines))
    assert "changed since you checked" in found["reason"] and not gate.sent


def test_where_it_does_not_start():
    for name, value, word in (
        ("glob", {"vdom-mode": "multi-vdom"}, "VDOMs"),
        ("own", {"ngfw-mode": "policy-based"}, "policy-based"),
        ("boss", {"type": "fortimanager"}, "FortiManager"),
    ):
        gate = Forti()
        setattr(gate, name, value)
        assert word in go(gate)["reason"]
    # Before 7.2.4 a feed cannot be used for the FortiGate's own pages.
    gate = Forti("v7.2.3")
    found = both(gate)
    assert states(found)["local"] == "skip" and states(found)["inbound"] == "done"
    assert not gate.tables[fg.LOCAL]


# ------------------------------------------------------------------ through Stratum


@pytest.fixture
def edge(client, monkeypatch):
    """A FortiGate with an API key at a site without a Stratum Relay."""
    gate = Forti()
    run = setup.run

    async def simulated(address, account, task):
        return await run(address, account, task, httpx.MockTransport(gate))

    monkeypatch.setattr(setup, "run", simulated)
    monkeypatch.setattr(flare_link, "origin", lambda: "https://stratum.example.net")
    monkeypatch.setattr(flare_link, "_file", {"sha": None, "text": b""})
    login(client)
    client.post("/sites", json={"name": SITE})
    body = {"name": "edge-fw", "address": GATE, "site": SITE, "platform": "fortigate", "username": ACCOUNT[0], "password": ACCOUNT[1]}  # fmt: skip
    answer = client.post("/devices", json=body)
    assert answer.is_success, answer.text
    gate.uid = answer.json()["id"]
    add(client)
    return gate


def ask(client, gate, **more):
    """The page's request, with a worker beside it as in production."""
    import threading

    stop = threading.Event()

    def worker():
        while not stop.is_set():
            asyncio.run(connection_checks.once())
            stop.wait(0.05)

    side = threading.Thread(target=worker)
    side.start()
    try:
        return client.post("/flare/firewall", json={"device": gate.uid, **more})
    finally:
        stop.set()
        side.join()


def writes(monkeypatch, on=True):
    monkeypatch.setattr(flare_setup.port_config, "enabled", lambda c: on)


def test_from_the_page(client, edge, monkeypatch):
    writes(monkeypatch)
    assert client.get("/flare").json()["sites"][0]["firewalls"] == [{"id": edge.uid, "name": "edge-fw", "platform": "fortigate"}]  # fmt: skip
    seen = ask(client, edge).json()
    assert {x["state"] for x in seen["lines"]} == {"change"} and not edge.sent
    assert "stratum/flare/" not in json.dumps(seen)  # the secret is not shown
    made = ask(client, edge, approve=seen["approve"]).json()
    assert {x["state"] for x in made["lines"]} == {"done"}, made
    # The address that the FortiGate got opens the list.
    link = edge.tables[fg.FEED][0]["resource"].removeprefix("https://stratum.example.net")  # fmt: skip
    flare.make()
    ff.run_due()
    assert client.get(link).text == "192.0.2.1\n"
    # Known again without the secret, which Stratum did not keep.
    again = ask(client, edge).json()
    assert {x["state"] for x in again["lines"]} == {"ready"}
    with db.engine.connect() as c:
        rows = str(db.run(c, "SELECT * FROM audit").all())
    assert "Stratum Flare set up on a FortiGate" in rows
    assert link.split("/")[3] not in rows
    gone = ask(client, edge, remove=True).json()
    assert ask(client, edge, remove=True, approve=gone["approve"]).is_success
    assert client.get(link).status_code == 404
    assert edge.tables[fg.POLICY] == [ALLOW]


def test_who_may_and_when(client, edge, monkeypatch):
    writes(monkeypatch, False)
    assert "Device changes are turned off" in ask(client, edge).text
    writes(monkeypatch)
    monkeypatch.setattr(flare_setup.approvals, "required", lambda c, t: True)
    assert "second administrator" in ask(client, edge).text
    monkeypatch.setattr(flare_setup.approvals, "required", lambda c, t: False)
    edge.refused = {("POST", fg.POLICY)}
    seen = ask(client, edge).json()
    failed = ask(client, edge, approve=seen["approve"]).json()
    assert "Read/Write on Firewall" in failed["error"]
    assert "set fwgrp read-write" in failed["rights"]
    assert client.get("/flare").json()["sites"][0]["link"] is None
    assert not edge.tables[fg.FEED]
    with db.engine.begin() as c:
        db.run(c, "DELETE FROM plugin_sites")
    assert ask(client, edge).status_code >= 400


def test_an_older_relay_is_not_mistaken(client, edge, monkeypatch):
    writes(monkeypatch)

    async def old(*_, **__):
        return {"status": "online", "setup": [{"part": "user", "state": "change", "detail": "x"}]}  # fmt: skip

    monkeypatch.setattr(connection_checks, "run_check", old)
    assert "too old" in client.post("/flare/firewall", json={"device": edge.uid}).json()["error"]  # fmt: skip
