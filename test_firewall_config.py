"""Change a firewall's rules, addresses and services (firewall_config.py,
firewall_device.py, firewall_access.py).

The firewall is a simulation of the FortiOS REST API that keeps what it is sent. Nothing
here was captured from a device.
"""

import asyncio
import json
from urllib.parse import unquote

import httpx
import pytest

import db
import drivers
import firewall_access
import firewall_config as fc
import firewall_device as fd
import offboard
import poll
from test_app import login
from test_approvals import answer, people, requests, require
from test_firewall_rules import TABLES, policy

TOKEN = "write-token-of-the-test-gate"
HOST = "192.0.2.95"
ACCOUNT = ("snmp", f"auth-secret\npriv-secret\n{TOKEN}")
KEYS = {"cmdb/firewall/policy": "policyid"}


class Gate:
    """A FortiGate that keeps its tables and takes POST, PUT, DELETE and move."""

    def __init__(self, *policies, places=("root",)):
        self.tables = {}
        for place in places:
            for path, rows in TABLES.items():
                self.tables[place, path] = json.loads(json.dumps(rows))
            self.tables[place, "cmdb/firewall.schedule/recurring"] = [{"name": "always"}, {"name": "work"}]  # fmt: skip
            self.tables[place, "cmdb/firewall/policy"] = []
        self.tables[places[0], "cmdb/firewall/policy"] = json.loads(json.dumps(policies))  # fmt: skip
        self.sent = []  # Every write: (method, path, params, body).
        self.fail = lambda method, path, params, body: None  # A status to answer with.
        self.drop = lambda method, path, body: ()  # Fields it silently ignores.
        self.dead = False
        self.transport = httpx.MockTransport(self.respond)

    def rows(self, path="cmdb/firewall/policy", place="root"):
        return self.tables[place, path]

    def policy(self, number, place="root"):
        return next((p for p in self.rows(place=place) if p["policyid"] == number), None)  # fmt: skip

    def order(self, place="root"):
        return [p["policyid"] for p in self.rows(place=place)]

    def respond(self, request):
        if self.dead:
            raise httpx.ConnectError("gone")
        assert request.headers["authorization"] == f"Bearer {TOKEN}"
        assert TOKEN not in str(request.url)
        path = request.url.raw_path.decode().split("?")[0].removeprefix("/api/v2/")
        params = dict(request.url.params)
        if request.method == "GET":
            places = sorted({p for p, _ in self.tables})
            if status := self.fail("GET", path, params, None):
                return httpx.Response(status)
            if (places[0], path) not in self.tables:
                return httpx.Response(404)
            return httpx.Response(
                200,
                json=[
                    {"status": "success", "vdom": p, "results": self.tables[p, path]}
                    for p in places
                ],
            )
        body = json.loads(request.content) if request.content else None
        self.sent.append((request.method, path, params, body))
        if status := self.fail(request.method, path, params, body):
            return httpx.Response(status, json={"status": "error"})
        place = params["vdom"]
        for skip in self.drop(request.method, path, body):
            body.pop(skip, None)
        if request.method == "POST":
            key = KEYS.get(path, "name")
            rows = self.tables[place, path]
            if any(r[key] == body[key] for r in rows):
                return httpx.Response(500, json={"status": "error", "error": -5})
            rows.append(dict(body))
            return self.good()
        path, _, name = path.rpartition("/")
        key, rows = KEYS.get(path, "name"), self.tables[place, path]
        row = next((r for r in rows if str(r[key]) == unquote(name)), None)
        if row is None:
            return httpx.Response(404, json={"status": "error"})
        if request.method == "DELETE":
            rows.remove(row)
        elif params.get("action") == "move":
            rows.remove(row)
            other = params.get("before") or params["after"]
            at = next(i for i, r in enumerate(rows) if str(r[key]) == other)
            rows.insert(at + ("after" in params), row)
        else:
            row.update(body)
        return self.good()

    @staticmethod
    def good():
        return httpx.Response(200, json={"status": "success", "http_status": 200})


@pytest.fixture(autouse=True)
def fast(monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    monkeypatch.setattr(drivers, "PORT_RETRY", (0, 0))
    monkeypatch.setattr(drivers, "UNDO_SETTLE", 0)


def carry(gate, alive=None, **job):
    return asyncio.run(
        drivers.port_job(
            "fortigate", HOST, ACCOUNT, {"port": fd.FIREWALL, "kind": "firewall", **job}, gate.transport, alive
        )
    )  # fmt: skip


def state(gate):
    found = carry(gate, op="read")
    assert found["code"] == "read"
    # What crosses the connector boundary is what the server works with.
    return json.loads(json.dumps(fc.State.model_validate(found["settings"], strict=True).model_dump(by_alias=True)))  # fmt: skip


def apply(gate, topic, before, after, **more):
    return carry(gate, op="apply", topic=topic, before=before, after=after, undo="skip", **more)  # fmt: skip


def rule(gate, number, place="root"):
    return fd.find(state(gate), "rules", f"{place}|{number}")


# ------------------------------------------------------------ the driver


def test_reading_shows_what_can_be_changed():
    gate = Gate(policy(1), policy(2, nat="enable", users=("ann",)))
    found = state(gate)
    first, second = found["rules"]
    assert (first["above"], second["above"]) == (2, 0)
    assert not first["limited"] and second["limited"] and second["nat"]
    kinds = {a["name"]: (a["kind"], a["value"]) for a in found["addresses"]}
    assert kinds["office"] == ("subnet", "10.1.0.0/16")
    assert kinds["low"] == ("range", "10.1.2.0-10.1.2.127")
    assert kinds["vendor"] == ("fqdn", "vendor.example") and kinds["land"][0] == "other"
    ports = {s["name"]: (s["tcp"], s["udp"], s["other"]) for s in found["services"]}
    assert ports["DNS"] == ("53", "53", False) and ports["NARROW"][2]
    # An interface that is in a zone cannot be named in a rule.
    assert ["root", "outside"] in found["links"] and ["root", "wan1"] not in found["links"]  # fmt: skip
    assert not gate.sent


def test_a_new_rule_is_off_until_it_is_in_its_place():
    gate = Gate(policy(1), policy(2))
    new = {**rule(gate, 1), "id": 3, "name": "To web", "service": ["HTTPS"], "above": 2}
    result = apply(gate, "rules", {}, new)
    assert result["code"] == "applied"
    assert gate.order() == [1, 3, 2] and gate.policy(3)["status"] == "enable"
    assert [(m, p.get("action")) for m, _, p, _ in gate.sent] == [("POST", None), ("PUT", "move"), ("PUT", None)]  # fmt: skip
    assert gate.sent[0][3]["status"] == "disable"
    assert fd.find(result["settings"], "rules", "root|3") == new


def test_a_change_sends_only_what_differs_and_can_move_to_the_end():
    gate = Gate(policy(1), policy(2), policy(3))
    old = rule(gate, 1)
    assert apply(gate, "rules", old, {**old, "comment": "Desk", "above": 0})["code"] == "applied"  # fmt: skip
    assert gate.order() == [2, 3, 1]
    assert gate.sent[-1][3] == {"comments": "Desk"}


def test_addresses_and_services_with_odd_names():
    gate = Gate(policy(1))
    new = {"place": "root", "name": "lab/a b", "kind": "subnet", "value": "10.7.0.0/24", "comment": ""}  # fmt: skip
    assert apply(gate, "addresses", {}, new)["code"] == "applied"
    assert gate.rows("cmdb/firewall/address")[-1]["subnet"] == "10.7.0.0 255.255.255.0"
    other = {**new, "kind": "range", "value": "10.7.0.5-10.7.0.9"}
    assert apply(gate, "addresses", new, other)["code"] == "applied"
    assert apply(gate, "addresses", other, {})["code"] == "applied"
    assert "cmdb/firewall/address/lab%2Fa%20b" in [p for _, p, _, _ in gate.sent]
    old = fd.find(state(gate), "services", "root|HTTPS")
    assert apply(gate, "services", old, {**old, "tcp": "443 8443-8445"})["code"] == "applied"  # fmt: skip


def test_a_vdom_gets_its_own_change():
    gate = Gate(policy(1), places=("root", "guest"))
    new = {**rule(gate, 1), "place": "guest", "id": 1, "name": "Guests"}
    assert apply(gate, "rules", {}, new)["code"] == "applied"
    assert gate.order("guest") == [1] and gate.policy(1)["name"] == "rule-1"
    assert {p["vdom"] for _, _, p, _ in gate.sent} == {"guest"}


def test_nothing_is_sent_when_the_firewall_has_something_else():
    gate = Gate(policy(1), policy(2))
    old = rule(gate, 1)
    gate.policy(1)["comments"] = "changed on the firewall"
    result = apply(gate, "rules", old, {**old, "enabled": False})
    assert result["code"] == "changed" and not gate.sent
    # Its place counts too: another rule went in between.
    gate = Gate(policy(1), policy(9), policy(2))
    assert apply(gate, "rules", old, {**old, "enabled": False})["code"] == "changed"
    assert not gate.sent


@pytest.mark.parametrize("status,code", [(403, "refused"), (401, "refused"), (500, "rejected")])  # fmt: skip
def test_a_refused_write_leaves_the_firewall_alone(status, code):
    gate = Gate(policy(1))
    old = rule(gate, 1)
    gate.fail = lambda method, *_: status if method != "GET" else None
    assert apply(gate, "rules", old, {**old, "enabled": False})["code"] == code
    assert gate.policy(1)["status"] == "enable"


def test_half_a_change_is_put_back():
    gate = Gate(policy(1), policy(2))
    old, before = rule(gate, 1), json.dumps(gate.rows())
    # The move is taken, the fields are not.
    gate.fail = lambda m, p, params, body: 500 if body and "comments" in body and body["comments"] == "x" else None  # fmt: skip
    assert apply(gate, "rules", old, {**old, "comment": "x", "above": 0})["code"] == "rejected"  # fmt: skip
    assert json.dumps(gate.rows()) == before
    # A new rule that cannot be put in its place does not stay behind.
    gate.fail = lambda m, p, params, body: 500 if params.get("action") else None
    new = {**old, "id": 3, "name": "New", "above": 1}
    assert apply(gate, "rules", {}, new)["code"] == "rejected"
    assert gate.order() == [1, 2]


def test_a_field_the_firewall_ignores_undoes_the_change():
    gate = Gate(policy(1))
    old, before = rule(gate, 1), json.dumps(gate.rows())
    gate.drop = lambda method, path, body: ("schedule",)
    after = {**old, "schedule": "work", "service": ["HTTPS"]}
    assert apply(gate, "rules", old, after)["code"] == "reverted"
    assert json.dumps(gate.rows()) == before


def test_a_site_that_lost_the_server_puts_the_old_settings_back():
    async def lost(since):
        return False

    gate = Gate(policy(1), policy(2))
    old, before = rule(gate, 1), json.dumps(gate.rows())
    after = {**old, "enabled": False, "service": ["HTTPS"], "above": 0}
    assert apply(gate, "rules", old, after, alive=lost)["code"] == "undone"
    assert json.dumps(gate.rows()) == before
    # Also what was removed, with the settings Stratum does not show.
    gate.policy(2).update({"status": "disable", "av-profile": "strict"})
    gone = rule(gate, 2)
    assert apply(gate, "rules", gone, {}, alive=lost)["code"] == "undone"
    assert gate.policy(2)["av-profile"] == "strict" and gate.order() == [1, 2]


def test_no_answer_after_the_change_is_said():
    gate = Gate(policy(1))
    old = rule(gate, 1)

    def die(method, *_):
        gate.dead = method != "GET"

    gate.fail = die
    result = apply(gate, "rules", old, {**old, "enabled": False})
    assert (result["code"], result["settings"]) == ("unconfirmed", None)


@pytest.mark.parametrize(
    "more",
    [
        {"name": 'x" ; set'},
        {"name": "x" * 36},
        {"comment": "a\nb"},
        {"source": []},
        {"source": ["a\n"]},
        {"source": "all"},
        {"action": "ipsec"},
        {"action": "deny", "nat": True},
        {"above": 1},
        {"id": 2},
        {"limited": True, "nat": True},
        {"extra": 1},
    ],
)
def test_the_poller_checks_every_value_again(more):
    gate = Gate(policy(1))
    old = rule(gate, 1)
    assert apply(gate, "rules", old, {**old, **more})["code"] == "unsupported"
    assert not gate.sent


def test_a_limited_rule_changes_only_what_is_shown_in_full():
    gate = Gate(policy(1, users=("ann",)), policy(2))
    old = rule(gate, 1)
    assert apply(gate, "rules", old, {**old, "service": ["HTTPS"]})["code"] == "unsupported"  # fmt: skip
    assert apply(gate, "rules", old, {**old, "enabled": False, "above": 0})["code"] == "applied"  # fmt: skip
    assert gate.sent[-1][3] == {"status": "disable"}


def test_an_enabled_rule_and_other_makes_are_never_removed():
    gate = Gate(policy(1))
    old = rule(gate, 1)
    assert apply(gate, "rules", old, {})["code"] == "unsupported"
    assert not fd.valid("panos", "rules", old, {**old, "enabled": False})
    assert not fd.valid("fortigate", "routes", {}, old)


# ------------------------------------------------------------ the server


def account(client, uid):
    with db.engine.begin() as c:
        secret = db.vault().encrypt(json.dumps(list(ACCOUNT)).encode()).decode()
        db.run(c, "UPDATE devices SET secret=:s WHERE id=:i", s=secret, i=uid)


@pytest.fixture
def gated(client):
    """A FortiGate at a central site, with changes turned on for it."""
    login(client)
    gate = Gate(policy(1), policy(2, status="disable"), policy(3, srcaddr=("office",)))
    gate.rows("cmdb/system/zone").clear()  # So a rule can name wan1.
    made = client.post(
        "/devices",
        json={"name": "edge", "address": HOST, "site": "Central", "platform": "fortigate", "username": ACCOUNT[0], "password": ACCOUNT[1]},
    )  # fmt: skip
    assert made.status_code == 201, made.text
    gate.uid = made.json()["id"]
    gate.url = f"/devices/{gate.uid}/firewall-config"
    return gate


def allow(client, gate, **more):
    r = client.post(f"/devices/{gate.uid}/firewall-access", json={"config": True, **more})  # fmt: skip
    assert r.is_success, r.text
    port_writes(client, True)


def port_writes(client, on):
    r = client.post("/settings/device-writes", json={"name": "ports", "enabled": on})
    assert r.is_success, r.text


def work(gate):
    """The poller carries out what is queued."""
    assert asyncio.run(poll.port_once(gate.transport))


def load(client, gate):
    assert client.post(gate.url + "/read").is_success
    work(gate)
    seen = client.get(gate.url).json()
    assert seen["job"]["code"] == "read", seen["job"]
    return seen


def plan(client, gate, topic, key="", values=None, **more):
    return client.post(gate.url, json={"topic": topic, "key": key, "values": values or {}, **more})  # fmt: skip


def do(client, gate, topic, key="", values=None, **more):
    first = plan(client, gate, topic, key, values, **more)
    assert first.is_success, first.text
    digest = first.json()["plan"]["digest"]
    return plan(client, gate, topic, key, values, approve=digest, confirm=True, **more)


def form(item, **more):
    keep = ("place", "name", "enabled", "action", *fd.LISTS, "schedule", "nat", "log", "comment", "above")  # fmt: skip
    return {k: item[k] for k in keep} | more


def test_a_firewall_is_read_only_until_an_administrator_says_so(client, gated):
    seen = load(client, gated)
    assert seen["read_only"] == "This firewall is read-only in Stratum."
    assert not seen["config"] and seen["state"]["rules"]
    values = {"name": "lab", "value": "10.7.0.0/24"}
    assert plan(client, gated, "addresses", values=values).status_code == 409
    assert client.post(f"/devices/{gated.uid}/firewall-access", json={"config": True}).is_success  # fmt: skip
    # Settings > Device writes is a lock of its own.
    port_writes(client, False)
    r = plan(client, gated, "addresses", values=values)
    assert r.status_code == 409 and "Device writes" in r.json()["detail"]
    assert not gated.sent


def test_review_then_send(client, gated):
    allow(client, gated)
    seen = load(client, gated)
    assert seen["read_only"] == ""
    values = {"name": "lab", "value": "10.7.0.0/24", "comment": "Lab bench"}
    first = plan(client, gated, "addresses", values=values).json()["plan"]
    assert first["title"] == "Add address lab" and not first["needs_confirm"]
    assert first["lines"][1:3] == ['    edit "lab"', "        set type ipmask"]
    assert not gated.sent
    # Not the plan that was reviewed.
    r = plan(client, gated, "addresses", values={**values, "value": "10.8.0.0/24"}, approve=first["digest"])  # fmt: skip
    assert r.status_code == 409
    assert plan(client, gated, "addresses", values=values, approve=first["digest"]).is_success  # fmt: skip
    work(gated)
    seen = client.get(gated.url).json()
    assert seen["job"]["code"] == "applied"
    assert "lab" in [a["name"] for a in seen["state"]["addresses"]]
    # The page shows the firewall as it now is, so the next change builds on it.
    one = seen["state"]["rules"][0]
    r = do(client, gated, "rules", "root|1", form(one, source=["lab"], service=["HTTPS"]))  # fmt: skip
    assert r.is_success, r.text
    work(gated)
    assert gated.policy(1)["srcaddr"] == [{"name": "lab"}]
    audit = json.dumps(client.get("/audit").json())
    assert "Firewall change requested" in audit and TOKEN not in audit


def test_warnings(client, gated):
    allow(client, gated)
    rules = load(client, gated)["state"]["rules"]

    def warn(key, **more):
        item = next((r for r in rules if f"root|{r['id']}" == key), rules[0])
        r = plan(client, gated, "rules", key, form(item, **more))
        assert r.is_success, r.text
        assert r.json()["plan"]["needs_confirm"]
        return " ".join(r.json()["plan"]["warnings"])

    assert "nothing puts the old settings back" in warn("root|1", enabled=False)
    text = warn("", name="Again", above=0, source=["desk"])
    assert "Rule rule-1 comes first and already allows all of this" in text
    assert "no security profiles" in text
    assert "on every port" in warn("root|1", target=["server"])
    text = warn("root|1", action="deny", nat=False)
    assert "1 rule after it" in text and "blocks all traffic" in text
    # Used in a rule: not removed. An enabled rule: neither.
    assert "Still used by rule rule-3" in plan(client, gated, "addresses", "root|office", remove=True).json()["detail"]  # fmt: skip
    assert "Switch this rule off first" in plan(client, gated, "rules", "root|1", remove=True).json()["detail"]  # fmt: skip
    r = plan(client, gated, "rules", "root|2", remove=True)
    assert r.json()["plan"]["lines"][1] == "    delete 2"
    # A serious change needs the confirmation.
    digest = r.json()["plan"]["digest"]
    assert plan(client, gated, "rules", "root|2", remove=True, approve=digest).status_code == 409  # fmt: skip


@pytest.mark.parametrize(
    "topic,values,why",
    [
        ("addresses", {"name": "x", "value": "10.1.2.3/24"}, "not an IPv4"),
        ("addresses", {"name": "x", "value": "10.0.0.9-10.0.0.1"}, "not an IPv4"),
        ("addresses", {"name": "x", "value": "10.0.0.300"}, "not an IPv4"),
        ("addresses", {"name": "x", "value": "bad host"}, "Write an address"),
        ("addresses", {"name": 'a"b', "value": "10.0.0.1"}, "A name has"),
        ("addresses", {"name": "office", "value": "10.0.0.1"}, "already has office"),
        ("addresses", {"name": "halves", "value": "10.0.0.1"}, "already has halves"),
        ("addresses", {"name": "", "value": "10.0.0.1"}, "Check this field: name"),
        ("addresses", {"name": "x", "value": "10.0.0.1", "comment": 'a"'}, "comment"),
        ("services", {"name": "x", "tcp": "70000"}, "Ports are"),
        ("services", {"name": "x"}, "at least one"),
        ("rules", {"name": "x"}, "From interface: choose"),
        ("rules", {"name": "x", "shell": "reboot"}, "Check this field"),
    ],
)
def test_a_form_says_what_is_wrong(client, gated, topic, values, why):
    allow(client, gated)
    load(client, gated)
    r = plan(client, gated, topic, values=values)
    assert r.status_code in (409, 422) and why in r.json()["detail"]


def test_a_rule_names_only_what_the_firewall_has(client, gated):
    allow(client, gated)
    one = load(client, gated)["state"]["rules"][0]
    for more, why in (
        ({"source": ["nobody"]}, "Source: the firewall has no nobody"),
        ({"source": ["all", "desk"]}, "all already includes"),
        ({"source": ["web"]}, "Source: the firewall has no web"),  # Published: only a destination.
        ({"schedule": "never"}, "schedules"),
        ({"above": 77}, "goes above"),
        ({"name": "rule-3"}, "already called"),
        ({}, "Nothing would change"),
    ):  # fmt: skip
        r = plan(client, gated, "rules", "root|1", form(one, **more))
        assert why in r.json()["detail"], r.text


def test_turned_off_after_it_was_asked_is_not_sent(client, gated):
    allow(client, gated)
    load(client, gated)
    assert do(client, gated, "addresses", values={"name": "lab", "value": "10.7.0.1"}).is_success  # fmt: skip
    assert client.post(f"/devices/{gated.uid}/firewall-access", json={"config": False}).is_success  # fmt: skip
    asyncio.run(poll.port_once(gated.transport))
    assert not gated.sent
    assert client.get(gated.url).json()["job"]["code"] == "off"


def test_only_administrators_of_the_site(client, gated):
    allow(client, gated)
    load(client, gated)
    people("elsewhere", access="none")  # An administrator without this site.
    for name in ("viewer", "elsewhere"):
        login(client, name)
        for r in (
            client.get(gated.url),
            client.post(gated.url + "/read"),
            plan(client, gated, "rules", "root|2", remove=True),
            client.get(f"/devices/{gated.uid}/firewall-access"),
            client.post(f"/devices/{gated.uid}/firewall-access", json={"config": True}),
            client.post(f"/devices/{gated.uid}/firewall-web", json={}),
        ):
            assert r.status_code in (403, 404), r.text


def test_a_second_administrator_approves(client, gated):
    allow(client, gated)
    load(client, gated)
    people("second")
    require(client)
    r = do(client, gated, "addresses", values={"name": "lab", "value": "10.7.0.1"}, reason="Lab")  # fmt: skip
    assert r.is_success and r.json()["asked"]
    assert not asyncio.run(poll.port_once(gated.transport))
    (asked,) = requests(client)
    assert asked["kind"] == "firewall" and "edit \"lab\"" in json.dumps(asked).replace('\\"', '"')  # fmt: skip
    assert answer(client, "admin", asked["id"]).status_code in (403, 409)
    assert answer(client, "second", asked["id"]).is_success
    work(gated)
    assert "lab" in [a["name"] for a in gated.rows("cmdb/firewall/address")]


def test_an_approved_change_waits_for_a_busy_firewall(client, gated):
    allow(client, gated)
    load(client, gated)
    people("second")
    require(client)
    for name, value in (("lab", "10.7.0.1"), ("print", "10.7.0.2")):
        r = do(client, gated, "addresses", values={"name": name, "value": value}, reason="Lab")  # fmt: skip
        assert r.json()["asked"]
    for asked in requests(client):
        assert answer(client, "second", asked["id"]).is_success
    # One is on its way; the other goes when the first is done.
    assert sorted(r["state"] for r in requests(client)) == ["approved", "sent"]
    work(gated)
    work(gated)
    names = [a["name"] for a in gated.rows("cmdb/firewall/address")]
    assert "lab" in names and "print" in names


def test_a_connector_cannot_store_what_the_page_does_not_know(client):
    good = {k: [] for k in fc.State.model_fields}

    class Outcome:
        settings = None

    assert fc.clean(Outcome) is None
    Outcome.settings = {**good, "secret": "x"}
    with pytest.raises(ValueError):
        fc.clean(Outcome)
    Outcome.settings = {**good, "links": [["root", "a", "b"]]}
    with pytest.raises(ValueError):
        fc.clean(Outcome)
    Outcome.settings = good
    assert fc.clean(Outcome) == {"settings": good}


def test_the_switch_goes_with_the_firewall(client, gated):
    allow(client, gated)
    with db.engine.connect() as c:
        assert firewall_access.of(c, gated.uid)["config"]
    with db.engine.begin() as c:
        offboard.purge(c, gated.uid)
    with db.engine.connect() as c:
        assert firewall_access.of(c, gated.uid) == firewall_access.NONE
