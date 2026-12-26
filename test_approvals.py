"""Change approvals. Simulated switches only."""

import json

import pytest

import approvals
import changeguard
import db
import gateway
import port_config
from test_app import login
from test_changeguard import lab, process, request  # noqa: F401
from test_console_setup import enrolled, switch_key  # noqa: F401
from test_port_config import NX_ALL, Cli, fast, ready, run_poll  # noqa: F401
from test_vpc import pair, payload  # noqa: F401


def people(*names, access="full"):
    with db.engine.begin() as c:
        for name in names:
            db.run(
                c,
                "INSERT INTO users(name,digest,role) VALUES(:n,:d,'viewer')",
                n=name,
                d=db.digest("only-for-testing"),
            )
            db.run(
                c,
                """INSERT INTO memberships(username,tenant,role,access)
                VALUES(:n,'default','admin',:a)""",
                n=name,
                a=access,
            )


def require(client, on=True):
    r = client.post("/approvals/policy", json={"required": on})
    assert r.is_success, r.text
    return r.json()


@pytest.fixture
def team(client):
    login(client)
    people("second", "third")
    require(client)
    return client


def requests(client):
    return client.get("/approvals").json()["requests"]


def answer(client, who, rid, what="approve", **body):
    login(client, who)
    return client.post(f"/approvals/{rid}/{what}", json=body)


def read_port(client, uid, switch, port="Eth1/5"):
    url = f"/devices/{uid}/port-config"
    assert client.post(url + "/read", json={"port": port}).is_success
    run_poll(uid, switch.nxapi)
    return client.get(url, params={"port": port}).json()["job"]


def ask_port(client, uid, switch, port="Eth1/5", **settings):
    base = read_port(client, uid, switch, port)
    change = {"port": port, "revision": base["id"], "settings": settings}
    url = f"/devices/{uid}/port-config"
    plan = client.post(url, json=change).json()["plan"]
    change |= {"approve": plan["digest"], "confirm": True, "reason": "Desk move"}
    r = client.post(url, json=change)
    assert r.is_success, r.text
    return r.json(), change


def test_off_by_default_and_needs_a_second_administrator(client):
    login(client)
    view = client.get("/approvals").json()
    assert view["policy"]["required"] is False and view["requests"] == []
    r = client.post("/approvals/policy", json={"required": True})
    assert r.status_code == 409 and "second administrator" in r.json()["detail"]
    people("reader", access="read")
    assert client.post("/approvals/policy", json={"required": True}).status_code == 409
    people("second")
    assert require(client)["policy"]["required"] is True
    login(client, "viewer")
    for path in ("/approvals", "/approvals/summary"):
        assert client.get(path).status_code == 403
    assert client.post("/approvals/policy", json={"required": False}).status_code == 403


def test_port_change_waits_for_someone_else(team):
    client = team
    uid = ready(client)
    switch = Cli("nxos", "Ethernet1/5", NX_ALL)
    view, change = ask_port(
        client, uid, switch, access_vlan=30, description="Printer 2"
    )
    assert view["asked"]["state"] == "pending" and view["approval"] is True
    # Nothing is queued, however often the poller looks.
    assert view["job"]["kind"] == "read"
    run_poll(uid, switch.nxapi)
    assert switch.sent == []
    # The same port again is refused while one request waits.
    assert client.post(f"/devices/{uid}/port-config", json=change).status_code == 409

    (item,) = requests(client)
    rid = item["id"]
    assert item["mine"] and not item["can_approve"] and item["reason"] == "Desk move"
    assert item["changes"][1]["after"] == "VLAN 30"
    r = client.post(f"/approvals/{rid}/approve", json={})
    assert r.status_code == 403 and "your own" in r.json()["detail"]
    assert client.get("/approvals/summary").json()["waiting"] == 0
    assert answer(client, "viewer", rid).status_code == 403
    login(client, "second")
    assert client.get("/approvals/summary").json()["waiting"] == 1

    done = answer(client, "second", rid, note="ok")
    assert done.is_success, done.text
    assert done.json()["requests"][0]["state"] == "sent"
    assert answer(client, "third", rid).status_code == 409
    run_poll(uid, switch.nxapi)
    assert switch.sent == ["description Printer 2", "switchport access vlan 30"]
    (item,) = requests(client)
    assert item["state"] == "done" and item["decided_by"] == "second"
    with db.engine.connect() as c:
        rows = db.run(c, "SELECT actor,action,detail FROM audit").all()
        stored = db.run(c, "SELECT payload FROM change_requests").scalar()
    text = json.dumps([list(r) for r in rows])
    # The audit names both people and never the description or VLAN.
    assert "Change approved" in text and '\\"requested_by\\": \\"admin\\"' in text
    assert "Printer 2" not in text + stored


def test_change_on_the_switch_after_approval_is_not_overwritten(team):
    client = team
    uid = ready(client)
    switch = Cli("nxos", "Ethernet1/5", NX_ALL)
    ask_port(client, uid, switch, access_vlan=30)
    switch.configure(["description somebody else"])
    switch.sent.clear()
    rid = requests(client)[0]["id"]
    assert answer(client, "second", rid).is_success
    run_poll(uid, switch.nxapi)
    (item,) = requests(client)
    assert switch.sent == [] and item["state"] == "failed"
    assert item["result"] == port_config.MESSAGES["changed"]


def test_reject_withdraw_and_expire(team):
    client = team
    uid = ready(client)
    switch = Cli("nxos", "Ethernet1/5", NX_ALL)
    ask_port(client, uid, switch, access_vlan=30)
    rid = requests(client)[0]["id"]
    assert answer(client, "second", rid, "cancel").status_code == 403
    assert answer(client, "second", rid, "reject", note="Wrong VLAN").is_success
    assert answer(client, "third", rid).status_code == 409
    login(client)
    assert requests(client)[0]["note"] == "Wrong VLAN"

    ask_port(client, uid, switch, access_vlan=30)
    rid = requests(client)[0]["id"]
    assert client.post(f"/approvals/{rid}/cancel").is_success
    assert answer(client, "second", rid).status_code == 409

    login(client)
    ask_port(client, uid, switch, access_vlan=30)
    rid = requests(client)[0]["id"]
    with db.engine.begin() as c:
        db.run(c, "UPDATE change_requests SET expires=:t WHERE id=:i", t=1, i=rid)
    assert answer(client, "second", rid).status_code == 409
    assert {r["state"] for r in requests(client)} == {
        "rejected",
        "cancelled",
        "expired",
    }
    run_poll(uid, switch.nxapi)
    assert switch.sent == []


def test_busy_switch_takes_approved_changes_in_turn(team):
    client = team
    uid = ready(client)
    ask_port(client, uid, Cli("nxos", "Ethernet1/5", NX_ALL), description="one")
    ask_port(
        client, uid, Cli("nxos", "Ethernet1/6", NX_ALL), "Eth1/6", description="two"
    )
    ids = [r["id"] for r in requests(client)]
    assert len(ids) == 2
    for rid in ids:
        assert answer(client, "second", rid).is_success
    states = sorted(r["state"] for r in requests(client))
    assert states == ["approved", "sent"]
    with db.engine.begin() as c:
        first = port_config.next_job(c, "local")
        assert not port_config.next_job(c, "local")
        port_config.finish(c, uid, {"code": "unreachable", "config": None})
        second = port_config.next_job(c, "local")
    assert {first["port"]["port"], second["port"]["port"]} == {"Eth1/5", "Eth1/6"}


def test_requester_must_still_be_an_administrator(team):
    client = team
    uid = ready(client)
    switch = Cli("nxos", "Ethernet1/5", NX_ALL)
    login(client, "second")
    ask_port(client, uid, switch, access_vlan=30)
    rid = requests(client)[0]["id"]
    with db.engine.begin() as c:
        db.run(c, "UPDATE memberships SET access='read' WHERE username='second'")
    r = answer(client, "third", rid)
    assert r.status_code == 409 and "no longer" in r.json()["detail"]
    assert client.post(f"/approvals/{rid}/reject", json={}).is_success


def test_other_sites_and_organizations(team):
    client = team
    uid = ready(client)
    switch = Cli("nxos", "Ethernet1/5", NX_ALL)
    ask_port(client, uid, switch, access_vlan=30)
    rid = requests(client)[0]["id"]
    with db.engine.begin() as c:
        db.run(c, "INSERT INTO sites(tenant,name) VALUES('default','elsewhere')")
        db.run(
            c,
            "INSERT INTO organizations(id,name,collector) VALUES('other','Other','x')",
        )
        for name, tenant, access, site in (
            ("local", "default", "none", "sandbox"),
            ("remote", "default", "none", "elsewhere"),
            ("stranger", "other", "full", None),
        ):
            db.run(
                c,
                "INSERT INTO users(name,digest,role) VALUES(:n,:d,'viewer')",
                n=name,
                d=db.digest("only-for-testing"),
            )
            db.run(
                c,
                """INSERT INTO memberships(username,tenant,role,access)
                VALUES(:n,:t,'admin',:a)""",
                n=name,
                t=tenant,
                a=access,
            )
            if site:
                db.run(
                    c,
                    """INSERT INTO site_access(username,tenant,site,privilege)
                    VALUES(:n,:t,:s,'full')""",
                    n=name,
                    t=tenant,
                    s=site,
                )
    for name in ("remote", "stranger"):
        assert answer(client, name, rid).status_code == 404
        assert requests(client) == []
    # A site administrator approves at their site and cannot touch the rule.
    login(client, "local")
    assert client.post("/approvals/policy", json={"required": False}).status_code == 403
    assert answer(client, "local", rid).is_success


def test_one_person_cannot_turn_the_rule_off(team):
    client = team
    assert require(client, False)["policy"]["required"] is True
    (item,) = requests(client)
    assert item["kind"] == "policy"
    assert client.post(f"/approvals/{item['id']}/approve", json={}).status_code == 403
    done = answer(client, "second", item["id"])
    assert done.json()["policy"]["required"] is False
    require(client)
    approvals.turn_off_from_host("default")
    assert client.get("/approvals").json()["policy"]["required"] is False


def test_changeguard_waits_and_the_requester_starts_it(lab, client):  # noqa: F811
    uid, _, grants, sw = lab
    people("second")
    require(client)
    x = request([uid])
    plan = client.post("/change-plans", json=x).json()
    r = client.post("/changeguard", json=dict(x, approve=plan["digest"]))
    assert r.json()["asked"]["state"] == "pending"
    assert client.get("/changeguard").json() == []
    (item,) = requests(client)
    rid = item["id"]
    assert "router bgp 65001" in item["devices"][0]["lines"]
    assert client.post(f"/approvals/{rid}/start").status_code == 409
    assert answer(client, "second", rid).is_success
    # Approved, and still nothing runs until the requester starts it.
    assert client.get("/changeguard").json() == []
    assert client.post(f"/approvals/{rid}/start").status_code == 403
    login(client)
    assert client.get("/approvals/summary").json()["ready"] == 1
    # A later poll changes the plan's digest but not the approved lines.
    with db.engine.begin() as c:
        latest = json.loads(db.run(c, "SELECT latest FROM devices").scalar())
        latest["stamp"] -= 1
        db.run(c, "UPDATE devices SET latest=:l", l=json.dumps(latest))
    started = client.post(f"/approvals/{rid}/start")
    assert started.is_success, started.text
    process(grants, sw)
    path = "/changeguard/" + started.json()["job"]["id"]
    assert client.get(path).json()["state"] == "pending"
    assert client.post(f"/approvals/{rid}/start").status_code == 409
    assert "neighbor 192.0.2.2 peer-group ST192_0_2_2" in sw.running


def test_changeguard_refuses_a_plan_that_became_another(lab, client):  # noqa: F811
    uid, *_ = lab
    people("second")
    require(client)
    x = request([uid])
    plan = client.post("/change-plans", json=x).json()
    client.post("/changeguard", json=dict(x, approve=plan["digest"]))
    rid = requests(client)[0]["id"]
    assert answer(client, "second", rid).is_success
    login(client)
    with db.engine.begin() as c:
        latest = json.loads(db.run(c, "SELECT latest FROM devices").scalar())
        latest["serial"] = "SIM-2"
        db.run(c, "UPDATE devices SET latest=:l", l=json.dumps(latest))
    r = client.post(f"/approvals/{rid}/start")
    assert r.status_code == 409 and "since the approval" in r.json()["detail"]
    # An approval is not a pass for another change.
    other = json.loads(json.dumps(x))
    other["fields"]["remote_as"] = "65009"
    plan = client.post("/change-plans", json=other).json()
    r = client.post("/changeguard", json=dict(other, approve=plan["digest"]))
    assert r.json()["asked"]["state"] == "pending"
    with db.engine.connect() as c:
        assert (
            not changeguard.active({**ADMIN})
            and not db.run(c, "SELECT 1 FROM guard_locks").first()
        )


ADMIN = {"name": "admin", "role": "admin", "tenant": "default", "scope": ""}


def test_vpc_lab_deployment_waits(client, pair, monkeypatch):  # noqa: F811
    body = dict(payload(client, pair), mode="lab")
    monkeypatch.setenv("STRATUM_VPC_LAB_PLAN", body["digest"])
    people("second")
    require(client)
    assert client.post("/vpc/stage", json=body).json()["asked"]["state"] == "pending"
    assert client.get("/vpc").json() == []
    rid = requests(client)[0]["id"]
    assert answer(client, "second", rid).is_success
    login(client)
    started = client.post(f"/approvals/{rid}/start")
    assert started.is_success, started.text
    assert client.get("/vpc").json()[0]["status"] == "queued"


def test_configure_console_needs_an_approved_window(client, switch_key):  # noqa: F811
    uid = enrolled(client)
    print_ = switch_key.get_fingerprint("sha256")
    client.post(f"/devices/{uid}/console-setup", json={"fingerprint": print_})
    ask = {"reason": "Fix the uplink", "hours": 2, "lines": "vlan 30\n name voice\n"}
    url = f"/devices/{uid}/console-approval"
    assert client.post(url, json=ask).status_code == 409  # approvals are off
    ticket = client.post(f"/devices/{uid}/console", json={"purpose": "configure"})
    people("second")
    require(client)
    # A console opened before the rule closes at its next check.
    key = gateway.digest(ticket.json()["ticket"])
    with pytest.raises(PermissionError):
        gateway.authorize(uid, key, client.cookies["__Host-session"], True)
    with db.engine.begin() as c:
        db.run(c, "DELETE FROM console_sessions")

    def console():
        return client.post(f"/devices/{uid}/console", json={"purpose": "configure"})

    assert console().status_code == 409
    assert client.post(url, json={**ask, "reason": " "}).status_code == 422
    assert client.post(url, json=ask).is_success
    assert client.get(f"/devices/{uid}/access").json()["approval"]["waiting"] is True
    rid = requests(client)[0]["id"]
    assert answer(client, "second", rid).is_success
    # The window is for the person who asked.
    assert console().status_code == 409
    login(client)
    ends = client.get(f"/devices/{uid}/access").json()["approval"]["until"]
    assert 2 * 3600 - 60 < ends - db.now() <= 2 * 3600
    ticket = console()
    assert ticket.is_success, ticket.text
    key, cookie = (
        gateway.digest(ticket.json()["ticket"]),
        client.cookies["__Host-session"],
    )
    assert gateway.authorize(uid, key, cookie, True)
    # Taking the approval back ends the open session.
    assert client.post(f"/approvals/{rid}/cancel").is_success
    with pytest.raises(PermissionError):
        gateway.authorize(uid, key, cookie)
    assert "vlan 30" not in client.get("/audit").text


def test_vlan_on_a_fortiswitch_waits(team, monkeypatch):
    client = team
    uid = ready(client)
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET platform='fortiswitch' WHERE id=:i", i=uid)
    url = f"/devices/{uid}/switch-vlans"
    r = client.post(url, json={"id": 30, "name": "guest"})
    assert r.json()["asked"]["state"] == "pending" and r.json()["job"] is None
    rid = requests(client)[0]["id"]
    assert answer(client, "second", rid).is_success
    job = client.get(url).json()["job"]
    assert job["state"] == "queued" and job["actor"] == "admin"


def bulk_changes(client, uid, ports, **settings):
    """Every port read and planned on its own, as the Interfaces page does."""
    url, changes = f"/devices/{uid}/port-config", []
    for port, name in ports.items():
        base = read_port(client, uid, Cli("nxos", name, NX_ALL), port)
        change = {"port": port, "revision": base["id"], "settings": settings}
        plan = client.post(url, json=change).json()["plan"]
        changes.append(
            {**change, "device": uid, "approve": plan["digest"], "confirm": True}
        )
    return changes


MANY = {f"Eth1/{n}": f"Ethernet1/{n}" for n in (7, 5, 6)}


def many_ready(client):
    return ready(client, ports=[{"port": p, "vlan": "10"} for p in MANY])


def test_bulk_change_is_one_request_sent_in_order(team):
    client = team
    uid = many_ready(client)
    changes = bulk_changes(client, uid, MANY, access_vlan=30)
    late = {**changes[1], "port": "Eth1/9"}
    r = client.post(
        "/port-changes", json={"changes": [*changes, late], "reason": "Floor 2"}
    )
    assert r.is_success, r.text
    assert r.json()["asked"] == 3
    # One port that cannot be asked for does not hold the others back.
    assert [bool(x["error"]) for x in r.json()["results"]] == [False] * 3 + [True]
    rows = requests(client)
    assert [x["title"] for x in rows] == list(MANY)
    assert len({x["batch"] for x in rows}) == 1 and rows[0]["batch"]
    assert {x["reason"] for x in rows} == {"Floor 2"}
    ids = [x["id"] for x in rows]
    with db.engine.connect() as c:
        assert not db.run(c, "SELECT 1 FROM port_jobs WHERE kind='apply'").first()

    body = {"what": "approve", "ids": ids[::-1], "note": "ok"}
    r = client.post("/approvals/batch", json=body)
    assert r.status_code == 403 and "your own" in r.json()["detail"]
    login(client, "viewer")
    assert client.post("/approvals/batch", json=body).status_code == 403
    login(client, "second")
    # One decision, so one in the sidebar count.
    assert client.get("/approvals/summary").json()["waiting"] == 1
    assert client.post("/approvals/batch", json=body).is_success
    assert client.post("/approvals/batch", json=body).status_code == 409
    sent = []
    for _ in ids:
        with db.engine.begin() as c:
            sent.append(port_config.next_job(c, "local")["port"]["port"])
            port_config.finish(c, uid, {"code": "unreachable", "config": None})
    assert sent == list(MANY)
    assert {x["state"] for x in requests(client)} == {"failed"}


def test_bulk_answer_covers_only_what_was_shown(team):
    client = team
    uid = many_ready(client)
    changes = bulk_changes(client, uid, MANY, access_vlan=30)
    assert client.post("/port-changes", json={"changes": changes}).is_success
    rows = requests(client)
    ids = [x["id"] for x in rows]
    login(client, "second")
    # Only the requester withdraws.
    r = client.post("/approvals/batch", json={"what": "cancel", "ids": ids})
    assert r.status_code == 403
    r = client.post("/approvals/batch", json={"what": "reject", "ids": ids[:1]})
    assert r.is_success
    # All or nothing: one already answered, so none of the others is approved.
    r = client.post("/approvals/batch", json={"what": "approve", "ids": ids})
    assert r.status_code == 409
    states = {x["id"]: x["state"] for x in requests(client)}
    assert [states[i] for i in ids] == ["rejected", "pending", "pending"]
    login(client)
    r = client.post("/approvals/batch", json={"what": "cancel", "ids": ids[1:]})
    assert r.is_success
    assert {x["state"] for x in requests(client)} == {"rejected", "cancelled"}


def test_bulk_requests_do_not_mix(team):
    client = team
    uid = many_ready(client)
    changes = bulk_changes(client, uid, MANY, access_vlan=30)
    for part in (changes[:2], changes[2:]):
        assert client.post("/port-changes", json={"changes": part}).is_success
    # A second request for the same ports is refused, port by port.
    again = client.post("/port-changes", json={"changes": changes}).json()
    assert again["asked"] == 0
    assert all("already waiting" in x["error"] for x in again["results"])
    ids = [x["id"] for x in requests(client)]
    login(client, "second")
    r = client.post("/approvals/batch", json={"what": "approve", "ids": ids})
    assert r.status_code == 409 and "one change" in r.json()["detail"]
    r = client.post("/approvals/batch", json={"what": "approve", "ids": ["x"]})
    assert r.status_code == 404


def test_bulk_needs_the_rule_to_be_on(client):
    login(client)
    uid = many_ready(client)
    changes = bulk_changes(client, uid, MANY, access_vlan=30)
    r = client.post("/port-changes", json={"changes": changes})
    assert r.status_code == 409 and "does not require" in r.json()["detail"]
    assert requests(client) == []
    login(client, "viewer")
    assert client.post("/port-changes", json={"changes": changes}).status_code == 403


def test_bulk_request_is_stored_whole_or_not_at_all(team, monkeypatch):
    client = team
    uid = many_ready(client)
    changes = bulk_changes(client, uid, MANY, access_vlan=30)
    real, calls = approvals.ask, []

    def breaks(*args, **kwargs):
        calls.append(1)
        if len(calls) == 3:
            raise RuntimeError("lost the database")
        return real(*args, **kwargs)

    monkeypatch.setattr(approvals, "ask", breaks)
    r = client.post("/port-changes", json={"changes": changes})
    assert r.status_code == 500
    assert len(calls) == 3 and requests(client) == []
