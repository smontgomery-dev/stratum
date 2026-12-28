"""The automation action Block the client at the firewall (automations.step_quarantine,
auto_quarantine.for_automation). The switch and the FortiGate are simulations."""

import json

import pytest

import auto_quarantine as aq
import automations
import db
import quarantine
from test_app import login
from test_approvals import people, require
from test_auto_quarantine import offer, reachable  # noqa: F401
from test_automations import create, drain, teams
from test_firewall_ban import GATE, IP, Gate, allow, firewall, quick  # noqa: F401
from test_port_config import ready, run_poll
from test_quarantine import LAPTOP, PHONE, place, row, site_of, sql

WHEN = {"type": "client.threat", "params": {"threat": "any", "certainty": "clear"}}


def block(**params):
    return {"action": "quarantine.firewall", "params": {"hours": 8, **params}}


@pytest.fixture
def net(client):
    login(client)
    switch = ready(client)
    place(switch)
    return client, switch, firewall(client, site_of(switch)), Gate()


def definition(client, switch, *steps, trigger=WHEN, **more):
    known = client.get("/automations/destinations").json()
    to = known[0]["id"] if known else teams(client)
    return {
        "name": "Night watch",
        "sites": [site_of(switch)],
        "trigger": trigger,
        "then": list(steps) or [block()],
        "finally": [{"action": "notify.teams", "params": {"destination": to}}],
        **more,
    }


def threat(*args, **more):
    offer(*args, **more)
    aq.work()


def go(wall, gate):
    """Detect, run, let the firewall answer, and finish the run."""
    automations.detect()
    drain()
    run_poll(wall, gate)
    sql("UPDATE automation_runs SET due=0 WHERE state='waiting'")
    drain()


def last(client):
    found = client.get("/automations/runs").json()[0]
    return client.get("/automations/runs/" + found["id"]).json()


def test_a_clear_threat_is_blocked_once(net):
    client, switch, wall, gate = net
    allow(client, wall)
    uid = create(client, definition(client, switch))
    threat(switch, at=db.now() + 1)
    go(wall, gate)
    said = last(client)
    assert said["state"] == "succeeded", said
    assert said["steps"][0]["summary"] == "Blocked at edge-fgt for 8 hours"
    assert IP in said["steps"][0]["lines"][0] and "Release" in said["rollback"]
    assert list(gate.bans["root"]) == [IP]
    # Who is behind it, when it ends, and no name where viewers read it.
    (q,) = sql("SELECT id FROM quarantines")
    held = row(q[0])
    assert held["actor"] == quarantine.AUTOMATION + uid and held["hours"] == 8
    assert held["ends"] and held["reason"].startswith("Night watch: Unknown DHCP")
    (shown,) = client.get("/quarantine").json()["open"]
    assert shown["actor"] == "Automation Night watch"
    assert "dana" not in said["trigger_text"] and LAPTOP not in said["trigger_text"]
    # The message tells what was done.
    (sent,) = sql("SELECT body FROM automation_outbox")
    assert "blocked at edge-fgt" in str(sent[0])
    # Being held is no new event, and the case stays the same one.
    aq.work()
    automations.detect()
    assert drain() == 0 and len(client.get("/automations/runs").json()) == 1
    # A person lets it go. The next case of this client is left to people.
    client.post(f"/quarantine/{q[0]}/release", json={})
    run_poll(wall, gate)
    assert not gate.bans["root"]
    aq.work()
    threat(switch, at=db.now() + 5)
    sql("UPDATE quarantine_advice SET state='open',clear=1,found=:t", t=db.now() + 5)
    sql("DELETE FROM automation_runs")
    go(wall, gate)
    assert "released this client" in last(client)["steps"][0]["summary"]
    assert not gate.bans["root"]


def test_what_was_there_before_is_no_event(net):
    client, switch, wall, gate = net
    allow(client, wall)
    threat(switch)
    sql("UPDATE quarantine_advice SET found=found-60")
    create(client, definition(client, switch))
    go(wall, gate)
    assert client.get("/automations/runs").json() == [] and not gate.sent


def refused(net, words, **params):
    client, switch, wall, gate = net
    create(client, definition(client, switch, block(**params)))
    threat(switch, at=db.now() + 1)
    go(wall, gate)
    said = last(client)
    assert said["state"] == "failed" and not gate.sent
    assert words in said["steps"][0]["summary"], said["steps"][0]
    # People are told that it was not blocked.
    assert "Not blocked" in str(sql("SELECT body FROM automation_outbox"))


def test_not_while_the_firewall_is_not_allowed(net):
    refused(net, "is turned off")


def test_not_past_a_second_administrator(net):
    client, _, wall, _ = net
    allow(client, wall)
    people("second", "third")
    require(client)
    refused(net, "second administrator")


def test_not_what_belongs_to_the_network(net):
    client, switch, wall, _ = net
    allow(client, wall)
    site = site_of(switch)
    r = client.post(
        "/threats/settings", json={"site": site, "kinds": [], "never": [IP]}
    )
    if not r.is_success:
        db_never(site)
    refused(net, "leave alone")


def db_never(site):
    sql(
        """INSERT INTO quarantine_settings(tenant,site,actor,updated,auto_never)
        VALUES('default',:s,'admin',1,:n)""",
        s=site,
        n=IP,
    )


def test_not_without_the_address_of_this_server(net, monkeypatch):
    client, _, wall, _ = net
    allow(client, wall)
    monkeypatch.delenv("CONNECTOR_HOST")
    aq._own["at"] = 0
    refused(net, "cannot tell its own address")


def test_not_when_two_firewalls_could(net):
    client, switch, wall, _ = net
    other = firewall(client, site_of(switch), "second-fgt", "192.0.2.11")
    allow(client, wall)
    allow(client, other)
    refused(net, "More than one firewall")


def test_the_limit_of_a_day(net):
    client, switch, wall, gate = net
    allow(client, wall)
    uid = create(client, definition(client, switch, block(limit=1)))
    threat(switch, at=db.now() + 1)
    go(wall, gate)
    place(switch, PHONE, "Eth1/6", ip="10.0.0.51", name="kiosk")
    threat(switch, PHONE, port="Eth1/6", at=db.now() + 1)
    sql("UPDATE quarantine_advice SET clear=1 WHERE mac=:m", m=PHONE)
    go(wall, gate)
    assert list(gate.bans["root"]) == [IP]
    assert "limit of 1 a day" in str([last(client)["steps"][0]["summary"], uid])


def test_unclear_cases_notify_but_do_not_block(net):
    client, switch, wall, gate = net
    allow(client, wall)
    every = {"type": "client.threat", "params": {"threat": "dhcp", "certainty": "any"}}
    create(client, definition(client, switch, trigger=every))
    threat(switch, at=db.now() + 1)
    sql("UPDATE quarantine_advice SET clear=0")
    go(wall, gate)
    assert "not certain enough" in last(client)["steps"][0]["summary"]
    assert not gate.sent and sql("SELECT 1 FROM automation_outbox")


def test_the_firewall_says_no(net):
    client, switch, wall, gate = net
    allow(client, wall)
    create(client, definition(client, switch))
    threat(switch, at=db.now() + 1)
    gate.status = 403
    go(wall, gate)
    said = last(client)
    assert said["state"] == "failed" and "Not blocked" in said["steps"][0]["summary"]
    # Trying again after the token was corrected.
    gate.status = 200
    again = client.post(f"/automations/runs/{said['id']}/retry", json={}).json()["id"]
    go(wall, gate)
    assert list(gate.bans["root"]) == [IP]
    said = client.get(f"/automations/runs/{again}").json()
    assert said["state"] == "succeeded", said


def test_simulation_sends_nothing(net):
    client, switch, wall, gate = net
    allow(client, wall)
    uid = create(client, definition(client, switch))
    r = client.post(f"/automations/{uid}/simulate", json={}).json()
    assert "No client is recommended" in r["steps"][0]["summary"]
    threat(switch, at=db.now() + 1)
    r = client.post(f"/automations/{uid}/simulate", json={}).json()
    assert r["steps"][0]["summary"].startswith("Would block it at edge-fgt")
    assert not gate.sent and not sql("SELECT 1 FROM quarantines")
    allow(client, wall, False)
    r = client.post(f"/automations/{uid}/simulate", json={}).json()
    assert r["steps"][0]["summary"].startswith("Would not block it. Holding clients")


def test_it_needs_a_client(net):
    client, switch, _, _ = net
    wrong = definition(client, switch, trigger={"type": "manual", "params": {}})
    r = client.post("/automations", json=wrong)
    assert r.status_code == 422 and "needs the trigger Client recommended" in r.text
    said = client.post("/automations/summary", json=definition(client, switch)).json()
    assert "block the client at the firewall for 8 hours" in said["summary"]
    assert "clear cases only" in said["summary"]
    bad = definition(client, switch, block(hours=0))
    assert client.post("/automations", json=bad).status_code == 422


def test_only_threats_of_its_own_sites(net):
    client, switch, wall, gate = net
    allow(client, wall)
    client.post("/sites", json={"name": "Elsewhere"})
    create(client, definition(client, switch) | {"sites": ["Elsewhere"]})
    threat(switch, at=db.now() + 1)
    go(wall, gate)
    assert client.get("/automations/runs").json() == [] and not gate.sent


def test_the_template_is_off(net):
    client, switch, _, _ = net
    r = client.post(
        "/automations/templates",
        json={
            "template": "client-firewall-block",
            "sites": [site_of(switch)],
            "destination": "",
        },
    )
    # The template needs an email destination first.
    assert r.status_code in (404, 405, 422)
    catalog = client.get("/automations/catalog").json()
    (found,) = [t for t in catalog["templates"] if t["id"] == "client-firewall-block"]
    assert json.dumps(found["definition"]).count("quarantine.firewall") == 1
