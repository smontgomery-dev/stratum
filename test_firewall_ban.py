"""Quarantine at a firewall (firewall_ban.py, quarantine.py method "firewall").

The FortiGate is a simulation built from Fortinet's API documentation. Nothing here was
captured from a device."""

import asyncio
import json
from pathlib import Path

import httpx
import pytest
from sqlalchemy import create_engine
from sqlalchemy.exc import IntegrityError

import config_save
import db
import drivers
import firewall_ban
import port_config
import quarantine
from test_app import login
from test_approvals import people, require
from test_fortinet import TOKEN
from test_port_config import ready, run_poll
from test_quarantine import LAPTOP, PHONE, about, insert, place, row, send, site_of, sql

GATE = "192.0.2.10"
IP, NEXT = "10.0.0.50", "10.0.0.77"
ACCOUNT = ("stratum", "authentication-pw\nprivacy-password\n" + TOKEN)


class Gate:
    """The banned list, ARP table and routes of a FortiGate, per VDOM."""

    def __init__(self, *vdoms):
        self.bans = {v: {} for v in vdoms or ("root",)}
        self.arp = {v: {} for v in self.bans}
        self.routes = {v: [] for v in self.bans}
        self.sent, self.status, self.ignore = [], 200, False

    def ban(self, ip, vdom="root", source="ips"):
        self.bans[vdom][ip] = {"ip_address": ip, "source": source, "expires": 0}

    def __call__(self, request):
        assert request.headers["authorization"] == "Bearer " + TOKEN
        path = request.url.path.removeprefix("/api/v2/")
        vdom = request.url.params.get("vdom", "root")
        if request.method == "GET":
            tables = {
                "monitor/user/banned": lambda v: list(self.bans[v].values()),
                "monitor/network/arp": lambda v: [
                    {"ip": ip, "mac": m, "interface": "lan"}
                    for ip, m in self.arp[v].items()
                ],
                "monitor/router/ipv4": lambda v: self.routes[v],
            }
            if path not in tables:
                return httpx.Response(404)
            if self.status != 200:
                return httpx.Response(self.status)
            wanted = self.bans if vdom == "*" else [vdom]
            return httpx.Response(
                200, json=[{"vdom": v, "results": tables[path](v)} for v in wanted]
            )
        if self.status != 200:
            return httpx.Response(self.status)
        data = json.loads(request.content)
        self.sent.append((path.rsplit("/", 1)[1], vdom, data["ip_addresses"]))
        assert path != "monitor/user/banned/clear_all"
        if not self.ignore:
            for ip in data["ip_addresses"]:
                if path.endswith("/add_users"):
                    assert data["expiry"] == 0
                    self.ban(ip, vdom, "admin")
                else:
                    self.bans[vdom].pop(ip, None)
        return httpx.Response(200, json={"status": "success"})


def go(gate, blocked=True, ips=(IP,), held=None, account=ACCOUNT, **more):
    job = {"kind": "ban", "mac": LAPTOP, "ips": list(ips), "held": held or {}}
    out = asyncio.run(
        drivers.port_job(
            "fortigate",
            GATE,
            account,
            {**job, "blocked": blocked, **more},
            httpx.MockTransport(gate),
        )
    )
    return out["code"], (out.get("settings") or {}).get("held")


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    monkeypatch.setattr(firewall_ban, "WAITS", (0, 0))


# ---------------------------------------------------------------- at the firewall


def test_ban_and_lift():
    gate = Gate()
    gate.ban("10.0.0.9")  # An IPS ban that is none of Stratum's business.
    assert go(gate) == ("applied", {IP: "root"})
    assert go(gate, held={IP: "root"}) == ("unchanged", {IP: "root"})
    assert go(gate, False, (), {IP: "root"}) == ("applied", {})
    assert list(gate.bans["root"]) == ["10.0.0.9"]
    assert go(gate, False, (), {IP: "root"}) == ("unchanged", {})
    assert gate.sent == [("add_users", "root", [IP]), ("clear_users", "root", [IP])]


def test_somebody_elses_ban_is_left_alone():
    gate = Gate()
    gate.ban(IP)
    assert go(gate) == ("already_blocked", {})
    # Nothing was confirmed as Stratum's, so a release lifts nothing.
    assert go(gate, False, ()) == ("unchanged", {}) and not gate.sent
    # An unconfirmed request of Stratum's own is taken over.
    assert go(gate, adopt=True) == ("unchanged", {IP: "root"})


def test_the_ban_follows_the_client():
    gate = Gate()
    go(gate)
    # Both addresses stay banned until another device has the first one.
    assert go(gate, ips=(NEXT, IP), held={IP: "root"})[1] == {IP: "root", NEXT: "root"}
    assert go(gate, ips=(NEXT,), held={IP: "root", NEXT: "root"}) == (
        "applied",
        {NEXT: "root"},
    )
    assert list(gate.bans["root"]) == [NEXT]
    # The FortiGate sees somebody else at the address: that one must not suffer.
    gate.arp["root"][NEXT] = PHONE
    assert go(gate, ips=(NEXT,), held={NEXT: "root"}) == ("address_taken", {})
    assert not gate.bans["root"]
    assert go(gate, ips=(NEXT,)) == ("address_taken", {})


def test_vdoms():
    gate = Gate("root", "users", "guests")
    assert go(gate)[0] == "vdom_unknown" and not gate.sent
    route = lambda net, kind: {"ip_mask": net, "type": kind, "interface": "x"}
    gate.routes["root"] = [route("0.0.0.0/0", "static"), route("10.0.0.0/24", "static")]
    gate.routes["guests"] = [route("10.0.0.0/24", "connect")]
    assert go(gate) == ("applied", {IP: "guests"})
    go(gate, False, (), {IP: "guests"})
    # The same network twice says nothing. The client's own MAC address does.
    gate.routes["users"] = [route("10.0.0.0/24", "connect")]
    assert go(gate)[0] == "vdom_unknown"
    gate.arp["users"][IP], gate.arp["guests"][IP] = LAPTOP, PHONE
    assert go(gate) == ("applied", {IP: "users"})
    assert not gate.bans["guests"]


def test_failures_change_nothing_or_say_so():
    gate = Gate()
    gate.status = 403
    assert go(gate)[0] == "refused"
    gate.status = 500
    assert go(gate)[0] == "unreadable"
    gate.status, gate.ignore = 200, True
    assert go(gate) == ("rejected", {})
    gate.ignore = False
    go(gate)
    gate.ignore = True
    assert go(gate, False, (), {IP: "root"}) == ("rejected", {IP: "root"})
    assert go(gate, account=("stratum", "a\nb"))[0] == "refused"

    def down(request):
        raise httpx.ConnectError("down")

    assert go(down)[0] == "unreachable"

    def lost(request):
        if request.method == "POST":
            raise httpx.ReadTimeout("lost")
        return Gate()(request)

    assert go(lost)[0] == "unconfirmed"


def test_values_are_fixed():
    def never(request):
        raise AssertionError("sent")

    for bad in (
        {"ips": ["10.0.0.0/8"]},
        {"ips": ["0.0.0.0"]},
        {"ips": ["127.0.0.1"]},
        {"ips": ["10.0.0.050"]},
        {"ips": []},
        {"ips": [f"10.0.1.{n}" for n in range(9)]},
        {"mac": "../x"},
        {"blocked": 1},
        {"held": {IP: "a\nb"}},
        {"held": {"x": "root"}},
    ):
        assert go(never, **{"ips": [IP], **bad})[0] == "unsupported", bad
    for bad in ({}, {"held": []}, {"held": {IP: 3}}, None):
        assert firewall_ban.clean(bad) is None


# ---------------------------------------------------------------- the whole way


def firewall(client, site, name="edge-fgt", address=GATE, password=ACCOUNT[1]):
    made = client.post(
        "/devices",
        json={
            "name": name,
            "address": address,
            "site": site,
            "platform": "fortigate",
            "username": "stratum",
            "password": password,
        },
    )
    assert made.status_code == 201, made.text
    uid = made.json()["id"]
    # Only the jobs are run here, not its polls.
    sql("UPDATE devices SET due=9999999999 WHERE id=:i", i=uid)
    return uid


def allow(client, wall, on=True):
    r = client.post(f"/devices/{wall}/firewall-access", json={"quarantine": on})
    assert r.is_success, r.text
    on = {"enabled": True, "name": "quarantine"}
    assert client.post("/settings/device-writes", json=on).is_success


@pytest.fixture
def net(client):
    login(client)
    switch = ready(client)
    place(switch)
    return client, switch, firewall(client, site_of(switch)), Gate()


def request(switch, wall, **more):
    out = {"site": site_of(switch), "mac": LAPTOP, "method": "firewall"}
    return {**out, "device": wall, **more}


def later(seconds=quarantine.HOLD + 1):
    sql("UPDATE quarantines SET checked=checked-:s", s=seconds)
    quarantine.work()


def lease(ip, mac=LAPTOP, site="", seen=None):
    sql("DELETE FROM ip_sightings WHERE ip=:i", i=ip)
    t = seen or db.now()
    insert(
        "ip_sightings",
        tenant="default",
        site=site,
        ip=ip,
        mac=mac,
        source="dhcp",
        since=t,
        last_seen=t,
    )


def test_off_until_it_is_allowed(net):
    client, switch, wall, _gate = net
    view = about(client, switch)
    (found,) = view["firewalls"]
    assert "Configure › Access" in view["methods"]["firewall"] and found["can_enable"]
    data = request(switch, wall)
    assert client.post("/clients/quarantine", json=data).status_code == 409
    access = client.get(f"/devices/{wall}/firewall-access").json()
    assert access["can_quarantine"] and not access["quarantine"]
    assert not access["quarantine_ready"]
    client.post(f"/devices/{wall}/firewall-access", json={"quarantine": True})
    # The switch for the whole installation counts too.
    view = about(client, switch)
    assert "turned off" in view["methods"]["firewall"]
    assert view["firewalls"][0]["on"] and view["firewalls"][0]["can_enable"]
    allow(client, wall)
    assert about(client, switch)["methods"]["firewall"] == ""
    # The other two permissions of the firewall did not move.
    access = client.get(f"/devices/{wall}/firewall-access").json()
    assert access["quarantine"] and not access["config"] and not access["web"]


def test_no_token_no_quarantine(client):
    login(client)
    switch = ready(client)
    place(switch)
    assert "no FortiGate" in about(client, switch)["methods"]["firewall"]
    wall = firewall(client, site_of(switch), password="auth-password\nprivacy-password")
    view = about(client, switch)
    assert "no API token" in view["methods"]["firewall"]
    assert not view["firewalls"][0]["can_enable"]
    r = client.post("/clients/quarantine", json=request(switch, wall))
    assert r.status_code == 409


def test_hold_and_release(net):
    client, switch, wall, gate = net
    allow(client, wall)
    q, plan = send(client, request(switch, wall, hours=8))
    assert IP in str(plan["changes"]) and "add_users" in plan["lines"][0]
    assert any("own network" in w for w in plan["warnings"])
    assert not gate.sent and q["state"] == "applying"
    run_poll(wall, gate)
    held = row(q["id"])
    assert held["state"] == "active" and list(gate.bans["root"]) == [IP]
    assert json.loads(held["undo"]) == {"held": {IP: "root"}}
    # On the same switch port as before, which is no way out of this quarantine.
    quarantine.work()
    view = about(client, switch)["quarantines"][0]
    assert view["watch"] == "" and view["addresses"] == [IP]
    assert view["label"] == "Block at the firewall"
    r = client.post("/clients/quarantine", json=request(switch, wall))
    assert r.status_code == 409 and "already" in r.json()["detail"]
    # Not turned off under a client that is held.
    r = client.post(f"/devices/{wall}/firewall-access", json={"quarantine": False})
    assert r.status_code == 409 and "Release" in r.json()["detail"]
    client.post(f"/quarantine/{q['id']}/release", json={})
    run_poll(wall, gate)
    assert row(q["id"])["state"] == "released" and not gate.bans["root"]
    allow(client, wall, False)


def test_the_timer_lifts_the_ban(net):
    client, switch, wall, gate = net
    allow(client, wall)
    q, _ = send(client, request(switch, wall, hours=1))
    run_poll(wall, gate)
    sql("UPDATE quarantines SET ends=1")
    quarantine.work()
    run_poll(wall, gate)
    assert row(q["id"])["state"] == "released" and not gate.bans["root"]


def test_a_restart_of_the_firewall(net):
    client, switch, wall, gate = net
    allow(client, wall)
    q, _ = send(client, request(switch, wall))
    run_poll(wall, gate)
    gate.bans["root"].clear()
    quarantine.work()  # Not due yet.
    assert row(q["id"])["hold_job"] is None
    later()
    run_poll(wall, gate)
    assert list(gate.bans["root"]) == [IP] and row(q["id"])["hold_job"] is None
    said = lambda: [r[0] for r in sql("SELECT action FROM audit")]
    assert said().count("Client ban set again") == 1
    # A check that changes nothing is not news.
    before = len(said())
    later()
    run_poll(wall, gate)
    assert row(q["id"])["checked"] >= db.now() - 5 and len(said()) == before


def test_a_new_address(net):
    client, switch, wall, gate = net
    allow(client, wall)
    q, _ = send(client, request(switch, wall))
    run_poll(wall, gate)
    site = site_of(switch)
    lease(NEXT, site=site)
    later(quarantine.WATCH + 1)
    run_poll(wall, gate)
    assert set(gate.bans["root"]) == {IP, NEXT}
    # Another device gets the first address: it is free within a minute or so.
    lease(IP, PHONE, site)
    later(quarantine.WATCH + 1)
    run_poll(wall, gate)
    assert set(gate.bans["root"]) == {NEXT} and row(q["id"])["ip"] == NEXT
    client.post(f"/quarantine/{q['id']}/release", json={})
    run_poll(wall, gate)
    assert not gate.bans["root"] and row(q["id"])["state"] == "released"


def test_nobody_else_is_banned(net):
    """The client left, and the firewall sees another device at its address."""
    client, switch, wall, gate = net
    allow(client, wall)
    q, _ = send(client, request(switch, wall))
    run_poll(wall, gate)
    gate.arp["root"][IP] = PHONE
    later()
    run_poll(wall, gate)
    assert not gate.bans["root"]
    quarantine.work()
    assert "does not ban" in about(client, switch)["quarantines"][0]["watch"]
    # A ban somebody else sets on that address now is not lifted by the release.
    gate.ban(IP)
    client.post(f"/quarantine/{q['id']}/release", json={})
    run_poll(wall, gate)
    assert row(q["id"])["state"] == "released" and IP in gate.bans["root"]


def test_a_firewall_that_does_not_answer(net):
    client, switch, wall, gate = net
    allow(client, wall)
    q, _ = send(client, request(switch, wall))
    run_poll(wall, gate)
    gate.status = 403
    for n in range(quarantine.MISSED):
        quarantine.work()
        assert not row(q["id"])["watch"], n
        later()
        run_poll(wall, gate)
    quarantine.work()
    words = about(client, switch)["quarantines"][0]["watch"]
    assert "cannot check" in words and "User & Authentication" in words
    assert json.loads(row(q["id"])["undo"])["held"] == {IP: "root"}
    gate.status = 200
    later()
    run_poll(wall, gate)
    quarantine.work()
    assert row(q["id"])["watch"] is None


def test_refused_by_the_token(net):
    client, switch, wall, gate = net
    allow(client, wall)
    gate.status = 403
    q, _ = send(client, request(switch, wall))
    run_poll(wall, gate)
    held = row(q["id"])
    assert held["state"] == "failed" and "User & Authentication" in held["result"]


def test_a_client_stratum_only_knows_by_address(net):
    """Behind a switch Stratum does not manage."""
    client, switch, wall, gate = net
    allow(client, wall)
    assert about(client, switch, PHONE)["methods"]["firewall"].endswith("IP address.")
    lease("10.0.0.60", PHONE, site_of(switch))
    view = about(client, switch, PHONE)
    assert view["place"] is None and view["methods"]["firewall"] == ""
    assert view["methods"]["shut"]
    send(client, request(switch, wall, mac=PHONE))
    run_poll(wall, gate)
    assert list(gate.bans["root"]) == ["10.0.0.60"]


def test_the_network_itself_is_refused(net):
    client, switch, wall, _gate = net
    allow(client, wall)
    # The switch's own address on VLAN 10, and the firewall.
    for ip in ("10.0.0.1", GATE):
        lease(ip, PHONE, site_of(switch))
        assert "cannot be quar" in about(client, switch, PHONE)["methods"]["firewall"]
        r = client.post("/clients/quarantine", json=request(switch, wall, mac=PHONE))
        assert r.status_code == 409
        sql("DELETE FROM ip_sightings")


def test_only_a_firewall_of_the_same_site(net):
    client, switch, wall, _gate = net
    allow(client, wall)
    assert client.post("/sites", json={"name": "Elsewhere"}).is_success
    other = firewall(client, "Elsewhere", "far-fgt", "192.0.2.11")
    allow(client, other)
    assert [f["id"] for f in about(client, switch)["firewalls"]] == [wall]
    for uid in (other, switch, "nothing"):
        r = client.post("/clients/quarantine", json=request(switch, uid))
        assert r.status_code == 404, r.text


def test_together_with_the_port(net):
    """Held at the firewall and on its port: two quarantines, each with its own end."""
    client, switch, wall, gate = net
    allow(client, wall)
    send(client, request(switch, wall))
    run_poll(wall, gate)
    assert about(client, switch)["methods"]["vlan"] == ""


def test_approval_first(net):
    client, switch, wall, gate = net
    allow(client, wall)
    people("second", "third")
    require(client)
    first, _ = send(client, request(switch, wall, reason="Malware"))
    run_poll(wall, gate)
    assert first["state"] == "waiting" and not gate.sent
    (ask,) = client.get("/approvals").json()["requests"]
    login(client, "second")
    assert client.post(f"/approvals/{ask['id']}/approve", json={}).is_success
    run_poll(wall, gate)
    quarantine.work()
    assert list(gate.bans["root"]) == [IP] and row(first["id"])["state"] == "active"
    # The checks in between need no second approval.
    gate.bans["root"].clear()
    later()
    run_poll(wall, gate)
    assert list(gate.bans["root"]) == [IP]


def test_an_approval_after_the_address_changed(net):
    client, switch, wall, gate = net
    allow(client, wall)
    people("second", "third")
    require(client)
    q, _ = send(client, request(switch, wall, reason="Malware"))
    lease(IP, PHONE, site_of(switch))
    (ask,) = client.get("/approvals").json()["requests"]
    login(client, "second")
    client.post(f"/approvals/{ask['id']}/approve", json={})
    run_poll(wall, gate)
    quarantine.work()
    assert not gate.sent and row(q["id"])["state"] == "cancelled"
    assert "another IP address" in row(q["id"])["result"]


def test_never_chosen_without_a_person(net):
    """Acting alone keeps to the port and the controller (auto_quarantine.py)."""
    import auto_quarantine as aq

    client, _switch, wall, _ = net
    allow(client, wall)
    assert aq.Auto.model_fields["method"].annotation.__args__ == ("vlan", "shut")
    everything = {"vlan": "", "shut": "", "block": "", "firewall": ""}
    assert aq._best({"methods": {**everything, "firewall": ""}}, 30) == "vlan"
    only = dict.fromkeys(everything, "no") | {"firewall": ""}
    assert aq._best({"methods": only}, 30) == "firewall"


def test_words_and_rows_survive(client):
    assert "firewalls" in config_save.WRITE_NAMES["quarantine"]
    for code in (*port_config.BAN_MESSAGES, "address_taken", "vdom_unknown"):
        job = {
            "port": port_config.CLIENTS, "job": '{"kind":"ban"}', "code": code,
            "id": "x", "kind": "apply", "state": "failed", "result": None, "saved": None,
            "actor": "a", "requested": 0, "finished": 0,
        }  # fmt: skip
        words = port_config._job("fortigate", job)["message"]
        assert words and "controller" not in words


# ---------------------------------------------------------------- the migration


def test_the_migration_keeps_every_quarantine(tmp_path):
    """164 rebuilds the table. What it held stays, and the new method is accepted."""
    engine = create_engine(f"sqlite:///{tmp_path}/old.db")

    def apply(c, path):
        for statement in path.read_text().split(";"):
            if statement.strip():
                db.run(c, statement)

    add = (
        "INSERT INTO quarantines(id,tenant,site,mac,device_name,method,slot,state,actor,created,undo) "
        "VALUES(:i,'default','West',:m,'SW-1',:w,:i,:s,'admin',5,:u)"
    )
    with engine.begin() as c:
        db.run(c, "CREATE TABLE migrations(version TEXT PRIMARY KEY)")
        for path in sorted(Path(".").glob("[0-9][0-9][0-9].sql")):
            if path.name < "164.sql":
                apply(c, path)
        db.run(c, "INSERT INTO sites(tenant,name) VALUES('default','West')")
        db.run(c, add, i="a", m=LAPTOP, w="vlan", s="active", u='{"vlan":10}')
        db.run(c, add, i="b", m=PHONE, w="block", s="released", u="{}")
        before = db.run(c, "SELECT * FROM quarantines ORDER BY id").mappings().all()
        apply(c, Path("164.sql"))
        after = db.run(c, "SELECT * FROM quarantines ORDER BY id").mappings().all()
        assert [dict(r) for r in after] == [
            {**r, "hold_job": None, "checked": None} for r in before
        ]
        db.run(c, add, i="c", m=PHONE, w="firewall", s="active", u="{}")
        # One open quarantine per slot, as before.
        with pytest.raises(IntegrityError), c.begin_nested():
            db.run(c, add.replace(":w,:i", ":w,'c'"), i="d", m=PHONE, w="vlan", s="active", u="{}")  # fmt: skip
    engine.dispose()
