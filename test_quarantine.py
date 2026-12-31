"""Client quarantine. Simulated switches and controllers only."""

import asyncio
import json

import httpx
import pytest

import alerts
import approvals
import db
import drivers
import offboard
import poll
import port_config
import quarantine
from test_app import login
from test_approvals import people, require
from test_fortinet import TOKEN
from test_port_config import NX_ALL, Cli, fast, ready, run_poll  # noqa: F401
from test_workflows import enroll

LAPTOP = "3c:22:fb:00:00:0a"
PHONE = "3c:22:fb:00:00:0b"
ACCOUNT = ("admin", "fixture-secret")
ADDRESS = "192.0.2.20"


def insert(table, **row):
    with db.engine.begin() as c:
        db.run(
            c,
            f"INSERT INTO {table}({','.join(row)}) VALUES({','.join(':' + k for k in row)})",
            **row,
        )


def sql(text, **values):
    with db.engine.begin() as c:
        found = db.run(c, text, **values)
        return found.all() if found.returns_rows else None


def site_of(uid):
    return sql("SELECT site FROM devices WHERE id=:i", i=uid)[0][0]


def place(uid, mac=LAPTOP, port="Eth1/5", **more):
    t = db.now()
    row = {
        "tenant": "default",
        "site": site_of(uid),
        "mac": mac,
        "since": t - 3600,
        "last_seen": t - 30,
        "device": uid,
        "kind": "wired",
        "port": port,
        "how": "learned",
        "vlan": 10,
        "ip": "10.0.0.50",
        "name": "dana-mbp",
    }
    insert("client_places", **{**row, **more})


def about(client, uid, mac=LAPTOP):
    r = client.post(
        "/clients/quarantine/about", json={"site": site_of(uid), "mac": mac}
    )
    assert r.is_success, r.text
    return r.json()


def read(client, uid, switch, port="Eth1/5"):
    url = f"/devices/{uid}/port-config"
    assert client.post(url + "/read", json={"port": port}).is_success
    run_poll(uid, switch.nxapi)
    return client.get(url, params={"port": port}).json()["job"]["id"]


def body(uid, method="vlan", mac=LAPTOP, port="Eth1/5", **more):
    out = {"site": site_of(uid), "mac": mac, "method": method, "device": uid}
    if method != "block":
        out["port"] = port
    if method == "vlan":
        out["vlan"] = 30
    return {**out, **more}


def send(client, data):
    """Review, then send what was reviewed."""
    r = client.post("/clients/quarantine", json=data)
    assert r.is_success, r.text
    plan = r.json()["plan"]
    r = client.post(
        "/clients/quarantine", json={**data, "approve": plan["digest"], "confirm": True}
    )
    assert r.is_success, r.text
    return r.json()["quarantine"], plan


def hold(client, uid, switch, method="vlan", **more):
    q, plan = send(
        client, body(uid, method, revision=read(client, uid, switch), **more)
    )
    run_poll(uid, switch.nxapi)
    return q["id"], plan


def row(qid):
    with db.engine.connect() as c:
        return dict(
            db.run(c, "SELECT * FROM quarantines WHERE id=:i", i=qid).mappings().one()
        )


@pytest.fixture
def port(client):
    login(client)
    uid = ready(client)
    place(uid)
    return client, uid, Cli("nxos", "Ethernet1/5", NX_ALL)


# ---------------------------------------------------------------- the port


def test_vlan_and_back(port):
    client, uid, switch = port
    view = about(client, uid)
    assert view["place"]["port"] == "Eth1/5" and view["name"] == "dana-mbp"
    assert view["methods"]["vlan"] == view["methods"]["shut"] == ""
    assert "UniFi console or a FortiGate" in view["methods"]["block"]
    data = body(uid, revision=read(client, uid, switch), reason="Malware", hours=8)
    plan = client.post("/clients/quarantine", json=data).json()["plan"]
    assert plan["lines"] == ["interface Ethernet1/5", " switchport access vlan 30"]
    assert any("VLAN 30 was not seen" in w for w in plan["warnings"])
    # A review sends nothing, and only what was reviewed can be sent.
    assert switch.sent == [] and sql("SELECT 1 FROM quarantines") == []
    wrong = {**data, "vlan": 31, "approve": plan["digest"], "confirm": True}
    assert client.post("/clients/quarantine", json=wrong).status_code == 409
    q, _ = send(client, data)
    assert q["state"] == "applying"
    run_poll(uid, switch.nxapi)
    assert switch.sent == ["switchport access vlan 30"]
    (q,) = about(client, uid)["quarantines"]
    assert q["state"] == "active" and q["can_release"] and not q["result"]
    assert q["ends"] - q["started"] == 8 * 3600
    # The Clients list marks it, and the same client is not held twice there.
    facts = client.post("/clients/facts", json={"site": site_of(uid), "macs": []})
    assert facts.json()["quarantined"] == [{"site": site_of(uid), "mac": LAPTOP}]
    again = body(uid, "shut", revision=read(client, uid, switch))
    r = client.post("/clients/quarantine", json=again)
    assert r.status_code == 409 and "already in quarantine" in r.json()["detail"]

    r = client.post(f"/quarantine/{q['id']}/release", json={"reason": "Cleaned"})
    assert r.json()["quarantine"]["state"] == "releasing"
    run_poll(uid, switch.nxapi)
    assert switch.sent[-1] == "switchport access vlan 10"
    done = row(q["id"])
    assert done["state"] == "released" and done["released_by"] == "admin"
    assert client.post(f"/quarantine/{q['id']}/release", json={}).status_code == 409
    # The switch moved to a site this administrator does not manage.
    qid, _ = hold(client, uid, switch)
    there = {"tenant": "default", "scope": site_of(uid), "role": "admin", "name": "x"}
    there |= {"platform_admin": False, "access": "full"}
    sql("INSERT INTO sites(tenant,name) VALUES('default','Branch')")
    sql("UPDATE devices SET site='Branch' WHERE id=:i", i=uid)
    with pytest.raises(Exception, match="moved to another site"):
        quarantine.release(there, qid, quarantine.Release())
    # The audit names the client by the end of its address only.
    text = json.dumps([list(r) for r in sql("SELECT action,subject,detail FROM audit")])
    assert "Client quarantined" in text and "Client released" in text
    assert LAPTOP not in text and "fixture-secret" not in text


def test_shut_link_restart_and_timer(port):
    client, uid, switch = port
    qid, plan = hold(client, uid, switch, "shut", hours=1)
    assert plan["lines"][-1].strip() == "shutdown" and "shutdown" in switch.lines
    quarantine.work()
    assert row(qid)["state"] == "active"
    # The timer is part of what was reviewed, so nobody has to be there.
    quarantine.work(db.now() + 3601)
    assert row(qid)["state"] == "releasing"
    run_poll(uid, switch.nxapi)
    done = row(qid)
    assert done["state"] == "released" and done["released_by"] == "timer"
    assert "no shutdown" in switch.lines

    qid, _ = hold(client, uid, switch, restart_link=True)
    # After the VLAN change the port goes down and up once, for a new address.
    assert switch.sent[-2:] == ["shutdown", "no shutdown"]
    assert row(qid)["link_job"] and row(qid)["state"] == "active"


def test_failure_leaves_no_quarantine(port):
    client, uid, _ = port
    switch = Cli("nxos", "Ethernet1/5", NX_ALL, reject=("vlan 30",))
    qid, _ = hold(client, uid, switch)
    q = about(client, uid)["quarantines"][0]
    assert q["state"] == "failed" and q["result"]
    assert "switchport access vlan 10" in switch.lines
    # The place is free again.
    qid2, _ = hold(client, uid, Cli("nxos", "Ethernet1/5", NX_ALL))
    assert qid2 != qid and row(qid2)["state"] == "active"


def test_release_after_somebody_changed_the_port(port):
    client, uid, switch = port
    qid, _ = hold(client, uid, switch)
    # Something else changed: only the VLAN goes back.
    switch.configure(["description Evidence"])
    client.post(f"/quarantine/{qid}/release", json={})
    run_poll(uid, switch.nxapi)
    assert row(qid)["state"] == "released"
    assert {"description Evidence", "switchport access vlan 10"} <= set(switch.lines)

    # The VLAN itself changed: Stratum leaves the port alone and says so.
    qid, _ = hold(client, uid, switch)
    switch.configure(["switchport access vlan 77"])
    assert client.post(f"/quarantine/{qid}/close").status_code == 409
    client.post(f"/quarantine/{qid}/release", json={})
    run_poll(uid, switch.nxapi)
    q = about(client, uid)["quarantines"][0]
    assert q["state"] == "active" and q["stuck"] and q["can_close"]
    assert "left it alone" in q["result"]
    assert "switchport access vlan 77" in switch.lines
    r = client.post(f"/quarantine/{qid}/close")
    assert r.json()["quarantine"]["state"] == "released"

    # Somebody already put it back.
    qid, _ = hold(client, uid, switch, vlan=31)
    switch.configure(["switchport access vlan 77"])
    count = len(switch.sent)
    client.post(f"/quarantine/{qid}/release", json={})
    run_poll(uid, switch.nxapi)
    assert row(qid)["state"] == "released" and len(switch.sent) == count


def test_timed_release_backs_off(port):
    client, uid, switch = port
    qid, _ = hold(client, uid, switch, hours=1)
    switch.dead = True
    late = db.now() - 10
    sql("UPDATE quarantines SET ends=:e", e=late)
    waits = []
    for _ in range(3):
        quarantine.work()
        run_poll(uid, switch.nxapi)
        q = row(qid)
        assert q["state"] == "active" and q["stuck"]
        waits.append(round((q["ends"] - db.now()) / 600))
        sql("UPDATE quarantines SET ends=:e", e=late)
    assert waits == [1, 2, 4]
    switch.dead = False
    quarantine.work()
    run_poll(uid, switch.nxapi)
    assert row(qid)["state"] == "released" and not row(qid)["stuck"]


def test_what_is_refused(port):
    client, uid, switch = port
    revision = read(client, uid, switch)

    def attempt(**more):
        return client.post(
            "/clients/quarantine", json=body(uid, revision=revision, **more)
        )

    assert attempt(vlan=10).status_code == 409
    assert attempt(vlan=None).status_code == 422
    assert attempt(vlan=5000).status_code == 422
    assert attempt(hours=0).status_code == 422
    assert attempt(port="Eth1/6").status_code == 409
    assert (
        client.post("/clients/quarantine", json=body(uid, revision="x")).status_code
        == 409
    )
    assert attempt(method="block").status_code == 409

    def ports(item, neighbors=()):
        latest = json.dumps({"ports": [item], "neighbors": list(neighbors)})
        sql("UPDATE devices SET latest=:l WHERE id=:i", l=latest, i=uid)

    ports({"port": "Eth1/5", "uplink": True})
    assert "uplink" in about(client, uid)["methods"]["shut"]
    assert attempt().status_code == 409
    near = {
        "port": "Eth1/5",
        "remote_name": "ap-lobby",
        "capabilities": ["bridge", "access-point"],
    }
    ports({"port": "Eth1/5"}, [near])
    assert "ap-lobby, an access point" in attempt().json()["detail"]
    ports({"port": "Eth1/5"}, [{**near, "capabilities": ["bridge", "router"]}])
    assert "another switch or router" in attempt().json()["detail"]
    # A phone with a computer behind it is not a switch.
    ports({"port": "Eth1/5"}, [{**near, "capabilities": ["bridge", "telephone"]}])
    assert attempt().is_success
    # The switch's own address, seen as a client.
    sql("UPDATE client_places SET ip=:a", a=ADDRESS)
    assert "Stratum manages" in attempt().json()["detail"]
    sql("UPDATE client_places SET ip='10.0.0.50'")
    # Only seen through an uplink, or not seen for a while.
    sql("UPDATE client_places SET how='uplink'")
    assert about(client, uid)["place"] is None and attempt().status_code == 409
    sql("UPDATE client_places SET how='learned',last_seen=last_seen-7200")
    assert "not on this port any more" in about(client, uid)["methods"]["vlan"]
    assert attempt().status_code == 409
    assert sql("SELECT 1 FROM quarantines") == []


def test_warnings_need_a_confirmation(port):
    client, uid, switch = port
    place(uid, PHONE, name="desk-phone")
    data = body(uid, "shut", revision=read(client, uid, switch))
    plan = client.post("/clients/quarantine", json=data).json()["plan"]
    assert plan["needs_confirm"] and any("desk-phone" in w for w in plan["warnings"])
    data["approve"] = plan["digest"]
    assert client.post("/clients/quarantine", json=data).status_code == 409
    assert client.post("/clients/quarantine", json={**data, "confirm": True}).is_success


def test_a_phone_with_a_computer_behind_it(port):
    client, uid, switch = port
    near = {
        "port": "Eth1/5",
        "remote_name": "SEP0011",
        "capabilities": ["bridge", "telephone"],
    }
    latest = json.dumps({"ports": [{"port": "Eth1/5"}], "neighbors": [near]})
    sql("UPDATE devices SET latest=:l WHERE id=:i", l=latest, i=uid)
    revision = read(client, uid, switch)
    view = about(client, uid)
    assert view["methods"]["shut"] == view["methods"]["vlan"] == ""

    def plan(method):
        data = body(uid, method, revision=revision)
        return client.post("/clients/quarantine", json=data).json()["plan"]

    shut = plan("shut")
    assert shut["needs_confirm"] and any("SEP0011" in w for w in shut["warnings"])
    assert not any("SEP0011" in w for w in plan("vlan")["warnings"])


def test_ports_switch_off_stops_it(port):
    client, uid, switch = port
    revision = read(client, uid, switch)
    client.post("/settings/device-writes", json={"enabled": False, "name": "ports"})
    assert "Device writes" in about(client, uid)["methods"]["vlan"]
    r = client.post("/clients/quarantine", json=body(uid, revision=revision))
    assert r.status_code == 409


# ---------------------------------------------------------------- who may


def test_roles_sites_and_settings(port):
    client, uid, switch = port
    qid, _ = hold(client, uid, switch)
    site = site_of(uid)
    r = client.post("/quarantine/settings", json={"site": site, "vlan": 30})
    assert r.is_success and about(client, uid)["vlan"] == 30
    assert (
        client.post("/quarantine/settings", json={"site": "No", "vlan": 3}).status_code
        == 404
    )
    page = client.get("/quarantine").json()
    assert [q["id"] for q in page["open"]] == [qid] and page["past"] == []
    assert {"site": site, "vlan": 30, "actor": "admin"} in page["sites"]

    login(client, "viewer")
    target = {"site": site, "mac": LAPTOP}
    for path, data in (
        ("/clients/quarantine/about", target),
        ("/clients/quarantine", body(uid)),
        ("/quarantine/settings", {"site": site, "vlan": 3}),
        (f"/quarantine/{qid}/release", {}),
        (f"/quarantine/{qid}/timer", {"hours": 1}),
        (f"/quarantine/{qid}/close", {}),
    ):
        assert client.post(path, json=data).status_code == 403, path
    assert client.get("/quarantine").status_code == 403

    # Another organization, and an administrator of another site, see nothing of it.
    sql("INSERT INTO organizations(id,name,collector) VALUES('other','Other','x')")
    sql("INSERT INTO sites(tenant,name) VALUES('default','Branch')")
    sql("INSERT INTO sites(tenant,name) VALUES('other',:s)", s=site)
    with db.engine.begin() as c:
        there = {"tenant": "other", "scope": "", "role": "admin", "name": "x"}
        branch = {"tenant": "default", "scope": "Branch", "role": "admin", "name": "x"}
        assert quarantine.marks(c, "other", "", "") == []
        assert quarantine.marks(c, "default", "Branch", "") == []
    for user in (there, branch):
        user |= {"platform_admin": False, "access": "full"}
        with pytest.raises(Exception, match="404"):
            quarantine.release(user, qid, quarantine.Release())
        with pytest.raises(Exception, match="404"):
            quarantine.close(user, qid)
    data = quarantine.Client(site=site, mac=LAPTOP)
    assert quarantine.client(there, data)["place"] is None
    assert quarantine.listing(there)["open"] == []
    with pytest.raises(Exception, match="404"):
        quarantine.client(branch, data)
    assert quarantine.listing(branch)["open"] == []


def test_timer_can_change(port):
    client, uid, switch = port
    qid, _ = hold(client, uid, switch, hours=1)
    url = f"/quarantine/{qid}/timer"
    q = client.post(url, json={"hours": 24}).json()["quarantine"]
    assert q["ends"] > db.now() + 23 * 3600
    assert client.post(url, json={"hours": None}).json()["quarantine"]["ends"] is None
    assert client.post(url, json={"hours": 10**6}).status_code == 422


# ---------------------------------------------------------------- approvals


def test_a_second_administrator_approves(port):
    client, uid, switch = port
    people("second", "third")
    require(client)
    revision = read(client, uid, switch)
    q, plan = send(client, body(uid, revision=revision, hours=4, reason="Malware"))
    assert plan["approval"] and q["state"] == "waiting" and q["asked"]
    run_poll(uid, switch.nxapi)
    assert switch.sent == []
    (request,) = client.get("/approvals").json()["requests"]
    assert request["label"] == "Client quarantine"
    assert "for 4 hours, then put it back" in request["title"]
    assert (
        client.post(f"/approvals/{request['id']}/approve", json={}).status_code >= 400
    )
    login(client, "second")
    r = client.post(f"/approvals/{request['id']}/approve", json={})
    assert r.is_success, r.text
    run_poll(uid, switch.nxapi)
    assert row(q["id"])["state"] == "active"
    assert switch.sent == ["switchport access vlan 30"]

    # An early release is a change of its own, and a rejection leaves the client held.
    login(client)
    assert (
        client.post(f"/quarantine/{q['id']}/timer", json={"hours": 1}).status_code
        == 409
    )
    release = f"/quarantine/{q['id']}/release"
    assert client.post(release, json={}).json()["quarantine"]["asked"]
    assert client.post(release, json={}).status_code == 409
    rid = client.get("/approvals").json()["requests"][0]["id"]
    login(client, "second")
    assert client.post(f"/approvals/{rid}/reject", json={"note": "Not yet"}).is_success
    quarantine.work()
    held = row(q["id"])
    assert held["state"] == "active" and "rejected" in held["result"]
    # The timer was approved with the quarantine.
    quarantine.work(db.now() + 4 * 3600 + 1)
    run_poll(uid, switch.nxapi)
    assert row(q["id"])["state"] == "released"
    assert switch.sent[-1] == "switchport access vlan 10"


def test_rejected_request_and_approved_release(port):
    client, uid, switch = port
    people("second", "third")
    require(client)
    q, _ = send(client, body(uid, revision=read(client, uid, switch)))
    rid = client.get("/approvals").json()["requests"][0]["id"]
    assert client.post(f"/approvals/{rid}/cancel", json={}).is_success
    assert about(client, uid)["quarantines"][0]["state"] == "cancelled"

    q, _ = send(client, body(uid, revision=read(client, uid, switch)))

    def approve():
        found = client.get("/approvals").json()["requests"]
        rid = next(r["id"] for r in found if r["state"] == "pending")
        login(client, "second")
        assert client.post(f"/approvals/{rid}/approve", json={}).is_success
        run_poll(uid, switch.nxapi)
        login(client)

    approve()
    assert row(q["id"])["state"] == "active"
    client.post(f"/quarantine/{q['id']}/release", json={})
    approve()
    assert row(q["id"])["state"] == "released"
    assert "client" in approvals.SENT_ON_APPROVAL


# ---------------------------------------------------------------- the watch


def test_watch_finds_a_client_that_got_out(port):
    client, uid, switch = port
    hold(client, uid, switch)
    rule = {"site": site_of(uid), "kind": "quarantine", "channels": ["webhook"]}
    assert client.post("/alerts", json=rule).is_success

    def look():
        quarantine.work()
        with db.engine.connect() as c:
            found = list(quarantine.alerts(c, "default", site_of(uid)))
        return about(client, uid)["quarantines"][0]["watch"], found

    text, found = look()
    assert text == "" and [f[2] for f in found] == [False, False]
    alerts.evaluate()
    # On another port.
    t = db.now()
    place(uid, port="Eth1/9", since=t + 5, last_seen=t + 5)
    text, found = look()
    assert "on the network again" in text and "Eth1/9" in text
    assert [f[2] for f in found] == [True, False]
    assert about(client, uid)["quarantines"][0]["moved"]
    sql("UPDATE alert_rules SET due=0")
    alerts.evaluate()
    sent = [r[0] for r in sql("SELECT message FROM alert_events")]
    assert any("Quarantined client dana-mbp" in m for m in sent)
    # A second quarantine on that port contains it.
    sql("DELETE FROM client_places WHERE port='Eth1/9'")
    assert look()[0] == ""
    # The switch lost the change.
    latest = json.dumps({"ports": [{"port": "Eth1/5", "vlan": "10"}]})
    sql("UPDATE devices SET latest=:l WHERE id=:i", l=latest, i=uid)
    assert "VLAN 10 now" in look()[0]
    latest = json.dumps({"ports": [{"port": "Eth1/5", "vlan": "30"}]})
    sql("UPDATE devices SET latest=:l WHERE id=:i", l=latest, i=uid)
    # The same host name behind a new address.
    sql("UPDATE quarantines SET hostname='dana-mbp'")
    place(uid, "da:a1:19:00:00:01", port="Eth1/9", since=t + 5, last_seen=t + 5)
    assert "da:a1:19:00:00:01" in look()[0]
    # A name many devices share means nothing.
    sql("UPDATE quarantines SET hostname='iPhone'")
    sql("UPDATE client_places SET name='iPhone' WHERE port='Eth1/9'")
    assert look()[0] == ""


def test_removed_switch(port):
    client, uid, switch = port
    qid, _ = hold(client, uid, switch, hours=1)
    with db.engine.begin() as c:
        offboard.purge(c, uid)
    quarantine.work(db.now() + 7200)
    (q,) = client.get("/quarantine").json()["open"]
    assert not q["can_release"] and q["can_close"]
    assert client.post(f"/quarantine/{qid}/release", json={}).status_code == 409
    assert client.post(f"/quarantine/{qid}/close").is_success


# ---------------------------------------------------------------- controllers


def block(platform, handler, blocked=True, account=ACCOUNT, **more):
    job = {"kind": "block", "mac": LAPTOP, "blocked": blocked, "member": None, **more}
    return asyncio.run(
        drivers.port_job(platform, ADDRESS, account, job, httpx.MockTransport(handler))
    )["code"]


class Catalyst:
    """The exclusion list of a Catalyst 9800."""

    def __init__(self, **rows):
        self.rows, self.sent, self.ignore, self.status = rows, [], False, None

    def __call__(self, request):
        path = request.url.path
        assert (
            "wireless-general-cfg:general-cfg-data/exclusion-list-file-records" in path
        )
        mac = path.rsplit("=", 1)[1]
        if request.method == "GET":
            if mac not in self.rows:
                return httpx.Response(404)
            key = "Cisco-IOS-XE-wireless-general-cfg:exclusion-list-file-record"
            return httpx.Response(200, json={key: [self.rows[mac]]})
        self.sent.append(request.method)
        if self.status:
            return httpx.Response(self.status)
        if not self.ignore:
            if request.method == "PUT":
                (self.rows[mac],) = json.loads(request.content).values()
            else:
                del self.rows[mac]
        return httpx.Response(204)


def test_catalyst_exclusion_list():
    box = Catalyst()
    assert block("c9800", box) == "applied"
    assert box.rows == {LAPTOP: {"mac-addr": LAPTOP, "description": drivers.BLOCK_NOTE}}
    assert block("c9800", box) == "already_blocked"
    assert block("c9800", box, False) == "applied" and box.rows == {}
    assert block("c9800", box, False) == "unchanged"
    # An entry somebody else wrote is theirs.
    other = Catalyst(**{LAPTOP: {"mac-addr": LAPTOP, "description": "stolen"}})
    assert block("c9800", other) == "already_blocked"
    assert block("c9800", other, False) == "unchanged" and other.sent == []
    box.ignore = True
    assert block("c9800", box) == "rejected"
    box.status = 403
    assert block("c9800", box) == "refused"


def test_block_values_are_fixed():
    def never(request):
        raise AssertionError("sent")

    for bad in (
        {"mac": "../x"},
        {"mac": LAPTOP.upper()},
        {"mac": None},
        {"blocked": 1},
    ):
        assert block("c9800", never, **bad) == "unsupported"
    assert block("eos", never) == "unsupported"

    def down(request):
        raise httpx.ConnectError("down")

    assert block("c9800", down) == "unreachable"


class Forti:
    def __init__(self, on="enable"):
        self.targets, self.on, self.sent = [], on, []

    def __call__(self, request):
        path = request.url.path.removeprefix("/api/v2/")
        if path == "cmdb/user/quarantine" and request.method == "GET":
            assert request.url.params["vdom"] == "office"
            found = {"quarantine": self.on, "targets": self.targets}
            return httpx.Response(200, json={"results": found})
        if path.startswith("cmdb/user/quarantine/targets"):
            assert request.url.params["vdom"] == "office"
            self.sent.append(request.method)
            if request.method == "POST":
                self.targets.append(json.loads(request.content))
            else:
                name = path.rsplit("/", 1)[1]
                self.targets = [t for t in self.targets if t["entry"] != name]
            return httpx.Response(200, json={"status": "success"})
        if path == "cmdb/switch-controller/managed-switch":
            row = {"switch-id": "S108EN0001", "sn": "S108EN0001"}
            return httpx.Response(200, json=[{"vdom": "office", "results": [row]}])
        return httpx.Response(200, json=[{"vdom": "office", "results": []}])


def test_fortigate_quarantine():
    box = Forti()
    go = lambda blocked=True, member="S108EN0001", at=box: block(
        "fortigate",
        at,
        blocked,
        ("stratum", "authentication-pw\nprivacy-password\n" + TOKEN),
        member=member,
    )
    assert go() == "applied"
    (target,) = box.targets
    assert target["entry"] == "stratum-3c22fb00000a"
    assert target["macs"] == [{"mac": LAPTOP, "drop": "enable"}]
    assert go() == "already_blocked"
    assert go(False) == "applied" and box.targets == []
    assert go(False) == "unchanged"
    assert go(member="S108EN0002") == "unreadable"
    off = Forti("disable")
    assert go(at=off) == "quarantine_off" and off.sent == []
    box.targets = [{"entry": "soc", "macs": [{"mac": LAPTOP.upper()}]}]
    assert go(False) == "unchanged" and len(box.targets) == 1


class UniFi:
    def __init__(self):
        self.blocked, self.sent, self.deny = False, [], False

    def __call__(self, request):
        path = request.url.path
        if path.endswith("/v1/sites"):
            row = {"id": "s1", "name": "Default", "internalReference": "default"}
            return httpx.Response(200, json={"data": [row], "totalCount": 1})
        if path.endswith("/s/default/stat/user/" + LAPTOP):
            if self.deny:
                return httpx.Response(401)
            row = {"mac": LAPTOP, "blocked": self.blocked}
            return httpx.Response(200, json={"data": [row], "meta": {"rc": "ok"}})
        assert path.endswith("/s/default/cmd/stamgr"), path
        data = json.loads(request.content)
        assert data["mac"] == LAPTOP
        self.sent.append(data["cmd"])
        self.blocked = data["cmd"] == "block-sta"
        return httpx.Response(200, json={"data": [], "meta": {"rc": "ok"}})


def test_unifi_block():
    box = UniFi()
    account = ("default", "fixture-key")
    assert block("unifi", box, account=account) == "applied"
    assert block("unifi", box, account=account) == "already_blocked"
    assert block("unifi", box, False, account=account) == "applied"
    assert box.sent == ["block-sta", "unblock-sta"]
    box.deny = True
    assert block("unifi", box, account=account) == "unreadable" and len(box.sent) == 2


def test_block_from_the_profile(client):
    login(client)
    uid = enroll(client, "c9800")
    place(uid, kind="wireless", port="", how="wireless", detail="Staff")
    view = about(client, uid)
    assert view["methods"]["block"].startswith(
        "Blocking clients on controllers and firewalls is turned off"
    )
    assert view["can_enable_block"] and "no switch port" in view["methods"]["vlan"]
    data = body(uid, "block", hours=2)
    assert client.post("/clients/quarantine", json=data).status_code == 409
    on = {"enabled": True, "name": "quarantine"}
    assert client.post("/settings/device-writes", json=on).is_success

    box = Catalyst()
    q, plan = send(client, data)
    assert plan["lines"][0].startswith("wireless exclusionlist 3c22.fb00.000a")
    assert any("private address" in w for w in plan["warnings"])
    run_poll(uid, box)
    assert LAPTOP in box.rows and row(q["id"])["state"] == "active"
    # Still associated long after the block.
    quarantine.work()
    assert row(q["id"])["watch"] is None
    sql("UPDATE quarantines SET started=started-7200")
    quarantine.work()
    assert "still connected" in about(client, uid)["quarantines"][0]["watch"]
    # Turned off while a release waits: the job is not sent, and the page says why.
    client.post(f"/quarantine/{q['id']}/release", json={})
    client.post("/settings/device-writes", json={**on, "enabled": False})
    run_poll(uid, box)
    quarantine.work()
    held = row(q["id"])
    assert held["state"] == "active" and held["stuck"] and LAPTOP in box.rows
    client.post("/settings/device-writes", json=on)
    client.post(f"/quarantine/{q['id']}/release", json={})
    run_poll(uid, box)
    assert row(q["id"])["state"] == "released" and box.rows == {}


def test_clients_that_cannot_be_held(client):
    login(client)
    uid = (
        enroll(client, "vmware" if "vmware" in poll.DRIVERS else "iosxe")
        if hasattr(poll, "DRIVERS")
        else enroll(client)
    )
    place(uid, kind="virtual", port="vNIC 1", how="virtual")
    why = about(client, uid)["methods"]
    # A firewall does not care what the client runs on, but this site has none.
    assert "no FortiGate" in why.pop("firewall")
    assert all("virtual machine" in w for w in why.values())
    other = about(client, uid, PHONE)
    assert other["place"] is None and all(other["methods"].values())
    assert (
        client.post(
            "/clients/quarantine/about", json={"site": site_of(uid), "mac": "3c:22"}
        ).status_code
        == 422
    )


def test_codes_have_words():
    for code in ("already_blocked", "quarantine_off", *port_config.BLOCK_MESSAGES):
        row_ = {
            "port": port_config.CLIENTS, "job": '{"kind":"block"}', "code": code,
            "id": "x", "kind": "apply", "state": "failed", "result": None, "saved": None,
            "actor": "a", "requested": 0, "finished": 0,
        }  # fmt: skip
        assert port_config._job("c9800", row_)["message"]


def test_an_approval_after_the_client_left_touches_nothing(port):
    """The approver answers hours later. By then another device can be on the port."""
    client, uid, switch = port
    people("second", "third")
    require(client)
    q, _ = send(client, body(uid, revision=read(client, uid, switch), reason="Malware"))
    assert q["state"] == "waiting"
    with db.engine.begin() as c:
        db.run(c, "UPDATE client_places SET port='Eth1/9' WHERE mac=:m", m=LAPTOP)
    (request,) = client.get("/approvals").json()["requests"]
    login(client, "second")
    client.post(f"/approvals/{request['id']}/approve", json={})
    run_poll(uid, switch.nxapi)
    quarantine.work()
    assert switch.sent == []
    assert row(q["id"])["state"] == "cancelled"
    assert "not on this port any more" in row(q["id"])["result"]
