"""Devices marked as offline (offline.py). Synthetic data only."""

import asyncio
import json
import sys

import pytest

import alerts
import db
import issues
import poll
from test_app import device, login

PORTS = [{"port": "Gi1/0/1", "state": "connected"}]
UP = {"status": "online", "model": "C9300-48P", "ports": PORTS}
DOWN = {"status": "error", "reason": "No answer"}


@pytest.fixture(autouse=True)
def without_the_wait(monkeypatch):
    """These look at what is sent. test_alerts.py covers how long a device is down first."""
    monkeypatch.setattr(alerts, "DEVICE_DOWN_SECONDS", 0)


def add(client, **extra):
    r = client.post("/devices", json=dict(device, **extra))
    assert r.status_code == 201, r.text
    return r.json()["id"]


def report(uid, result):
    """One poll of this device with a given outcome."""
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET due=0,until_at=0 WHERE id=:i", i=uid)
    job = poll.claim()
    assert job and job["id"] == uid
    poll.record(job, result)


def mark(client, uid, offline=True, note=""):
    r = client.post(f"/devices/{uid}/offline", json={"offline": offline, "note": note})
    assert r.status_code == 200, r.text
    return r.json()


def shown(client, uid):
    return next(d for d in client.get("/inventory").json()["devices"] if d["id"] == uid)


def open_issues(client):
    return [i for i in client.get("/issues").json()["issues"] if i["closed"] is None]


def test_marked_device_is_ignored_and_comes_back(client):
    login(client)
    uid = add(client)
    report(uid, UP)
    report(uid, DOWN)
    assert [i["kind"] for i in open_issues(client)] == ["device_down"]

    assert mark(client, uid, note="In storage") == {"offline": True, "devices": 1}
    row = shown(client, uid)
    assert row["offline_at"] and row["offline_by"] == "admin"
    assert row["offline_note"] == "In storage"
    assert row["latest"]["status"] == "ignored" and "reason" not in row["latest"]
    # Its issue is closed, and neither a poll nor syslog opens another.
    assert open_issues(client) == []
    with db.engine.begin() as c:
        issues.open_issue(c, uid, "link_down", "Gi1/0/1", db.now(), "syslog")
    assert open_issues(client) == []
    # Not polled, also not when something asks for it.
    assert poll.claim() is None
    r = client.post(f"/devices/{uid}/refresh")
    assert r.status_code == 409 and "marked offline" in r.json()["detail"]
    assert poll.capacity()["devices"] == 0
    # History stays.
    assert len(client.get(f"/devices/{uid}/history").json()) == 2

    assert mark(client, uid, False) == {"offline": False, "devices": 1}
    row = shown(client, uid)
    assert row["offline_at"] is None and row["offline_note"] is None
    # What changed meanwhile is not an event.
    report(uid, UP | {"ports": [{"port": "Gi1/0/1", "state": "notconnect"}]})
    assert open_issues(client) == []
    assert shown(client, uid)["latest"]["status"] == "online"
    report(uid, DOWN)
    assert [i["kind"] for i in open_issues(client)] == ["device_down"]
    actions = [a["action"] for a in client.get("/audit").json()]
    assert "mark device offline" in actions and "mark device in use" in actions


def test_result_of_a_running_poll_is_dropped(client):
    login(client)
    uid = add(client)
    job = poll.claim()
    mark(client, uid)
    poll.record(job, DOWN)
    assert shown(client, uid)["latest"] == {"status": "ignored"}
    assert open_issues(client) == []


def test_left_out_of_counts_and_lists(client):
    import device_pages
    import read_api

    login(client)
    uid = add(client)
    other = add(client, name="spare", address="192.0.2.21")
    never = add(client, name="new", address="192.0.2.22")
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET due=9999999999")
    report(other, DOWN)
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET due=9999999999")
    report(uid, UP)
    mark(client, other)
    mark(client, never)

    def names(status):
        page = client.get("/inventory/devices", params={"status": status}).json()
        assert page["total"] == len(page["devices"])
        assert all(d["status"] == status for d in page["devices"])
        return [d["name"] for d in page["devices"]]

    assert names("online") == ["lab"]
    assert names("ignored") == ["new", "spare"]
    for status in set(device_pages.STATUSES) - {"online", "ignored"}:
        assert names(status) == []
    org = client.get("/organizations/overview").json()[0]
    assert (org["devices"], org["online"], org["offline"], org["pending"]) == (
        1,
        1,
        0,
        0,
    )
    found = client.get("/recommendations").json()
    assert "spare" not in json.dumps(found)
    with db.engine.connect() as c:
        _, items = read_api.devices(c, "default", "")
    totals = read_api.totals(items)
    assert (totals["ignored"], totals["error"], totals["pending"]) == (2, 0, 0)
    assert client.get("/mobile/devices/" + other).json()["status"] == "ignored"


def test_alerts_end_once_and_start_again(client):
    login(client)
    uid = add(client)
    for kind in ("device", "port"):
        assert client.post(
            "/alerts",
            json={"site": "sandbox", "kind": kind, "channels": ["webhook"]},
        ).is_success

    def evaluate():
        with db.engine.begin() as c:
            db.run(c, "UPDATE alert_rules SET due=0")
        alerts.evaluate()
        with db.engine.connect() as c:
            return [
                (r.message, r.state)
                for r in db.run(
                    c, "SELECT message,state FROM alert_events ORDER BY stamp,message"
                )
            ]

    report(uid, UP)
    assert evaluate() == []
    report(uid, DOWN)
    assert evaluate() == [("lab · down", "down")]
    mark(client, uid)
    told = evaluate()
    assert len(told) == 2 and ("up" in {s for _, s in told})
    assert any("marked offline" in m for m, _ in told)
    assert len(evaluate()) == 2
    mark(client, uid, False)
    report(uid, DOWN)
    assert len(evaluate()) == 3


def test_only_administrators_of_the_scope(client):
    login(client)
    uid = add(client)
    assert (
        client.post("/devices/none/offline", json={"offline": True}).status_code == 404
    )
    login(client, "viewer")
    assert (
        client.post(f"/devices/{uid}/offline", json={"offline": True}).status_code
        == 403
    )


def test_refused_while_a_change_runs(client):
    login(client)
    uid = add(client)
    with db.engine.begin() as c:
        db.run(
            c,
            """INSERT INTO firmware_images(id,tenant,filename,size,sha256,md5,sha512,family,
            version,actor,stamp) VALUES('f','default','x.bin',1,'','','','cat9k','1','a',1)""",
        )
        db.run(
            c,
            """INSERT INTO firmware_jobs(id,tenant,site,device,image,at,timezone,local_time,
            abort_minutes,actor,created,state)
            VALUES('j','default','sandbox',:i,'f',1,'UTC','',60,'a',1,'reloading')""",
            i=uid,
        )
    assert (
        client.post(f"/devices/{uid}/offline", json={"offline": True}).status_code
        == 409
    )


def test_replaced_hardware_is_in_use(client):
    login(client)
    uid = add(client)
    mark(client, uid)
    r = client.post(
        f"/devices/{uid}/replace",
        json={
            "address": "192.0.2.30",
            "username": "monitor",
            "password": "fixture-secret",
            "confirm": "lab",
        },
    )
    assert r.status_code == 200, r.text
    assert shown(client, uid)["offline_at"] is None


@pytest.mark.parametrize("whole", [False, True])
def test_members_of_a_unifi_console(client, monkeypatch, whole):
    import test_unifi

    login(client)
    body = {
        "name": "lake-house",
        "address": test_unifi.CONSOLE,
        "site": "Lake house",
        "platform": "unifi",
        "username": "default",
        "password": test_unifi.KEY,
    }
    console = client.post("/devices", json=body).json()["id"]
    implementation = poll.DRIVERS["unifi"]
    monkeypatch.setitem(
        poll.DRIVERS, "unifi", lambda: implementation(test_unifi.transport([]))
    )

    def again():
        with db.engine.begin() as c:
            db.run(c, "UPDATE devices SET due=0 WHERE id=:i", i=console)
        return asyncio.run(poll.once())

    assert again()
    rows = client.get("/inventory").json()["devices"]
    switch = next(d["id"] for d in rows if d["parent"])
    if whole:
        assert mark(client, console)["devices"] == 2
        assert not again()
        assert (
            client.post(
                f"/devices/{switch}/offline", json={"offline": False}
            ).status_code
            == 409
        )
        assert mark(client, console, False)["devices"] == 2
    else:
        assert mark(client, switch)["devices"] == 1
        # The console keeps reporting it, then stops. Neither changes anything.
        assert again()
        assert shown(client, switch)["latest"]["status"] == "ignored"
        gone = [d for d in test_unifi.DEVICES if d["id"] != test_unifi.SW]
        with monkeypatch.context() as m:
            m.setattr(sys.modules["test_unifi"], "DEVICES", gone)
            assert again()
        assert shown(client, switch)["latest"]["status"] == "ignored"
        assert open_issues(client) == []
        assert client.get("/wired").json().get(switch) is None
        mark(client, switch, False)
    assert asyncio.run(poll.once())
    assert shown(client, switch)["latest"]["status"] == "online"
    assert shown(client, switch)["offline_at"] is None


def test_marked_member_that_unifi_no_longer_has_is_released(client, monkeypatch):
    """Ignored while the console lists it, released once the console does not."""
    import test_unifi_api

    way = test_unifi_api.Removal(client, monkeypatch, test_unifi_api.Console())
    uid = way.switch["id"]
    assert mark(client, uid)["devices"] == 1
    kept = way.found()["latest"]
    way.console.devices.remove(way.row)
    way.poll(2)
    waiting = way.found()
    # Only the count is added: its state and last readings stay, and nothing is an issue.
    assert waiting["latest"]["status"] == "ignored"
    assert waiting["latest"]["ports"] == kept["ports"]
    assert waiting["offline_at"] is not None and way.down() == []
    way.console.devices.append(way.row)
    way.poll()
    assert "gone" not in way.found()["latest"]
    way.console.devices.remove(way.row)
    way.poll(2)  # the count starts again
    assert way.found()["id"] == uid
    way.poll()
    assert way.found() is None and way.down() == []


def test_marked_member_stays_when_the_list_is_cut_off(client, monkeypatch):
    import test_unifi_api

    way = test_unifi_api.Removal(client, monkeypatch, test_unifi_api.Console())
    mark(client, way.switch["id"])
    before = way.found()["latest"]
    way.console.devices.remove(way.row)
    inner = poll.unifi_members.sync

    def cut(c, console_id, result, *rest):
        result["unifi"]["listed"] = False
        return inner(c, console_id, result, *rest)

    monkeypatch.setattr(poll.unifi_members, "sync", cut)
    way.poll(4, minutes=600)
    assert way.found()["latest"] == before
