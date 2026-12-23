"""Real device tests through the API, the central worker and a site connector.
Every device here is simulated."""

import asyncio
import json

import httpx
import pytest

import test_compat_matrix as matrix
from test_app import device, login
from test_connectors import EMPTY, SITE
from test_receiver_ports import paired

EOS = next(c for c in matrix.CASES if c.platform == "eos")


def add(client, **more):
    data = device | {"platform": "eos", "address": matrix.ADDRESS, "name": "ams-core"}
    r = client.post("/devices", json=data | more)
    assert r.is_success, r.text
    return r.json()["id"]


def sql(text, **values):
    import db

    with db.engine.begin() as c:
        r = db.run(c, text, **values)
        return r.mappings().all() if r.returns_rows else r.rowcount


def run_once(monkeypatch, case=EOS):
    import device_tests
    import drivers

    monkeypatch.setattr(
        drivers.asyncssh, "connect", lambda *a, **k: matrix.FakeSession(case.cli, [])
    )
    return asyncio.run(device_tests.once("local", matrix.transport_for(case, [])))


@pytest.fixture
def tested(client, monkeypatch, tmp_path):
    """(client, device, test) after one finished test."""
    hosts = tmp_path / "known_hosts"
    hosts.touch()
    monkeypatch.setenv("MANAGEMENT_CIDRS", matrix.ADDRESS + "/32")
    monkeypatch.setenv("DEVICE_KNOWN_HOSTS", str(hosts))
    login(client)
    uid = add(client)
    test = client.post(f"/devices/{uid}/test", json={}).json()["id"]
    assert run_once(monkeypatch)
    return client, uid, test


def test_a_test_from_start_to_finish(tested, monkeypatch):
    client, uid, test = tested
    assert not run_once(monkeypatch)
    listed = client.get("/device-tests").json()
    (row,) = listed["tests"]
    assert row["id"] == test and row["state"] == "done" and row["captured"]
    assert row["report"]["checks"]["connect"]["state"] == "pass"
    assert "console" in listed["platforms"]["eos"]["items"]
    # What came back is there to read, without the sign-in or the address.
    seen = client.get(f"/device-tests/{test}").json()
    assert seen["exchanges"] and not {"json", "text"} & set(seen["exchanges"][0])
    first = client.get(f"/device-tests/{test}/exchanges/0")
    assert "json" in first.json()
    count = len(seen["exchanges"])
    assert client.get(f"/device-tests/{test}/exchanges/{count}").status_code == 404
    # The stored copy is encrypted.
    stored = sql("SELECT content FROM device_captures")[0]["content"]
    assert "command-api" not in stored
    # The file says nothing about who tested what.
    file = client.get(f"/device-tests/{test}/capture")
    assert "attachment" in file.headers["content-disposition"]
    for private in ("ams-core", SITE, matrix.ADDRESS, "admin", uid, "default"):
        if private in ("admin", "default"):  # words a device may use itself
            assert private not in {
                v for v in file.json().values() if isinstance(v, str)
            }
        else:
            assert private not in file.text, private
    import device_capture

    checks, _ = asyncio.run(device_capture.replay(file.json()))
    before = file.json()["checks"]
    assert checks == {k: v for k, v in before.items() if k != "backup"}


def test_a_poll_keeps_nothing(tested):
    """Only a test records. The capture table holds that one test and no more."""
    assert len(sql("SELECT test FROM device_captures")) == 1


def test_compare_and_remove(tested):
    client, _, test = tested
    say = lambda **d: client.post(f"/device-tests/{test}/verdict", json=d)
    assert say(verdict="great").status_code == 422
    done = say(verdict="differs", note=" Port 12 is up ").json()
    assert (done["verdict"], done["note"]) == ("differs", "Port 12 is up")
    assert done["judged_by"] and done["judged"]
    assert say(verdict=None, note="x").json()["note"] == ""
    assert client.post(f"/device-tests/{test}/remove", json={}).is_success
    assert client.get(f"/device-tests/{test}").status_code == 404
    assert not sql("SELECT * FROM device_captures")


def test_one_at_a_time_and_what_cannot_be_tested(client):
    login(client)
    uid = add(client)
    assert client.post(f"/devices/{uid}/test", json={}).is_success
    again = client.post(f"/devices/{uid}/test", json={})
    assert again.status_code == 409 and "already" in again.json()["detail"]
    test = client.get("/device-tests").json()["tests"][0]["id"]
    assert client.post(f"/device-tests/{test}/remove", json={}).status_code == 409
    sql("UPDATE devices SET platform='fortiswitch' WHERE id=:i", i=uid)
    r = client.post(f"/devices/{uid}/test", json={})
    assert r.status_code == 409 and "FortiGate" in r.json()["detail"]
    assert client.post("/devices/none/test", json={}).status_code == 404


def test_only_administrators(tested):
    client, uid, test = tested
    login(client, "viewer")
    for path in ("", f"/{test}", f"/{test}/exchanges/0", f"/{test}/capture"):
        assert client.get("/device-tests" + path).status_code == 403
    for path, data in (
        (f"/devices/{uid}/test", {}),
        (f"/device-tests/{test}/verdict", {"verdict": "matches"}),
        (f"/device-tests/{test}/remove", {}),
        ("/lab-results", {"device": uid, "item": "console", "outcome": "works"}),
        ("/lab-results/x/remove", {}),
    ):
        assert client.post(path, json=data).status_code == 403


def test_another_organization_sees_nothing(tested):
    client, uid, test = tested
    made = client.post(
        "/lab-results", json={"device": uid, "item": "console", "outcome": "works"}
    ).json()["id"]
    other = client.post("/organizations", json={"name": "Other", "networks": ""})
    assert other.is_success, other.text
    there = {"X-Stratum-Organization": other.json()["id"]}
    listed = client.get("/device-tests", headers=there).json()
    assert listed["tests"] == listed["results"] == []
    for path in ("", "/exchanges/0", "/capture"):
        url = f"/device-tests/{test}{path}"
        assert client.get(url, headers=there).status_code == 404
    for path, data in (
        (f"/devices/{uid}/test", {}),
        (f"/device-tests/{test}/verdict", {"verdict": "matches"}),
        (f"/device-tests/{test}/remove", {}),
        ("/lab-results", {"device": uid, "item": "console", "outcome": "works"}),
        (f"/lab-results/{made}/remove", {}),
    ):
        assert client.post(path, json=data, headers=there).status_code == 404, path
    assert len(client.get("/device-tests").json()["tests"]) == 1


def test_expiry(tested):
    import device_tests

    client, uid, test = tested
    sql("UPDATE device_captures SET stored=stored-:k", k=device_tests.KEEP + 5)
    seen = client.get(f"/device-tests/{test}").json()
    assert seen["exchanges"] is None and seen["report"]
    assert client.get(f"/device-tests/{test}/capture").status_code == 404
    # Nobody picked it up.
    late = client.post(f"/devices/{uid}/test", json={}).json()["id"]
    sql("UPDATE device_tests SET requested=requested-1000 WHERE id=:i", i=late)
    seen = client.get(f"/device-tests/{late}").json()
    assert seen["state"] == "failed" and "worker" in seen["reason"]
    # Started, never reported back.
    lost = client.post(f"/devices/{uid}/test", json={}).json()["id"]
    sql("UPDATE device_tests SET state='running',started=5 WHERE id=:i", i=lost)
    assert client.get(f"/device-tests/{lost}").json()["reason"] == device_tests.SILENT


def test_only_the_newest_tests_stay(tested):
    import device_tests

    client, uid, _ = tested
    for _ in range(device_tests.PER_DEVICE + 2):
        assert client.post(f"/devices/{uid}/test", json={}).is_success
        sql("UPDATE device_tests SET state='failed',requested=requested-1")
    count = len(client.get("/device-tests").json()["tests"])
    assert count <= device_tests.PER_DEVICE + 1


def test_a_removed_device_keeps_its_results(tested):
    client, uid, _ = tested
    made = client.post(
        "/lab-results", json={"device": uid, "item": "console", "outcome": "works"}
    )
    assert made.is_success
    sql("DELETE FROM devices WHERE id=:i", i=uid)
    listed = client.get("/device-tests").json()
    assert listed["tests"][0]["device"] is None
    assert listed["results"][0]["name"] == "ams-core"


def test_lab_checklist(client):
    login(client)
    uid = add(client)
    say = lambda **d: client.post("/lab-results", json={"device": uid, **d})
    assert say(item="battery", outcome="works").status_code == 422
    assert say(item="console", outcome="problem").status_code == 422
    assert say(item="console", outcome="problem", note="No prompt").is_success
    (row,) = client.get("/device-tests").json()["results"]
    assert row["note"] == "No prompt" and row["platform"] == "eos"
    assert client.post(f"/lab-results/{row['id']}/remove", json={}).is_success
    assert client.post(f"/lab-results/{row['id']}/remove", json={}).status_code == 404


def test_checklist_words_match():
    """device_tests.js explains every item, check and state the server can send."""
    import re
    from pathlib import Path
    from typing import get_args

    import config_reader
    import device_tests

    script = Path("device_tests.js").read_text()

    def keys(name):
        block = re.search(rf"const {name} = \{{(.*?)\}};", script, re.DOTALL)[1]
        return set(re.findall(r"(?:^|[{,\s])(\w+):[\['‘]", block))

    assert set(device_tests.LAB) == keys("lab")
    assert set(get_args(device_tests.Name)) == keys("checks")
    assert set(get_args(device_tests.State)) == keys("states")
    assert set(config_reader.REASONS) == keys("backupWhy")


# ------------------------------------------------------------------ site connector


def test_through_a_site_connector(client, monkeypatch):
    import connector
    import connector_hub as hub

    _, identity = paired(client)
    login(client)
    uid = client.get("/inventory").json()["devices"][0]["id"]
    sql("UPDATE devices SET platform='eos' WHERE id=:i", i=uid)
    test = client.post(f"/devices/{uid}/test", json={}).json()["id"]
    # The central worker leaves it to the connector.
    assert not run_once(monkeypatch)
    # A connector from before device tests sends no slot and gets no test.
    assert not hub.exchange(identity, EMPTY).get("jobs", {}).get("test")
    answer = hub.exchange(identity, EMPTY | {"test": None})
    job = answer.get("test") or answer.get("jobs", {}).get("test")
    assert job["id"] == test and job["platform"] == "eos" and job["password"]

    monkeypatch.setenv("MANAGEMENT_CIDRS", "198.51.100.0/24")
    done = asyncio.run(connector.perform("test", job))
    assert done == {"id": test, "result": {"code": "outside"}}
    hub.exchange(identity, EMPTY | {"test": done})
    seen = client.get(f"/device-tests/{test}").json()
    assert seen["state"] == "failed" and "outside" in seen["reason"]


def test_a_connector_without_the_module(monkeypatch):
    import connector

    monkeypatch.setattr(connector, "device_capture", None)
    job = {"id": "x", "username": "a", "password": "b"}
    done = asyncio.run(connector.perform("test", job))
    assert done == {"id": "x", "result": {"code": "unsupported"}}


GOOD = {
    "code": "done",
    "status": "online",
    "model": "M",
    "release": "1",
    "seconds": 1,
    "checks": {"connect": {"state": "pass"}},
    "exchanges": [{"kind": "ssh", "command": "show version", "size": 1, "ms": 1}],
}


@pytest.mark.parametrize(
    "change",
    [
        {"code": "great"},
        {"checks": {"connect": {"state": "<b>"}}},
        {"checks": {"invented": {"state": "pass"}}},
        {"checks": {"backup": {"state": "fail", "code": "<script>"}}},
        {"exchanges": [{"kind": "telnet", "size": 1, "ms": 1}]},
        {"exchanges": GOOD["exchanges"] * 401},
        {"exchanges": [GOOD["exchanges"][0] | {"text": "x" * 7_000_000}]},
        {"model": "x" * 400},
        {"extra": 1},
        None,
    ],
)
def test_a_connector_report_is_checked(client, change):
    import db
    import device_tests

    login(client)
    uid = add(client)
    test = client.post(f"/devices/{uid}/test", json={}).json()["id"]
    sql("UPDATE device_tests SET state='running',started=:t", t=db.now())
    with db.engine.begin() as c:
        device_tests.finish(c, test, None if change is None else GOOD | change)
    seen = client.get(f"/device-tests/{test}").json()
    assert seen["reason"] == device_tests.FAILED["malformed"]
    assert not sql("SELECT * FROM device_captures")


def test_only_the_connector_that_was_asked(client):
    import db
    import device_tests

    login(client)
    uid = add(client)
    test = client.post(f"/devices/{uid}/test", json={}).json()["id"]
    sql("UPDATE device_tests SET state='running',owner='one',started=:t", t=db.now())
    for owner, state in (("two", "running"), (None, "running"), ("one", "done")):
        with db.engine.begin() as c:
            device_tests.finish(c, test, GOOD, owner=owner)
        assert client.get(f"/device-tests/{test}").json()["state"] == state


def test_a_crash_ends_the_test(client, monkeypatch):
    import device_capture

    login(client)
    uid = add(client)
    test = client.post(f"/devices/{uid}/test", json={}).json()["id"]

    async def broken(*a, **k):
        raise httpx.ConnectError("secret detail")

    monkeypatch.setattr(device_capture, "run_test", broken)
    with pytest.raises(httpx.ConnectError):
        run_once(monkeypatch)
    seen = client.get(f"/device-tests/{test}")
    assert seen.json()["state"] == "failed" and "secret detail" not in seen.text
    assert json.loads(seen.text)["report"] is None
