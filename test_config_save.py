"""Save running config to startup. Synthetic replies through MockTransport only."""

import asyncio
import base64
import json

import httpx
import pytest

import config_save
import db
import drivers
import platforms
import poll
import site_jobs
from conftest import site_exchange
from test_app import login
from test_workflows import enroll

ACCOUNT = ("admin", "fixture-secret")
ADDRESS = "192.0.2.20"


def run(platform, handler):
    calls = []

    def reply(request):
        calls.append(
            (request.method, request.url.path, request.url.query, request.content)
        )
        return handler(request)

    outcome = asyncio.run(
        drivers.save_startup(platform, ADDRESS, ACCOUNT, httpx.MockTransport(reply))
    )
    return outcome, calls


@pytest.fixture(autouse=True)
def cidrs(monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")


def test_registry_matches_calls():
    sent = set(platforms.with_capability(platforms.SAVE_CONFIG))
    assert sent == set(drivers.SAVE_CALLS) == set(config_save.SENT)
    assert set(config_save.HINTS) == sent
    assert set(config_save.MESSAGES) == set(drivers.SAVE_CODES)
    for platform in platforms.REGISTRY:
        kind, _ = config_save.support(platform)
        assert kind is not None, platform
        assert (kind == "send") == (platform in sent)


def test_nxos():
    def handler(request):
        body = json.loads(request.content)["ins_api"]
        assert body["type"] == "cli_show_ascii"
        assert body["input"] == "copy running-config startup-config"
        return httpx.Response(
            200,
            json={
                "ins_api": {
                    "outputs": {"output": {"code": "200", "body": "Copy complete.\n"}}
                }
            },
        )

    code, calls = run("nxos", handler)
    assert code == "saved" and [c[1] for c in calls] == ["/ins"]

    def failing(request):
        return httpx.Response(
            200,
            json={
                "ins_api": {
                    "outputs": {
                        "output": {"code": "400", "msg": "Input CLI command error"}
                    }
                }
            },
        )

    assert run("nxos", failing)[0] == "unconfirmed"


def test_eos():
    def handler(request):
        params = json.loads(request.content)["params"]
        assert params["cmds"] == ["enable", "copy running-config startup-config"]
        return httpx.Response(
            200,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "result": [{}, {"output": "Copy completed successfully.\n"}],
            },
        )

    assert run("eos", handler)[0] == "saved"

    def denied(request):
        return httpx.Response(
            200,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "error": {
                    "code": 1002,
                    "message": "CLI command 2 of 2 'copy running-config startup-config' failed: permission to run command denied",
                },
            },
        )

    assert run("eos", denied)[0] == "refused"
    state, reason = config_save.outcome("eos", "refused")
    assert state == "failed" and "privilege 15" in reason


@pytest.mark.parametrize("platform", ["iosxe", "c9800"])
def test_iosxe_restconf(platform):
    def handler(request):
        assert request.method == "POST"
        assert request.headers["accept"] == "application/yang-data+json"
        return httpx.Response(
            200, json={"cisco-ia:output": {"result": "Save running-config successful"}}
        )

    code, calls = run(platform, handler)
    assert code == "saved"
    assert calls[0][1] == "/restconf/operations/cisco-ia:save-config"
    assert run(platform, lambda r: httpx.Response(204))[0] == "saved"
    assert run(platform, lambda r: httpx.Response(401))[0] == "refused"
    bad = run(
        platform,
        lambda r: httpx.Response(
            200, json={"cisco-ia:output": {"result": "Save running-config failed"}}
        ),
    )
    assert bad[0] == "unconfirmed"


def test_aoscx():
    def handler(request):
        if request.url.path.endswith(("/login", "/logout")):
            return httpx.Response(200)
        return httpx.Response(200)

    code, calls = run("aoscx", handler)
    assert code == "saved"
    assert [c[:3] for c in calls] == [
        ("POST", "/rest/v10.08/login", b""),
        (
            "PUT",
            "/rest/v10.08/fullconfigs/startup-config",
            b"from=/rest/v10.08/fullconfigs/running-config",
        ),
        ("POST", "/rest/v10.08/logout", b""),
    ]
    # Read-only REST (the AOS-CX default) refuses the PUT; the session still logs out.
    code, calls = run(
        "aoscx", lambda r: httpx.Response(403 if r.method == "PUT" else 200)
    )
    assert code == "refused" and calls[-1][1].endswith("/logout")
    assert "read-write" in config_save.outcome("aoscx", code)[1]


def test_aoss():
    def handler(request):
        if request.url.path.endswith("/login-sessions"):
            if request.method == "POST":
                return httpx.Response(
                    201, json={"cookie": "sessionId=fixture0123456789"}
                )
            return httpx.Response(204)
        assert json.loads(request.content) == {"cmd": "write memory"}
        return httpx.Response(
            200,
            json={
                "status": "CCS_SUCCESS",
                "result_base64_encoded": base64.b64encode(b"").decode(),
            },
        )

    code, calls = run("aoss", handler)
    assert code == "saved"
    assert [c[1] for c in calls] == [
        "/rest/v7/login-sessions",
        "/rest/v7/cli",
        "/rest/v7/login-sessions",
    ]


def test_unreachable_and_outside():
    def down(request):
        raise httpx.ConnectError("refused", request=request)

    assert run("iosxe", down)[0] == "unreachable"
    assert (
        asyncio.run(drivers.save_startup("iosxe", "198.51.100.9", ACCOUNT)) == "outside"
    )
    assert config_save.outcome("iosxe", None) == ("failed", config_save.OLD_CONNECTOR)
    assert config_save.outcome("iosxe", "<script>")[0] == "failed"
    assert asyncio.run(drivers.save_startup("junos", ADDRESS, ACCOUNT)) == "not_needed"


def turn_on(client, enabled=True):
    r = client.post("/settings/device-writes", json={"enabled": enabled})
    assert r.is_success, r.text
    return r.json()


def test_setting(client):
    login(client)
    assert client.get("/settings/device-writes").json()["enabled"] is False
    view = turn_on(client)
    assert view["enabled"] and view["actor"] == "admin" and not view["forced"]
    assert turn_on(client, False)["enabled"] is False
    login(client, "viewer")
    assert (
        client.post("/settings/device-writes", json={"enabled": True}).status_code
        == 403
    )


def test_request_and_poll(client, monkeypatch):
    login(client)
    uid = enroll(client)
    url = f"/devices/{uid}/save-config"

    view = client.get(url).json()
    assert view["support"] == "send" and not view["enabled"]
    assert "Settings › Device writes" in view["blocked"]
    refused = client.post(url, json={})
    assert refused.status_code == 409 and "Device writes" in refused.json()["detail"]

    turn_on(client)
    view = client.post(url, json={}).json()
    assert view["last"]["state"] == "queued" and view["last"]["actor"] == "admin"
    assert client.post(url, json={}).status_code == 409

    sent = []

    async def fake(platform, address, account, transport=None):
        sent.append((platform, address, account))
        return "saved"

    monkeypatch.setattr(poll, "save_startup", fake)

    class Driver:
        transport = None

        async def collect(self, address, username, password):
            return {"status": "online", "release": "17.12", "ports": []}

    assert asyncio.run(poll.once(Driver()))
    assert sent == [("iosxe", ADDRESS, ["monitor", "fixture-secret"])]
    last = client.get(url).json()["last"]
    assert (
        last["state"] == "saved"
        and last["finished"]
        and last["reason"] == config_save.SAVED
    )
    with db.engine.begin() as c:
        actions = [r[0] for r in db.run(c, "SELECT action FROM audit ORDER BY stamp")]
    assert (
        "Save to startup requested" in actions and "Save to startup: saved" in actions
    )
    assert "Save to startup turned on" in actions

    # A failed poll sends nothing and says so.
    client.post(url, json={})
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET due=0,until_at=0,lease=NULL WHERE id=:i", i=uid)
    d = poll.claim()
    assert d["save"]
    assert client.get(url).json()["last"]["state"] == "sending"
    poll.record(d, {"status": "error", "reason": "Timeout"})
    last = client.get(url).json()["last"]
    assert last["state"] == "failed" and last["reason"] == config_save.UNREACHABLE

    # A request no poll picks up expires instead of running much later.
    client.post(url, json={})
    with db.engine.begin() as c:
        db.run(
            c,
            "UPDATE config_saves SET requested=requested-:e WHERE device=:i",
            e=config_save.EXPIRY + 1,
            i=uid,
        )
        assert not config_save.claim(c, uid)
    assert client.get(url).json()["last"]["reason"] == config_save.EXPIRED


def test_connector_site(client):
    import connectors
    from test_connectors import EMPTY, prepare

    pairing = prepare(client)
    identity = connectors.authenticate("cert1", pairing["code"])
    with db.engine.begin() as c:
        uid = db.run(c, "SELECT id FROM devices WHERE address=:a", a=ADDRESS).scalar()
        db.run(c, "UPDATE devices SET platform='iosxe' WHERE id=:i", i=uid)
    turn_on(client)
    url = f"/devices/{uid}/save-config"
    assert client.post(url, json={}).json()["last"]["state"] == "queued"

    job = site_exchange(identity, EMPTY)["poll"]
    assert job["save"] is True and job["address"] == ADDRESS
    # The hub accepts only the outcome code and writes its own sentence.
    report = {
        "poll": {"id": job["id"], "result": {"status": "online", "_save": "refused"}},
        "check": None,
    }
    site_exchange(identity, report)
    last = client.get(url).json()["last"]
    assert last["state"] == "failed" and "privilege 15" in last["reason"]

    # An older connector ignores the flag and sends no outcome.
    assert client.post(url, json={}).is_success
    with db.engine.begin() as c:
        db.run(
            c,
            "UPDATE devices SET due=0,until_at=0,lease=NULL,remote_owner=NULL WHERE id=:i",
            i=uid,
        )
    job = site_exchange(identity, EMPTY)["poll"]
    assert job["save"] is True
    site_exchange(
        identity,
        {"poll": {"id": job["id"], "result": {"status": "online"}}, "check": None},
    )
    assert client.get(url).json()["last"]["reason"] == config_save.OLD_CONNECTOR

    # A save queued after the job left waits for the next poll.
    with db.engine.begin() as c:
        db.run(
            c,
            "UPDATE devices SET due=0,until_at=0,lease=NULL,remote_owner=NULL WHERE id=:i",
            i=uid,
        )
    job = site_exchange(identity, EMPTY)["poll"]
    assert job["save"] is False
    assert client.post(url, json={}).is_success
    site_exchange(
        identity,
        {
            "poll": {"id": job["id"], "result": {"status": "online", "_save": "saved"}},
            "check": None,
        },
    )
    assert client.get(url).json()["last"]["state"] == "queued"


def test_connector_executes_save(monkeypatch):

    async def observe(*args, **kwargs):
        return {"status": "online"}

    calls = []

    async def save(platform, address, account):
        calls.append((platform, address, account))
        return "saved"

    monkeypatch.setattr(site_jobs, "observe", observe)
    monkeypatch.setattr(site_jobs, "save_startup", save)
    job = {
        "platform": "nxos",
        "address": ADDRESS,
        "username": "u",
        "password": "p",
        "routing": False,
        "backup": False,
    }
    assert "_save" not in asyncio.run(site_jobs.execute("poll", job))
    result = asyncio.run(site_jobs.execute("poll", dict(job, save=True)))
    assert result["_save"] == "saved" and calls == [("nxos", ADDRESS, ["u", "p"])]


def test_platform_rules(client, monkeypatch):
    monkeypatch.setenv("STRATUM_CHANGEGUARD", "1")
    login(client)
    assert client.get("/settings/device-writes").json()["forced"] is True
    junos = enroll(client, platform="junos", name="mx", address="192.0.2.30")
    os10 = enroll(client, platform="os10", name="dell", address="192.0.2.31")
    view = client.get(f"/devices/{junos}/save-config").json()
    assert view["support"] == "not_needed"
    r = client.post(f"/devices/{junos}/save-config", json={})
    assert r.status_code == 409 and "Junos" in r.json()["detail"]
    view = client.get(f"/devices/{os10}/save-config").json()
    assert view["support"] == "manual" and view["detail"] == "write memory"
    assert client.post(f"/devices/{os10}/save-config", json={}).status_code == 409
    assert client.get("/devices/missing/save-config").status_code == 404
