"""Save running config to startup. Synthetic replies through MockTransport only."""

import asyncio
import base64
import json

import httpx
import pytest

import config_save
import db
import platforms
import poll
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
        config_save.save(platform, ADDRESS, ACCOUNT, httpx.MockTransport(reply))
    )
    return outcome, calls


@pytest.fixture(autouse=True)
def cidrs(monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")


def test_registry_matches_calls():
    sent = set(platforms.with_capability(platforms.SAVE_CONFIG))
    assert sent == set(config_save.CALLS) == set(config_save.SENT)
    assert set(config_save.HINTS) == sent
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

    (state, _), calls = run("nxos", handler)
    assert state == "saved" and [c[1] for c in calls] == ["/ins"]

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

    assert run("nxos", failing)[0] == ("failed", config_save.FAILED)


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

    assert run("eos", handler)[0][0] == "saved"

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

    state, reason = run("eos", denied)[0]
    assert state == "failed" and "privilege 15" in reason and "denied" not in reason


@pytest.mark.parametrize("platform", ["iosxe", "c9800"])
def test_iosxe_restconf(platform):
    def handler(request):
        assert request.method == "POST"
        assert request.headers["accept"] == "application/yang-data+json"
        return httpx.Response(
            200, json={"cisco-ia:output": {"result": "Save running-config successful"}}
        )

    (state, _), calls = run(platform, handler)
    assert state == "saved"
    assert calls[0][1] == "/restconf/operations/cisco-ia:save-config"
    assert run(platform, lambda r: httpx.Response(204))[0][0] == "saved"
    state, reason = run(platform, lambda r: httpx.Response(401))[0]
    assert state == "failed" and "privilege 15" in reason
    bad = run(
        platform,
        lambda r: httpx.Response(
            200, json={"cisco-ia:output": {"result": "Save running-config failed"}}
        ),
    )
    assert bad[0] == ("failed", config_save.FAILED)


def test_aoscx():
    def handler(request):
        if request.url.path.endswith(("/login", "/logout")):
            return httpx.Response(200)
        return httpx.Response(200)

    (state, _), calls = run("aoscx", handler)
    assert state == "saved"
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
    (state, reason), calls = run(
        "aoscx", lambda r: httpx.Response(403 if r.method == "PUT" else 200)
    )
    assert (
        state == "failed"
        and "read-write" in reason
        and calls[-1][1].endswith("/logout")
    )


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

    (state, _), calls = run("aoss", handler)
    assert state == "saved"
    assert [c[1] for c in calls] == [
        "/rest/v7/login-sessions",
        "/rest/v7/cli",
        "/rest/v7/login-sessions",
    ]


def test_unreachable_and_outside():
    def down(request):
        raise httpx.ConnectError("refused", request=request)

    assert run("iosxe", down)[0] == ("failed", config_save.UNREACHABLE)
    state, reason = asyncio.run(config_save.save("iosxe", "198.51.100.9", ACCOUNT))
    assert state == "failed" and "permitted" in reason
    assert asyncio.run(config_save.save("junos", ADDRESS, ACCOUNT))[0] == "not_needed"


def test_request_and_poll(client, monkeypatch):
    login(client)
    uid = enroll(client)
    url = f"/devices/{uid}/save-config"

    view = client.get(url).json()
    assert view["support"] == "send" and not view["enabled"]
    assert "config-save on" in view["blocked"]
    refused = client.post(url, json={})
    assert refused.status_code == 409 and "config-save on" in refused.json()["detail"]

    monkeypatch.setenv("STRATUM_CONFIG_SAVE", "1")
    view = client.post(url, json={}).json()
    assert view["last"]["state"] == "queued" and view["last"]["actor"] == "admin"
    assert client.post(url, json={}).status_code == 409

    sent = []

    async def fake(platform, address, account, transport=None):
        sent.append((platform, address, account))
        return "saved", "Running configuration saved to the startup configuration."

    monkeypatch.setattr(config_save, "save", fake)

    class Driver:
        transport = None

        async def collect(self, address, username, password):
            return {"status": "online", "release": "17.12", "ports": []}

    assert asyncio.run(poll.once(Driver()))
    assert sent == [("iosxe", ADDRESS, ["monitor", "fixture-secret"])]
    last = client.get(url).json()["last"]
    assert last["state"] == "saved" and last["finished"]
    with db.engine.begin() as c:
        actions = [r[0] for r in db.run(c, "SELECT action FROM audit ORDER BY stamp")]
    assert (
        "Save to startup requested" in actions and "Save to startup: saved" in actions
    )

    # A failed poll sends nothing and says so.
    client.post(url, json={})
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET due=0,until_at=0,lease=NULL WHERE id=:i", i=uid)
    d = poll.claim()
    assert d["save"]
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
        assert not config_save.due(c, uid)
    assert client.get(url).json()["last"]["state"] == "failed"


def test_platform_rules(client, monkeypatch):
    monkeypatch.setenv("STRATUM_CHANGEGUARD", "1")
    login(client)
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
