"""Read-only API v1: tokens, summary, schema contract and status webhooks."""

import asyncio
import hmac
import json
from pathlib import Path

import httpx

import db
import poll
import read_api
from test_app import device, login
from test_workflows import enroll

SCHEMA = Path("docs/api-v1.openapi.json")


def token(client, **body):
    r = client.post(
        "/settings/api-tokens",
        json={"name": "Colony", "organization": "default", **body},
    )
    assert r.is_success, r.text
    return r.json()


def get(client, path, raw, **params):
    # Drop the session cookie so only the token authenticates.
    jar = client.cookies
    client.cookies = httpx.Cookies()
    try:
        return client.get(
            path, params=params, headers={"Authorization": "Bearer " + raw}
        )
    finally:
        client.cookies = jar


def test_tokens(client):
    login(client)
    created = token(client, days=30)
    raw = created["token"]
    assert raw.startswith("stm_") and created["state"] == "active"
    assert created["expires"] - created["created"] == 30 * 86400
    # Shown once: the listing has only a hint, and the database only a hash.
    listing = client.get("/settings/api-access").json()
    assert raw not in json.dumps(listing)
    assert listing["tokens"][0]["hint"] == "…" + raw[-4:]
    with db.engine.connect() as c:
        stored = db.run(c, "SELECT hash FROM api_tokens").scalar()
    assert stored == read_api.digest(raw) and raw not in stored

    me = get(client, "/api/v1/token", raw).json()
    assert me == {
        "kind": "token",
        "name": "Colony",
        "organization": "default",
        "site": None,
        "expires": created["expires"],
    }
    assert get(client, "/api/v1/token", "stm_wrong").status_code == 401
    assert get(client, "/api/v1/token", "nonsense").status_code == 401

    # Read-only: a token never reaches a write or a console route.
    jar = client.cookies
    client.cookies = httpx.Cookies()
    auth = {"Authorization": "Bearer " + raw}
    assert client.get("/inventory", headers=auth).status_code == 401
    assert client.post("/devices", json=device, headers=auth).status_code == 401
    assert client.post("/api/v1/summary", headers=auth).status_code == 405
    assert (
        client.post("/api/v1/summary", headers=auth | {"x-stratum": ""}).status_code
        == 403
    )
    client.cookies = jar

    # Revoked and expired tokens stop working.
    client.post(f"/settings/api-tokens/{created['id']}/revoke")
    assert get(client, "/api/v1/token", raw).status_code == 401
    later = token(client, days=7)
    with db.engine.begin() as c:
        db.run(c, "UPDATE api_tokens SET expires=1 WHERE id=:i", i=later["id"])
    assert get(client, "/api/v1/token", later["token"]).status_code == 401
    states = {
        t["id"]: t["state"] for t in client.get("/settings/api-access").json()["tokens"]
    }
    assert states == {created["id"]: "revoked", later["id"]: "expired"}
    assert token(client, days=0)["expires"] is None

    with db.engine.connect() as c:
        actions = [r[0] for r in db.run(c, "SELECT action FROM audit")]
    assert "API token created" in actions and "API token revoked" in actions


def test_only_platform_admins(client):
    login(client, "viewer")
    assert client.get("/settings/api-access").status_code == 403
    assert (
        client.post(
            "/settings/api-tokens", json={"name": "x", "organization": "default"}
        ).status_code
        == 403
    )


def test_validation(client):
    login(client)
    bad = {"name": "x", "organization": "default"}
    assert (
        client.post("/settings/api-tokens", json=bad | {"days": 3}).status_code == 422
    )
    assert (
        client.post(
            "/settings/api-tokens", json=bad | {"organization": "nope"}
        ).status_code
        == 404
    )
    assert (
        client.post("/settings/api-tokens", json=bad | {"site": "nope"}).status_code
        == 404
    )
    for url in ("ftp://x.example", "https://user:pw@x.example/", "not a url"):
        r = client.post("/settings/api-webhooks", json=bad | {"url": url})
        assert r.status_code == 422, url


def test_summary(client, monkeypatch):
    login(client)
    uid = enroll(client)
    client.post(
        "/devices", json=dict(device, name="core", address="192.0.2.21", site="other")
    )
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET due=0,until_at=0 WHERE name='core'")
    d = poll.claim()
    poll.record(
        d,
        {
            "status": "online",
            "release": "10.3(4a)",
            "model": "N9K-C93180YC-FX",
            "serial": "FDO000",
            "uptime_seconds": 3600,
            "ports": [
                {"port": "Eth1/1", "state": "connected"},
                {"port": "Eth1/2", "state": "notconnect"},
                {"port": "Eth1/3", "state": "disabled"},
                {"port": "Eth1/4", "state": "err-disabled"},
            ],
        },
    )
    raw = token(client)["token"]
    body = get(client, "/api/v1/summary", raw).json()
    assert body["totals"] == {
        "devices": 2,
        "online": 2,
        "partial": 0,
        "error": 0,
        "pending": 0,
        "stale": 0,
    }
    core = next(x for x in body["devices"] if x["name"] == "core")
    assert core["ports"] == {"total": 4, "up": 1, "down": 2, "disabled": 1}
    assert core["uptime_seconds"] == 3600
    assert core["booted_at"] == core["last_poll"] - 3600
    assert core["last_ok"] == core["last_poll"] and not core["stale"]
    assert core["release"] == "10.3(4a)" and core["serial"] == "FDO000"
    assert core["access_points"] is None and core["clients"] is None
    lab = next(x for x in body["devices"] if x["id"] == uid)
    assert lab["uptime_seconds"] is None and lab["booted_at"] is None

    # A failed poll keeps the last success; an overdue poll is stale.
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET due=0,until_at=0 WHERE id=:i", i=uid)
    d = poll.claim()
    poll.record(d, {"status": "error", "reason": "Timeout"})
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET due=:t WHERE name='core'", t=db.now() - 61)
    body = get(client, "/api/v1/summary", raw).json()
    lab = next(x for x in body["devices"] if x["id"] == uid)
    assert lab["status"] == "error" and lab["reason"] == "Timeout"
    assert lab["last_ok"] < lab["last_poll"] or lab["last_ok"] == lab["last_poll"]
    assert lab["last_ok"] is not None
    assert body["totals"]["stale"] == 1 and body["totals"]["error"] == 1

    # Site filter, site-scoped tokens and device detail.
    assert [
        x["name"]
        for x in get(client, "/api/v1/summary", raw, site="other").json()["devices"]
    ] == ["core"]
    site_token = token(client, site="sandbox")["token"]
    scoped = get(client, "/api/v1/summary", site_token).json()
    assert scoped["site"] == "sandbox" and [x["id"] for x in scoped["devices"]] == [uid]
    assert get(client, "/api/v1/summary", site_token, site="other").status_code == 404
    core_id = core["id"]
    assert get(client, f"/api/v1/devices/{core_id}", site_token).status_code == 404
    detail = get(client, f"/api/v1/devices/{core_id}", raw).json()
    assert [p["port"] for p in detail["interfaces"]] == [
        "Eth1/1",
        "Eth1/2",
        "Eth1/3",
        "Eth1/4",
    ]
    sites = get(client, "/api/v1/sites", raw).json()["sites"]
    assert {s["name"]: s["totals"]["devices"] for s in sites} == {
        "other": 1,
        "sandbox": 1,
    }
    assert [
        s["name"] for s in get(client, "/api/v1/sites", site_token).json()["sites"]
    ] == ["sandbox"]

    # The console session reads the same API.
    assert client.get("/api/v1/summary").json()["totals"]["devices"] == 2


def test_controller_counts():
    row = {
        "id": "w",
        "name": "wlc",
        "site": "s",
        "platform": "c9800",
        "due": 0,
        "latest": json.dumps(
            {
                "status": "online",
                "stamp": 100,
                "joined_aps": 3,
                "clients": 42,
                "access_points": [{}, {}, {}, {}],
            }
        ),
    }
    d = read_api.describe_device(row, 100)
    assert d["role"] == "controller" and d["ports"] is None
    assert d["access_points"] == {"joined": 3, "total": 4} and d["clients"] == 42
    pending = read_api.describe_device(dict(row, latest="{}", platform="nxos"), 100)
    assert pending["status"] == "pending" and not pending["stale"]


def test_schema_contract(client):
    """docs/api-v1.openapi.json is the published contract. Regenerate it with
    python -c "import api,json;print(json.dumps(api.v1_schema(),indent=2))" only
    for additive changes; a removed or renamed field needs /api/v2."""
    login(client)
    live = client.get("/api/v1/openapi.json").json()
    assert live == json.loads(SCHEMA.read_text())
    assert set(live["paths"]) == {
        "/api/v1/summary",
        "/api/v1/sites",
        "/api/v1/devices/{uid}",
        "/api/v1/token",
    }
    assert "HTTPBearer" in live["components"]["securitySchemes"]
    # The console schema stays behind a session.
    client.post("/logout")
    assert client.get("/api/v1/openapi.json").status_code == 401


def test_access_gate_exempts_tokens(monkeypatch):
    import security

    monkeypatch.setattr(security, "access_settings", lambda: {"team": "x"})
    monkeypatch.setattr(security, "trusted", lambda _: True)

    class Req:
        def __init__(self, path, headers):
            self.url = httpx.URL("https://s" + path)
            self.headers = headers
            self.client = type("C", (), {"host": "10.0.0.1"})()

    assert security.access_required(Req("/api/v1/summary", {}))
    assert not security.access_required(
        Req("/api/v1/summary", {"authorization": "Bearer stm_x"})
    )
    assert security.access_required(
        Req("/inventory", {"authorization": "Bearer stm_x"})
    )


def test_webhooks(client):
    login(client)
    uid = enroll(client)
    r = client.post(
        "/settings/api-webhooks",
        json={
            "name": "Colony",
            "url": "https://colony.example/hooks/stratum",
            "organization": "default",
        },
    )
    assert r.is_success, r.text
    hook = r.json()
    secret = hook["secret"]
    assert secret.startswith("whsec_")
    assert secret not in json.dumps(client.get("/settings/api-access").json())

    sent = []

    def reply(request):
        sent.append(request)
        return httpx.Response(204)

    transport = httpx.MockTransport(reply)

    # First look sets the baseline and sends nothing.
    read_api.evaluate()
    assert not asyncio.run(read_api.dispatch(transport))

    def again():
        with db.engine.begin() as c:
            db.run(c, "UPDATE api_webhooks SET due=0")
        read_api.evaluate()

    # online → error
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET due=0,until_at=0 WHERE id=:i", i=uid)
    poll.record(poll.claim(), {"status": "error", "reason": "Timeout"})
    again()
    assert asyncio.run(read_api.dispatch(transport))
    request = sent[-1]
    body = json.loads(request.content)
    assert body["event"] == "device.status_changed"
    assert (body["from"], body["to"]) == ("online", "error")
    assert body["device"]["id"] == uid and body["device"]["reason"] == "Timeout"
    stamp = request.headers["x-stratum-timestamp"]
    expected = hmac.new(
        secret.encode(), stamp.encode() + b"." + request.content, "sha256"
    ).hexdigest()
    assert request.headers["x-stratum-signature"] == "sha256=" + expected
    assert request.headers["x-stratum-event"] == "device.status_changed"

    # Unchanged: nothing more. Then error → stale, and stale → online.
    again()
    assert not asyncio.run(read_api.dispatch(transport))
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET due=:t WHERE id=:i", t=db.now() - 61, i=uid)
    again()
    assert asyncio.run(read_api.dispatch(transport))
    assert json.loads(sent[-1].content)["to"] == "stale"
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET due=0,until_at=0 WHERE id=:i", i=uid)
    poll.record(poll.claim(), {"status": "online", "ports": []})
    again()
    assert asyncio.run(read_api.dispatch(transport))
    assert (
        json.loads(sent[-1].content)["from"],
        json.loads(sent[-1].content)["to"],
    ) == ("stale", "online")
    view = client.get("/settings/api-access").json()["webhooks"][0]
    assert view["delivered"] and not view["problem"]

    # A failing receiver is retried later and the problem is shown.
    client.post(f"/settings/api-webhooks/{hook['id']}/test")
    failing = httpx.MockTransport(lambda r: httpx.Response(500))
    assert asyncio.run(read_api.dispatch(failing))
    view = client.get("/settings/api-access").json()["webhooks"][0]
    assert view["problem"] == "HTTP 500"
    with db.engine.connect() as c:
        outcome, attempts = db.run(
            c,
            "SELECT outcome,attempts FROM api_webhook_events WHERE body LIKE '%webhook.test%'",
        ).one()
    assert (outcome, attempts) == ("queued", 1)
    with db.engine.begin() as c:
        db.run(c, "UPDATE api_webhook_events SET due=0 WHERE outcome='queued'")
    assert asyncio.run(read_api.dispatch(transport))
    assert json.loads(sent[-1].content)["event"] == "webhook.test"

    client.post(f"/settings/api-webhooks/{hook['id']}/delete")
    assert client.get("/settings/api-access").json()["webhooks"] == []


def test_suspended_organization_tokens_read_nothing(client):
    login(client)
    raw = token(client, days=30)["token"]
    assert get(client, "/api/v1/token", raw).is_success
    with db.engine.begin() as c:
        db.run(c, "UPDATE organizations SET status='suspended' WHERE id='default'")
    assert get(client, "/api/v1/summary", raw).status_code == 401
    with db.engine.begin() as c:
        db.run(c, "UPDATE organizations SET status='active' WHERE id='default'")
    assert get(client, "/api/v1/summary", raw).is_success
