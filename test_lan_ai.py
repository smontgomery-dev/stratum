"""Platform settings, approval boundaries and simulated LAN reports."""

import json

import httpx
import pytest

import ai_review
import db
import lan_ai
from test_app import device, login

CONFIG = "/settings/local-ai"
AI = "/recommendations/ai"
SITE = "sandbox"
SERVER = {
    "api": "ollama",
    "url": "http://10.1.2.3:11434",
    "model": "test:8b",
    "api_key": "only-a-fixture",
}


@pytest.fixture
def hub(client, monkeypatch):
    seen = []

    def fake(request):
        seen.append(request)
        if request.method == "GET":
            return httpx.Response(200, json={"models": [{"name": "test:8b"}]})
        return httpx.Response(200, json={"message": {"content": "Test recommendation"}})

    monkeypatch.setattr(lan_ai, "TRANSPORT", httpx.MockTransport(fake))
    login(client)
    assert client.post("/devices", json=device).is_success
    return seen


def save(client, **changes):
    response = client.post(CONFIG + "/save", json=dict(SERVER, **changes))
    assert response.is_success, response.status_code
    assert "only-a-fixture" not in response.text
    return response.json()["connection"]["revision"]


def allow(client, revision, **changes):
    return client.post(
        AI + "/sites",
        json=dict({"site": SITE, "enabled": True, "revision": revision}, **changes),
    )


def admin(site=""):
    return {
        "tenant": "default",
        "scope": site,
        "platform_admin": False,
        "role": "admin",
        "name": "fixture",
    }


def test_server_role_and_preflight(client, hub):
    assert client.get(CONFIG).json()["connection"] is None
    r = client.post(CONFIG + "/discover", json=dict(SERVER, model=""))
    assert r.json()["models"] == ["test:8b"]
    assert client.post(CONFIG + "/test", json=SERVER).json()["ok"]
    assert hub[0].url.path == "/api/tags" and hub[1].url.path == "/api/chat"
    assert SITE.encode() not in hub[1].content
    assert client.get(CONFIG).json()["connection"] is None
    rev = save(client)
    assert client.get(CONFIG).json()["connection"]["has_key"]
    assert "only-a-fixture" not in client.get("/audit").text
    with db.engine.connect() as c:
        assert "only-a-fixture" not in lan_ai.current(c)["secret"]
    # An organization administrator can authorize sites but cannot redirect inference.
    with pytest.raises(lan_ai.HTTPException) as denied:
        lan_ai.settings(admin())
    assert denied.value.status_code == 403
    scoped = ai_review.view(admin(SITE))
    assert not scoped["can_connect"] and SERVER["url"] not in str(scoped)
    assert (
        client.post(AI + "/connection", json=dict(SERVER, api="openai")).status_code
        == 409
    )
    assert client.post(AI + "/connection/test").status_code == 409
    assert client.post(AI + "/connection/remove").status_code == 409
    assert not scoped["sites"][0]["enabled"]
    assert client.post(AI + "/reviews", json={"site": SITE}).status_code == 409
    assert allow(client, None).status_code == 409
    assert allow(client, rev).is_success
    login(client, "viewer")
    assert client.get(CONFIG).status_code == 403
    for operation in ("save", "test", "discover"):
        assert client.post(CONFIG + "/" + operation, json=SERVER).status_code == 403
    assert (
        client.post(
            CONFIG + "/pause", json={"revision": rev, "paused": True}
        ).status_code
        == 403
    )
    assert client.post(CONFIG + "/remove", json={"revision": rev}).status_code == 403
    assert allow(client, rev).status_code == 403
    assert client.get(AI + "/preview", params={"site": SITE}).status_code == 403
    assert len(hub) == 2


def test_scope_and_tasks(client, hub):
    assert client.post(
        "/devices",
        json=dict(device, name="other-site-name", address="192.0.2.98", site="west"),
    ).is_success
    rev = save(client)
    assert allow(client, rev, configs=True).is_success
    with pytest.raises(lan_ai.HTTPException) as wrong:
        ai_review.save_site(
            admin("west"), ai_review.SiteSettings(site=SITE, enabled=True, revision=rev)
        )
    assert wrong.value.status_code == 404
    assert (
        client.post(AI + "/reviews", json={"site": SITE, "task": "shell"}).status_code
        == 422
    )
    for task in ("review", "incident", "capacity"):
        preview = client.get(
            AI + "/preview", params={"task": task, "site": SITE}
        ).json()
        uid = ai_review.start(
            admin(SITE), ai_review.Run(site=SITE, task=task), background=False
        )["id"]
        report = client.get(AI + "/reviews/" + uid).json()
        assert report["state"] == "done" and report["task"] == task
        assert report["advice"] == "Test recommendation"
        assert report["sent_bytes"] == len(hub[-1].content)
        assert hub[-1].headers["authorization"] == "Bearer only-a-fixture"
        body = json.loads(hub[-1].content)
        assert body["messages"][0]["content"] == preview["system"]
        data = json.loads(body["messages"][1]["content"].split("\n")[-2])
        assert report["findings"] == len(data.get("findings", []))
        assert data["site"] == SITE
        assert "other-site-name" not in str(data) and device["password"] not in str(
            data
        )
        assert ("configurations_sanitized" in data) == (task == "review")
        assert ("issues_7_days" in data) == (task != "capacity")
        assert ("ports" in data["devices"][0]) == (task != "incident")
        with db.engine.connect() as c:
            assert (
                "Test recommendation"
                not in db.run(
                    c, "SELECT advice FROM ai_reports WHERE id=:i", i=uid
                ).scalar()
            )
        for other in (admin("west"), dict(admin(), tenant="another")):
            with pytest.raises(lan_ai.HTTPException) as e:
                ai_review.report(other, uid)
            assert e.value.status_code == 404
    assert len(hub) == 3


def test_destination_and_credential_changes(client, hub):
    rev = save(client)
    assert allow(client, rev, schedule="daily", configs=True).is_success
    draft = dict(SERVER, api_key=None, revision=rev)
    assert client.post(CONFIG + "/test", json=draft).is_success
    assert "authorization" in hub[-1].headers
    other = dict(draft, url="http://10.1.2.4:11434")
    assert client.post(CONFIG + "/test", json=other).is_success
    assert "authorization" not in hub[-1].headers
    assert client.post(CONFIG + "/save", json=other).is_success
    assert not client.get(CONFIG).json()["connection"]["has_key"]
    site = client.get(AI).json()["sites"][0]
    assert not site["enabled"] and not site["configs"] and site["due"] is None
    assert allow(client, rev).status_code == 409
    assert client.post(CONFIG + "/save", json=draft).status_code == 409
    assert client.post(CONFIG + "/discover", json=draft).status_code == 409
    assert len(hub) == 2


def test_scheduled_pause_disconnection_and_legacy(client, hub, monkeypatch):
    assert client.post(AI + "/connection", json=dict(SERVER, api="openai")).is_success
    assert client.post(AI + "/sites", json={"site": SITE, "enabled": True}).is_success
    assert client.get(CONFIG).json()["legacy_sites"] == 1
    rev = save(client)
    assert not client.get(AI).json()["sites"][0]["enabled"]
    due = allow(client, rev, schedule="daily").json()["due"]
    monkeypatch.setattr(ai_review, "now", lambda: due + 1)
    pause = client.post(
        CONFIG + "/pause", json={"revision": rev, "paused": True}
    ).json()
    assert not pause["connection"]["enabled"]
    assert ai_review.run_due() == 0
    assert client.post(AI + "/reviews", json={"site": SITE}).status_code == 409
    assert not hub
    resumed = client.post(
        CONFIG + "/pause",
        json={"revision": pause["connection"]["revision"], "paused": False},
    ).json()
    assert ai_review.run_due() == 1 and ai_review.run_due() == 0
    assert len(hub) == 1 and hub[0].url.path == "/api/chat"
    assert client.get(AI + "/reviews").json()["reports"][0]["state"] == "done"
    assert client.post(
        CONFIG + "/remove", json={"revision": resumed["connection"]["revision"]}
    ).is_success
    assert client.get(CONFIG).json()["connection"] is None
    assert not client.get(AI).json()["connection"]
    assert not client.get(AI).json()["sites"][0]["enabled"]
    assert allow(client, None).status_code == 409
    assert len(hub) == 1


def test_legacy_destination_change_drops_key(client, hub):
    route = AI + "/connection"
    assert client.post(route, json=dict(SERVER, api="openai")).is_success
    changed = dict(SERVER, api="openai", url="http://10.1.2.4", api_key=None)
    assert client.post(route, json=changed).is_success
    assert not client.get(AI).json()["connection"]["has_key"]
    assert not hub


def test_paused_site_can_revoke_consent(client, hub):
    rev = save(client)
    assert allow(client, rev, configs=True, schedule="weekly").is_success
    pause = client.post(
        CONFIG + "/pause", json={"revision": rev, "paused": True}
    ).json()["connection"]["revision"]
    assert allow(client, pause, enabled=False).is_success
    assert allow(client, pause).status_code == 409
    assert client.post(
        CONFIG + "/pause", json={"revision": pause, "paused": False}
    ).is_success
    assert client.post(AI + "/reviews", json={"site": SITE}).status_code == 409
    assert not hub


def test_queued_report_cannot_follow_a_new_server(client, hub):
    rev = save(client)
    assert allow(client, rev).is_success
    with db.engine.begin() as c:
        uid = ai_review._create(
            c, "default", SITE, "manual", "admin", SERVER["model"], revision=rev
        )
    save(client, revision=rev, url="http://10.0.0.30")
    ai_review.execute(uid)
    assert client.get(AI + "/reviews/" + uid).json()["state"] == "failed"
    assert not hub


def test_reject_cloud_and_unavailable_provider(client, hub, monkeypatch):
    for change in (
        {"url": "https://1.1.1.1"},
        {"model": "test:cloud"},
        {"model": "test-cloud"},
        {"ca": "PRIVATE KEY"},
    ):
        assert (
            client.post(CONFIG + "/save", json=dict(SERVER, **change)).status_code
            == 422
        )
    assert not hub

    def busy(request):
        return httpx.Response(429, text="sensitive raw error")

    monkeypatch.setattr(lan_ai, "TRANSPORT", httpx.MockTransport(busy))
    rev = save(client)
    assert allow(client, rev).is_success
    uid = ai_review.start(admin(SITE), ai_review.Run(site=SITE), background=False)["id"]
    r = client.get(AI + "/reviews/" + uid).json()
    assert r["state"] == "failed" and "busy" in r["error"] and "sensitive" not in str(r)
    assert client.get("/inventory").is_success
