"""Recommendations rules engine. Synthetic samples and isolated databases only."""

import datetime
import json
import secrets
from pathlib import Path

import pytest

import lifecycle
import recommendations
from test_app import device, login
from test_issues import Clock, poll_with, sample


@pytest.fixture
def switch(client):
    login(client)
    return client.post("/devices", json=dict(device, platform="iosxe")).json()["id"]


def rules(data):
    return {(x["rule"], x["subject"]): x for x in data["findings"]}


def test_lifecycle_states():
    day = datetime.date(2026, 12, 16)
    assert lifecycle.status("nxos", "9.3(8)", day)["state"] == "security_ended"
    assert lifecycle.status("nxos", "7.0(3)I7(9)", day)["state"] == "older"
    assert lifecycle.status("nxos", "10.3(4)", day) is None
    assert lifecycle.status("iosxe", "17.9.4a", day)["state"] == "security_ended"
    assert lifecycle.status("iosxe", "17.12.4", day)["state"] == "maintenance_ended"
    assert lifecycle.status("junos", "23.4R2-S3", day)["state"] == "supported"
    assert lifecycle.status("junos", "22.4R3", day)["state"] == "security_ended"
    assert lifecycle.status("eos", "4.30.2F", day)["state"] == "security_ended"
    assert lifecycle.status("eos", "4.32.1F", day) is None
    assert (
        lifecycle.status("iosxe", "17.12.4", datetime.date(2026, 1, 1))["state"]
        == "supported"
    )
    assert (
        lifecycle.status("iosxe", "17.12.4", datetime.date(2027, 6, 1))["state"]
        == "maintenance_ended"
    )
    assert lifecycle.status("os10", "10.5.6.2", day) is None
    assert lifecycle.status("iosxe", None, day) is None
    for row in lifecycle.TRAINS:
        assert row[5].startswith("https://")
        assert row[2] <= row[3] <= row[4]


def test_speed_parsing():
    assert recommendations.speed_bps("10G") == 10e9
    assert recommendations.speed_bps("100M") == 100e6
    assert recommendations.speed_bps("2.5G") == 2.5e9
    assert recommendations.speed_bps(1000) == 1e9
    assert recommendations.speed_bps(None) is None
    assert recommendations.speed_bps("auto") is None


def test_criteria_documented(client):
    login(client, "viewer")
    data = client.get("/recommendations/criteria").json()
    names = {r["rule"] for r in data["rules"]}
    assert names == set(recommendations.RULES)
    doc = Path("docs/recommendations.md").read_text()
    for name in names:
        assert f"`{name}`" in doc, name
    assert all(r["category"] in data["categories"] for r in data["rules"])


def test_findings_from_poll_issues_and_syslog(client, switch, monkeypatch):
    import db

    clock = Clock(monkeypatch)
    monkeypatch.setattr(recommendations, "now", lambda: clock.t)
    poll_with(switch, sample(release="17.9.4"))
    # One flap episode that is active now, one port error-disabled.
    for state in ("notconnect", "connected", "notconnect", "connected"):
        clock.t += 60
        poll_with(switch, sample({"Gi1/0/1": state}, release="17.9.4"))
    clock.t += 60
    poll_with(switch, sample({"Gi1/0/2": "err-disabled"}, release="17.9.4"))
    with db.engine.begin() as c:
        for kind, n in (("auth_failure", 25), ("config_change", 1)):
            for i in range(n):
                db.run(
                    c,
                    """INSERT INTO syslog_messages(id,tenant,site,device,stamp,source,severity,kind,message,transport,via)
                    VALUES(:id,'default','sandbox',:d,:t,'192.0.2.20',:sev,:k,'x','udp','test')""",
                    id=secrets.token_hex(8),
                    d=switch,
                    t=clock.t - i,
                    sev=4,
                    k=kind,
                )
    data = client.get("/recommendations").json()
    found = rules(data)
    up = found[("single_uplink", "Te1/1/1")]
    assert up["severity"] == "high" and up["device_name"] == "lab"
    assert {"label": "Neighbor", "value": "core-1"} in up["evidence"]
    assert found[("port_flapping", "Gi1/0/1")]["severity"] == "high"
    assert ("err_disabled", "") in found
    life = found[("lifecycle_security_ended", "")]
    assert any(
        e["label"] == "Source" and e["value"].startswith("https://www.cisco.com")
        for e in life["evidence"]
    )
    assert found[("auth_failures", "")]["severity"] == "high"
    assert ("unplanned_changes", "") in found
    assert ("no_backup", "") in found
    assert ("no_alerts", "") in found
    # Ordered most severe first, and the score counts every finding.
    order = [recommendations.SEVERITIES.index(x["severity"]) for x in data["findings"]]
    assert order == sorted(order)
    lost = sum(recommendations.WEIGHT[x["severity"]] for x in data["findings"])
    assert data["overall"]["score"] == max(0, 100 - lost)
    assert data["sites"]["sandbox"]["devices"] == 1
    # Same input, same findings and ids.
    again = client.get("/recommendations").json()
    assert [x["id"] for x in again["findings"]] == [x["id"] for x in data["findings"]]
    # Nothing raw leaks: no syslog text, no credentials.
    assert "fixture-secret" not in str(data)


def test_unreachable_and_redundant_uplinks(client, switch, monkeypatch):
    clock = Clock(monkeypatch)
    monkeypatch.setattr(recommendations, "now", lambda: clock.t)
    ports = [
        {
            "port": "Te1/1/1",
            "state": "connected",
            "speed": "10G",
            "vlan": "trunk",
            "description": None,
            "rx_bps": 9.5e9,
            "tx_bps": 1e9,
        },
        {
            "port": "Te1/1/2",
            "state": "connected",
            "speed": "10G",
            "vlan": "trunk",
            "description": None,
        },
    ]
    neighbors = [
        {
            "port": "Te1/1/1",
            "remote_name": "core-1",
            "capabilities": ["bridge", "router"],
        },
        {
            "port": "Te1/1/2",
            "remote_name": "core-1",
            "capabilities": ["bridge", "router"],
        },
    ]
    poll_with(switch, sample(ports=ports, neighbors=neighbors, release="17.15.1"))
    found = rules(client.get("/recommendations").json())
    assert ("single_uplink", "Te1/1/1") not in found
    assert ("single_upstream", "") in found
    hot = found[("uplink_utilization", "Te1/1/1")]
    assert hot["severity"] == "high"
    assert ("lifecycle_security_ended", "") not in found
    poll_with(switch, {"status": "error", "reason": "Timeout"})
    found = rules(client.get("/recommendations").json())
    assert found[("device_unreachable", "")]["severity"] == "critical"
    assert ("single_upstream", "") not in found


def test_scope_and_site_filter(client, switch, monkeypatch):
    poll_with(switch, sample(release="17.9.4"))
    assert client.get("/recommendations", params={"site": "nowhere"}).status_code == 404
    data = client.get("/recommendations", params={"site": "sandbox"}).json()
    assert data["findings"] and all(
        x["site"] in ("sandbox", "") for x in data["findings"]
    )
    client.post("/logout")
    login(client, "viewer")
    viewer = rules(client.get("/recommendations").json())
    # Admin-only rules (backups, alerts, compliance) are not evaluated for viewers.
    assert ("no_backup", "") not in viewer and ("no_alerts", "") not in viewer
    assert ("single_uplink", "Te1/1/1") in viewer


# ---------------------------------------------------------------- AI review


class FakeAI:
    """An OpenAI-compatible chat server (Open WebUI or Ollama) behind MockTransport."""

    def __init__(
        self, answer="## Summary\nHealthy.\n\n## Priorities\n1. Add a second uplink."
    ):
        self.requests = []
        self.answer = answer
        self.status = 200

    def __call__(self, request):
        import httpx

        self.requests.append(request)
        if request.headers.get("authorization") != "Bearer test-ai-key":
            return httpx.Response(401)
        if request.url.path.endswith("/models"):
            return httpx.Response(
                200, json={"data": [{"id": "llama3.1:70b"}, {"id": "qwen2.5:32b"}]}
            )
        if self.status != 200:
            return httpx.Response(self.status)
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": "<think>internal</think>" + self.answer,
                        }
                    }
                ]
            },
        )


@pytest.fixture
def ai(monkeypatch):
    import httpx

    import ai_review

    fake = FakeAI()
    monkeypatch.setattr(ai_review, "TRANSPORT", httpx.MockTransport(fake))
    return fake


CONNECTION = {
    "url": "http://10.20.0.5:3000/",
    "api": "openwebui",
    "model": "llama3.1:70b",
    "api_key": "test-ai-key",
}


def test_malformed_model_list(client, switch, monkeypatch):
    import httpx

    import ai_review

    transport = httpx.MockTransport(
        lambda request: httpx.Response(200, json={"data": "invalid"})
    )
    monkeypatch.setattr(ai_review, "TRANSPORT", transport)
    assert client.post("/recommendations/ai/connection", json=CONNECTION).is_success
    result = client.post("/recommendations/ai/connection/test").json()
    assert result["ok"] is False and "model list" in result["detail"]


def test_ai_connection_rules(client, switch, ai):
    assert client.get("/recommendations/ai").json()["connection"] is None
    for url, ok in (
        ("http://10.20.0.5:3000", True),
        ("http://127.0.0.1:11434", False),  # loopback: the hub itself
        ("http://169.254.169.254", False),  # cloud metadata
        ("http://10.20.0.5:3000", True),
        ("http://1.1.1.1:3000", False),  # plain http outside private networks
        ("https://1.1.1.1", True),
        ("ftp://10.0.0.1", False),
        ("https://user:pw@10.0.0.1", False),
        ("https://10.0.0.1/?q=1", False),
    ):
        r = client.post(
            "/recommendations/ai/connection", json=dict(CONNECTION, url=url)
        )
        assert r.is_success == ok, url
    assert (
        client.post(
            "/recommendations/ai/connection", json=dict(CONNECTION, ca="not a cert")
        ).status_code
        == 422
    )
    assert client.post("/recommendations/ai/connection", json=CONNECTION).is_success
    view = client.get("/recommendations/ai").json()
    assert view["connection"]["url"] == "http://10.20.0.5:3000"
    assert view["connection"]["has_key"] and "test-ai-key" not in str(view)
    assert view["sites"] == [
        {
            "site": "sandbox",
            "enabled": False,
            "schedule": "off",
            "hour": 6,
            "weekday": 0,
            "configs": False,
            "due": None,
        }
    ]
    # Saving again without a key keeps the stored key.
    assert client.post(
        "/recommendations/ai/connection", json=dict(CONNECTION, api_key=None)
    ).is_success
    tested = client.post("/recommendations/ai/connection/test").json()
    assert tested == {
        "ok": True,
        "models": ["llama3.1:70b", "qwen2.5:32b"],
        "model_found": True,
    }
    assert ai.requests[-1].url.path == "/api/models"
    # Off for every site by default.
    assert (
        client.post("/recommendations/ai/reviews", json={"site": "sandbox"}).status_code
        == 409
    )
    # The key is encrypted at rest.
    import db

    with db.engine.connect() as c:
        stored = db.run(c, "SELECT secret FROM ai_connections").scalar()
    assert "test-ai-key" not in stored
    audit = client.get("/audit").text
    assert "AI connection" in audit


def test_ai_review_on_demand(client, switch, ai, monkeypatch):
    import ai_review

    poll_with(switch, sample(release="17.9.4"))
    client.post("/recommendations/ai/connection", json=CONNECTION)
    assert client.post(
        "/recommendations/ai/sites", json={"site": "sandbox", "enabled": True}
    ).is_success
    # Run in the request for the test.
    real = ai_review.threading.Thread

    def thread(target, args=(), **options):
        # The server's own pool also starts threads, always with a name.
        if "name" in options:
            return real(target=target, args=args, **options)
        return type("T", (), {"start": lambda self: target(*args)})()

    monkeypatch.setattr(ai_review.threading, "Thread", thread)
    uid = client.post("/recommendations/ai/reviews", json={"site": "sandbox"}).json()[
        "id"
    ]
    sent = ai.requests[-1]
    assert sent.url.path == "/api/chat/completions"
    body = sent.read().decode()
    assert "fixture-secret" not in body and "test-ai-key" not in body
    request = json.loads(body)
    assert request["model"] == "llama3.1:70b" and request["stream"] is False
    data = request["messages"][1]["content"]
    assert "single_uplink" in data and '"name": "lab"' in data and "192.0.2.20" in data
    assert "configurations_sanitized" not in data  # off unless the site allows it
    report = client.get(f"/recommendations/ai/reviews/{uid}").json()
    assert (
        report["state"] == "done"
        and report["origin"] == "manual"
        and report["actor"] == "admin"
    )
    assert (
        report["advice"].startswith("## Summary") and "internal" not in report["advice"]
    )
    listed = client.get(
        "/recommendations/ai/reviews", params={"site": "sandbox"}
    ).json()["reports"]
    assert [r["id"] for r in listed] == [uid] and "advice" not in listed[0]
    # Failures are stored, not raised.
    ai.status = 500
    uid = client.post("/recommendations/ai/reviews", json={"site": "sandbox"}).json()[
        "id"
    ]
    failed = client.get(f"/recommendations/ai/reviews/{uid}").json()
    assert failed["state"] == "failed" and "HTTP 500" in failed["error"]
    # Viewers cannot read or run reviews.
    client.post("/logout")
    login(client, "viewer")
    assert client.get(f"/recommendations/ai/reviews/{uid}").status_code == 403
    assert (
        client.post("/recommendations/ai/reviews", json={"site": "sandbox"}).status_code
        == 403
    )
    assert (
        client.get(
            "/recommendations/ai/preview", params={"site": "sandbox"}
        ).status_code
        == 403
    )


def test_ai_configs_masked_and_preview(client, switch, ai):
    import ai_review
    import db

    poll_with(switch, sample())
    config = """hostname lab
interface Gi1/0/1
 description Reception
set system root-authentication encrypted-password $6$abc$defghijkl
ip ospf message-digest-key 1 md5 7 0822455D0A16
set snmp v3 usm local-engine user x authentication-sha256 $9$abcdefg
crypto blob AAAAB3NzaC1yc2EAAAADAQABAAABAQC7xYz0123456789abcdefghijkl=="""
    with db.engine.begin() as c:
        vid = secrets.token_hex(8)
        db.run(
            c,
            "INSERT INTO config_versions(id,device,stamp,digest,encrypted) VALUES(:i,:d,1,'x',:e)",
            i=vid,
            d=switch,
            e=db.vault().encrypt(config.encode()).decode(),
        )
        db.run(c, "INSERT INTO version_sites VALUES(:v,'default','sandbox',1)", v=vid)
    client.post("/recommendations/ai/connection", json=CONNECTION)
    client.post(
        "/recommendations/ai/sites",
        json={"site": "sandbox", "enabled": True, "configs": True},
    )
    preview = client.get(
        "/recommendations/ai/preview", params={"site": "sandbox"}
    ).json()
    text = preview["data"]["configurations_sanitized"]["lab"]
    assert "hostname lab" in text and "description Reception" in text
    for secret in ("$6$abc", "0822455D0A16", "$9$abc", "AAAAB3NzaC1yc2E"):
        assert secret not in text, secret
    assert preview["system"] == ai_review.SYSTEM_PROMPT


def test_ai_schedule(client, switch, ai, monkeypatch):
    import ai_review
    import db

    assert ai_review.next_due("off", 6, 0, 0) is None
    # 2027-01-01 is a Friday (weekday 4).
    start = int(datetime.datetime(2027, 1, 1, 7, tzinfo=datetime.UTC).timestamp())
    assert ai_review.next_due("daily", 6, 0, start) == start + 23 * 3600
    assert ai_review.next_due("daily", 9, 0, start) == start + 2 * 3600
    assert ai_review.next_due("weekly", 6, 0, start) == int(
        datetime.datetime(2027, 1, 4, 6, tzinfo=datetime.UTC).timestamp()
    )
    poll_with(switch, sample())
    client.post("/recommendations/ai/connection", json=CONNECTION)
    due = client.post(
        "/recommendations/ai/sites",
        json={"site": "sandbox", "enabled": True, "schedule": "daily", "hour": 3},
    ).json()["due"]
    assert ai_review.run_due() == 0
    monkeypatch.setattr(ai_review, "now", lambda: due + 5)
    assert ai_review.run_due() == 1
    assert ai_review.run_due() == 0
    with db.engine.connect() as c:
        row = db.run(c, "SELECT origin,state,actor FROM ai_reports").one()
        assert tuple(row) == ("schedule", "done", None)
        assert db.run(c, "SELECT due FROM ai_sites").scalar() == due + 86400
    # Turning the site off stops the schedule; removing the connection turns sites off.
    client.post(
        "/recommendations/ai/sites",
        json={"site": "sandbox", "enabled": False, "schedule": "daily"},
    )
    with db.engine.connect() as c:
        assert db.run(c, "SELECT due FROM ai_sites").scalar() is None
    client.post("/recommendations/ai/sites", json={"site": "sandbox", "enabled": True})
    assert client.post("/recommendations/ai/connection/remove").is_success
    assert client.get("/recommendations/ai").json()["sites"][0]["enabled"] is False
