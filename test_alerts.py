import asyncio
import json

import httpx

import alerts
import db
from test_app import login
from test_backups import capture
from test_workflows import enroll


def test_rules(client, monkeypatch):
    login(client)
    uid = enroll(client)
    for kind in ["config", "device", "port", "connector"]:
        assert client.post(
            "/alerts",
            json={
                "site": "sandbox",
                "kind": kind,
                "channels": ["webhook", "teams", "email"],
            },
        ).is_success
    alerts.evaluate()
    with db.engine.begin() as c:
        db.run(c, "UPDATE alert_rules SET due=0")
        db.run(
            c,
            "UPDATE devices SET latest=:v",
            v=json.dumps({"ports": [{"port": "Gi1", "state": "connected"}]}),
        )
    alerts.evaluate()
    with db.engine.begin() as c:
        db.run(c, "UPDATE alert_rules SET due=0")
        db.run(
            c,
            "UPDATE devices SET latest=:v",
            v=json.dumps({"ports": [{"port": "Gi1", "state": "down"}]}),
        )
    alerts.evaluate()
    capture(client, uid, "a")
    capture(client, uid, "b")
    with db.engine.begin() as c:
        db.run(c, "UPDATE alert_rules SET due=0")
        db.run(c, "UPDATE devices SET latest=:v", v=json.dumps({"status": "error"}))
    alerts.evaluate()
    alerts.evaluate()
    events = client.get("/alerts").json()["events"]
    assert len(events) == 9
    monkeypatch.setenv(
        "STRATUM_ALERT_ROUTES",
        json.dumps(
            {
                "default": {
                    "sandbox": {
                        "webhook": "https://example.invalid/h",
                        "teams": "https://example.invalid/t",
                        "email": {},
                    }
                }
            }
        ),
    )
    sent = []

    def send(req):
        sent.append(json.loads(req.content))
        return httpx.Response(200)

    monkeypatch.setattr(alerts, "mail", lambda settings, text: sent.append(text))
    for _ in events:
        assert asyncio.run(alerts.dispatch(httpx.MockTransport(send)))
    assert len(sent) == 9 and all(
        e["outcome"] == "sent" for e in client.get("/alerts").json()["events"]
    )
    login(client, "viewer")
    assert client.get("/alerts").status_code == 403
