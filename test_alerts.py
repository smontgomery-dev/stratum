import asyncio
import json

import httpx

import alerts
import db
import offboard
from test_app import login
from test_backups import capture
from test_workflows import enroll


def test_rules(client, monkeypatch):
    monkeypatch.setattr(alerts, "DEVICE_DOWN_SECONDS", 0)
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


class Clock:
    """Runs the device rule every 15 seconds of a made-up time."""

    def __init__(self, client, monkeypatch):
        login(client)
        self.client, self.uid, self.t = client, enroll(client), db.now()
        monkeypatch.setattr(alerts, "now", lambda: self.t)
        assert client.post(
            "/alerts", json={"site": "sandbox", "kind": "device", "channels": ["email"]}
        ).is_success

    def state(self, status, *, due=10**6):
        with db.engine.begin() as c:
            db.run(
                c,
                "UPDATE devices SET latest=:v,due=:d",
                v=json.dumps({"status": status, "stamp": self.t}),
                d=self.t + due,
            )

    def run(self, seconds):
        for _ in range(seconds // 15):
            self.t += 15
            alerts.evaluate()
        return self.told()

    def told(self):
        with db.engine.connect() as c:
            return [
                (r.state, r.outcome)
                for r in db.run(
                    c, "SELECT state,outcome FROM alert_events ORDER BY stamp"
                )
            ]


def test_a_device_is_down_for_five_minutes_before_its_alert(client, monkeypatch):
    clock = Clock(client, monkeypatch)
    clock.state("online")
    clock.run(60)
    # One missed poll, and again soon after: never five minutes in a row.
    for _ in range(3):
        clock.state("error")
        clock.run(285)
        clock.state("online")
        assert clock.run(60) == []
    clock.state("error")
    assert clock.run(300) == []
    assert clock.run(15) == [("down", "queued")]
    assert clock.run(3600) == [("down", "queued")]
    clock.state("online")
    assert clock.run(15) == [("down", "queued"), ("up", "queued")]
    with db.engine.connect() as c:
        kept = json.loads(db.run(c, "SELECT snapshot FROM alert_rules").scalar())
    assert set(kept) == {"~~", clock.uid}


def test_a_device_nobody_polls_waits_too(client, monkeypatch):
    clock = Clock(client, monkeypatch)
    clock.state("online", due=0)
    assert clock.run(60 + 300) == []
    assert clock.run(30) == [("down", "queued")]


def test_the_wait_starts_again_after_stratum_was_away(client, monkeypatch):
    clock = Clock(client, monkeypatch)
    clock.state("error")
    clock.run(240)
    clock.t += 900
    assert clock.run(300) == []
    assert clock.run(15) == [("down", "queued")]
    # What was told already is not told again, and its recovery still follows.
    clock.t += 900
    assert clock.run(600) == [("down", "queued")]
    clock.state("online")
    assert clock.run(15) == [("down", "queued"), ("up", "queued")]


def test_the_wait_runs_on_in_a_maintenance_window(client, monkeypatch):
    clock = Clock(client, monkeypatch)
    quiet = {"sandbox": clock.t + 9999}
    monkeypatch.setattr(alerts.maintenance, "coverage", lambda *a: (quiet, {}))
    clock.state("error")
    assert clock.run(300) == []
    assert clock.run(15) == [("down", "muted")]
    clock.state("online")
    clock.run(15)
    clock.state("error")
    clock.run(240)
    before = clock.told()
    quiet.clear()
    assert clock.run(60) == before
    assert clock.run(15) == [*before, ("down", "queued")]


def test_a_removed_device_leaves_no_wait_behind(client, monkeypatch):
    clock = Clock(client, monkeypatch)
    clock.state("error")
    clock.run(60)
    with db.engine.begin() as c:
        assert clock.uid in db.run(c, "SELECT snapshot FROM alert_rules").scalar()
        offboard._clear_alert_state(c, "default", "sandbox", clock.uid)
        assert clock.uid not in db.run(c, "SELECT snapshot FROM alert_rules").scalar()
