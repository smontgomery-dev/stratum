"""Connector client certificate expiry: recorded at the handshake, shown and alerted."""

import json

import alerts
import connectors
import db
from db import now
from test_connectors import SITE, STATUS, prepare

DAY = 86400


def test_states():
    t = 1_000_000
    assert connectors.certificate_state(None, t) is None
    assert connectors.certificate_state(t - 1, t) == "expired"
    assert connectors.certificate_state(t + 29 * DAY, t) == "expiring"
    assert connectors.certificate_state(t + 31 * DAY, t) == "valid"


def test_recorded_listed_and_alerted(client):
    pairing = prepare(client)
    listed = client.get(STATUS).json()["connectors"][0]
    assert listed["certificate"] is None and listed["certificate_expires"] is None
    later = now() + 200 * DAY
    connectors.authenticate("cert1", pairing["code"], later)
    listed = client.get(STATUS).json()["connectors"][0]
    assert listed["certificate_expires"] == later and listed["certificate"] == "valid"
    # A reconnect refreshes the value, as after a hub-side clock fix.
    soon = now() + 10 * DAY
    connectors.authenticate("cert1", "", soon)
    listed = client.get(STATUS).json()["connectors"][0]
    assert listed["certificate"] == "expiring"

    assert client.post(
        "/alerts",
        json={"site": SITE, "kind": "connector", "channels": ["webhook"]},
    ).is_success
    alerts.evaluate()
    messages = [e["message"] for e in client.get("/alerts").json()["events"]]
    assert any("client certificate · expires " in m for m in messages), messages
    with db.engine.begin() as c:
        db.run(c, "UPDATE alert_rules SET due=0")
        db.run(c, "UPDATE site_connectors SET certificate_expires=:x", x=now() - 5)
    alerts.evaluate()
    messages = [e["message"] for e in client.get("/alerts").json()["events"]]
    assert sum("client certificate" in m for m in messages) == 2, messages
    assert any("expired, the Stratum Sensor cannot reconnect" in m for m in messages)
    assert client.get(STATUS).json()["connectors"][0]["certificate"] == "expired"
    # Nothing about the certificate itself beyond its fingerprint and date is stored.
    with db.engine.begin() as c:
        row = db.run(c, "SELECT * FROM site_connectors").first()._mapping
    assert not any("BEGIN" in str(v) for v in row.values())
    assert json.dumps(client.get(STATUS).json())


def test_hub_certificate(client, tmp_path):
    import connector_hub
    from connector_lab import generate

    prepare(client)
    assert client.get(STATUS).json()["hub"] == {
        "certificate_expires": None,
        "certificate": None,
    }
    generate(tmp_path / "pki", "hub.example.net")
    expires = connector_hub.record_certificate(tmp_path / "pki" / "hub")
    # Restarting the hub replaces the single row.
    assert connector_hub.record_certificate(tmp_path / "pki" / "hub") == expires
    hub = client.get(STATUS).json()["hub"]
    assert hub["certificate_expires"] == expires and hub["certificate"] in (
        "valid",
        "expiring",
    )
    with db.engine.begin() as c:
        db.run(c, "UPDATE hub_status SET certificate_expires=:x", x=now() - 1)
        assert db.run(c, "SELECT COUNT(*) FROM hub_status").scalar() == 1
    assert client.get(STATUS).json()["hub"]["certificate"] == "expired"
