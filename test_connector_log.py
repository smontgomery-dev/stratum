"""What happened to a site connector, and what it hears from whom."""

import pytest

import db
from conftest import site_exchange
from test_connector_reliability import paired, report
from test_connector_updates import report as version
from test_connectors import EMPTY


def page(client, identity):
    return client.get(f"/connectors/{identity['uid']}/health").json()


def told(client, identity):
    return [e["text"] for e in page(client, identity)["log"]]


def set_(identity, **values):
    with db.engine.begin() as c:
        for name, value in values.items():
            db.run(c, f"UPDATE site_connectors SET {name}=:v WHERE id=:i", v=value, i=identity["uid"])  # fmt: skip


def certificate(identity):
    with db.engine.connect() as c:
        return db.run(c, "SELECT certificate FROM site_connectors WHERE id=:i", i=identity["uid"]).scalar()  # fmt: skip


def test_an_outage_is_kept_and_a_restart_of_the_server_is_not_one(client, monkeypatch):
    import connector_log
    import connectors

    identity = paired(client)
    key, t = certificate(identity), db.now()
    assert "Connected for the first time" in told(client, identity)
    monkeypatch.setattr(connector_log, "STARTED", t - 90_000)
    with db.engine.begin() as c:
        db.run(c, "UPDATE connector_log SET stamp=:t", t=t - 36_000)
    set_(identity, last_seen=t - 3600)
    connectors.authenticate(key, None)
    shown = page(client, identity)
    [away] = [e for e in shown["log"] if e["kind"] == "away"]
    assert away["tone"] == "bad" and 3590 < away["until"] - away["at"] < 3630
    assert shown["reachable"]["share"] == pytest.approx(0.9, abs=0.01)
    # The server itself restarted a minute ago: nobody's connection was at fault.
    monkeypatch.setattr(connector_log, "STARTED", db.now() - 60)
    set_(identity, last_seen=t - 600)
    connectors.authenticate(key, None)
    shown = page(client, identity)
    assert [e["kind"] for e in shown["log"]].count("away") == 1
    assert "Stratum itself was restarted" in told(client, identity)
    # It is away right now: that counts too, before it is back.
    set_(identity, last_seen=t - 7200)
    assert page(client, identity)["reachable"]["share"] < 0.85


def test_short_breaks_are_told_only_when_there_are_many(client):
    import connectors

    identity = paired(client)
    key = certificate(identity)
    for _ in range(2):
        connectors.authenticate(key, None)
    assert not any("Lost its connection" in x for x in told(client, identity))
    connectors.authenticate(key, None)
    assert "Lost its connection 3 times within an hour" in told(client, identity)


def test_restarts_problems_and_addresses(client):
    identity = paired(client)

    def says(uptime, used=20, lan="192.0.2.5"):
        site_exchange(identity, EMPTY | {"box": report(used=used) | {"uptime": uptime}, "lan": lan})  # fmt: skip

    says(90_000)
    says(90_015, used=97)
    says(90_030, used=97, lan="192.0.2.9")
    says(20)
    log = page(client, identity)["log"]
    assert sum(e["text"] == "The disk is 97% full" for e in log) == 1
    assert "Back to normal: disk" in [e["text"] for e in log]
    assert "Its computer restarted" in [e["text"] for e in log]
    assert "Its address changed from 192.0.2.5 to 192.0.2.9" in [e["text"] for e in log]


def test_updates_and_what_an_administrator_did(client):
    import connector_release

    identity = paired(client)
    target = connector_release.version()

    def says(*args, **values):
        site_exchange(identity, dict(EMPTY, version=version(*args, **values)))

    says()
    says(problem="The update did not start and was rolled back.")
    assert client.post(f"/connectors/{identity['uid']}/update").is_success
    says(target, mode="trial")
    says(target, mode="current")
    says(target, mode="current")
    log = page(client, identity)["log"]
    assert sum(e["text"].startswith("Updated to ") for e in log) == 1
    assert sum("rolled back" in e["text"] for e in log) == 1
    [asked] = [e for e in log if e["text"] == "Update asked for"]
    assert asked["actor"] == "admin"
    # The list of all sites shows the same lines.
    lately = client.get("/connectors/overview").json()["lately"]
    assert {e["connector"] for e in lately} == {identity["uid"]}
    assert "Update asked for" in [e["text"] for e in lately]


def test_a_line_that_cannot_be_kept_costs_nothing(client):
    import connectors

    identity = paired(client)
    key = certificate(identity)
    with db.engine.begin() as c:
        db.run(c, "DROP TABLE connector_log")
    fresh = connectors.authenticate(key, None)
    assert isinstance(site_exchange(fresh, EMPTY | {"box": report(used=97)}), dict)


def test_a_box_cannot_fill_the_history(client, monkeypatch):
    import connector_log

    identity = paired(client)
    monkeypatch.setattr(connector_log, "PER_DAY", 5)
    with db.engine.begin() as c:
        for n in range(20):
            connector_log.note(c, identity["uid"], "problem", f"Line {n}")
        found = db.run(c, "SELECT COUNT(*) FROM connector_log WHERE connector=:i", i=identity["uid"])  # fmt: skip
        assert found.scalar() == 5


def test_devices_are_put_together_over_everything_they_send():
    import connector_log

    def sender(address, last, refused=None, reason="", name=None):
        return {"address": address, "name": name, "device": None, "last": last, "last_refused": refused,
                "received": 5, "refused": 1 if refused else 0, "reason": reason, "unknown": not name}  # fmt: skip

    listed = [
        {"label": "Syslog", "sender_count": 30, "reasons": [], "senders": [sender("10.0.0.1", 50, name="sw1"), sender("10.0.0.2", 90)]},
        {"label": "SNMP traps", "sender_count": 1, "reasons": [{"reason": "SNMP unknown user", "help": "Fix the name."}],
         "senders": [sender("10.0.0.1", None, 80, "SNMP unknown user", "sw1")]},
    ]  # fmt: skip
    found = connector_log.heard(listed)
    first, second = found["devices"]
    assert found["more"] == 28
    assert first["name"] == "sw1" and first["last"] == 50 and len(first["sends"]) == 2
    assert first["sends"][1]["help"] == "Fix the name." and second["unknown"]
