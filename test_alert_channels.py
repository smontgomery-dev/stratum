import asyncio
import json
import logging
import time
from datetime import datetime
from zoneinfo import ZoneInfo

import httpx
import pytest

import alert_channels
import alerts
import backups
import db
import maintenance
import offboard
import read_api
from test_app import device, login

PD_KEY = "a" * 28 + "WXYZ"
URLS = {
    "teams": "https://prod.westus.logic.azure.com/workflows/secret-teams",
    "slack": "https://hooks.slack.com/services/T0/B0/secret-slack",
    "webhook": "https://example.com/hook?token=secret-hook",
}


@pytest.fixture(autouse=True)
def without_the_wait(monkeypatch):
    """These look at what is sent. test_alerts.py covers how long a device is down first."""
    monkeypatch.setattr(alerts, "DEVICE_DOWN_SECONDS", 0)


@pytest.fixture(autouse=True)
def names_resolve(monkeypatch):
    monkeypatch.setattr("security._addresses", lambda host: [])


def add(client, kind, name=None, **extra):
    body = {"kind": kind, "name": name or kind, **extra}
    if kind == "pagerduty":
        body.setdefault("key", PD_KEY)
    else:
        body.setdefault("url", URLS[kind])
    return client.post("/alerts/channels", json=body)


def rule(client, kind, *channels, site="sandbox"):
    r = client.post(
        "/alerts", json={"site": site, "kind": kind, "channels": list(channels)}
    )
    assert r.is_success, r.text


def setup(client, name="core", address="192.0.2.10"):
    login(client)
    client.post("/sites", json={"name": "sandbox"})
    r = client.post(
        "/devices", json=dict(device, name=name, site="sandbox", address=address)
    )
    assert r.is_success, r.text
    return r.json()["id"]


def look(uid, **latest):
    with db.engine.begin() as c:
        db.run(c, "UPDATE alert_rules SET due=0")
        db.run(
            c,
            "UPDATE devices SET latest=:v,due=:d WHERE id=:i",
            v=json.dumps(latest),
            d=db.now() + 3600,
            i=uid,
        )
    alerts.evaluate()


def drain(answer=lambda r: httpx.Response(202)):
    sent = []

    def handle(request):
        sent.append(request)
        return answer(request)

    while asyncio.run(alerts.dispatch(httpx.MockTransport(handle))):
        pass
    return sent


def history(client):
    return client.get("/alerts").json()["events"]


def test_every_channel_gets_an_outage_and_its_recovery(client, caplog):
    uid = setup(client)
    made = {k: add(client, k).json() for k in alert_channels.LABELS}
    assert made["webhook"]["signing_secret"].startswith("whsec_")
    assert "signing_secret" not in made["slack"]
    rule(client, "device", *("ch:" + v["id"] for v in made.values()))
    look(uid, status="error")
    look(uid, status="online")
    with caplog.at_level(logging.DEBUG):
        sent = drain()
    assert "secret-" not in caplog.text and PD_KEY not in caplog.text
    assert len(sent) == 8
    by_host = {}
    for r in sent:
        by_host.setdefault(r.url.host, []).append(r)
    down, up = (json.loads(r.content) for r in by_host["events.pagerduty.com"])
    assert (down["event_action"], up["event_action"]) == ("trigger", "resolve")
    assert down["dedup_key"] == up["dedup_key"] == f"device/{uid}"
    assert down["payload"]["severity"] == "critical"
    assert down["payload"]["source"] == "core"
    slack = json.loads(by_host["hooks.slack.com"][0].content)
    assert "core · down" in slack["text"]
    assert slack["blocks"][0]["text"]["type"] == "plain_text"
    card = json.loads(by_host["prod.westus.logic.azure.com"][0].content)
    assert card["attachments"][0]["content"]["type"] == "AdaptiveCard"
    hook = by_host["example.com"][0]
    assert hook.headers["x-stratum-signature"] == read_api.sign(
        made["webhook"]["signing_secret"],
        int(hook.headers["x-stratum-timestamp"]),
        hook.content,
    )
    body = json.loads(hook.content)
    assert (body["event"], body["state"], body["rule"]) == ("alert", "down", "device")
    text = client.get("/alerts").text
    assert "secret-" not in text and PD_KEY not in text and "WXYZ" in text
    assert all(e["outcome"] == "sent" for e in history(client))
    with db.engine.connect() as c:
        stored = str(db.run(c, "SELECT secret FROM alert_channels").all())
    assert "secret-" not in stored


def test_names_cannot_inject_formatting():
    event = {
        "message": "<!channel> [x](https://evil.example) · down",
        "state": "down",
        "organization_name": "Org",
        "site": "s",
        "stamp": 0,
    }
    assert "<!channel>" not in alert_channels._slack(event)["text"]
    card = alert_channels._teams(event)["attachments"][0]["content"]
    assert "[x](" not in card["body"][0]["text"]


def test_config_change_is_a_pagerduty_change_event(client):
    uid = setup(client)
    channel = "ch:" + add(client, "pagerduty", region="eu").json()["id"]
    rule(client, "config", channel)
    with db.engine.begin() as c:
        alerts.config_changed(c, uid, 2, 1)
    (request,) = drain()
    assert str(request.url) == "https://events.eu.pagerduty.com/v2/change/enqueue"
    assert "event_action" not in json.loads(request.content)


def test_addresses_are_checked(client):
    setup(client)
    bad = [
        ("slack", {"url": "https://example.com/x"}),
        ("teams", {"url": "https://example.com/x"}),
        ("webhook", {"url": "http://example.com/x"}),
        ("webhook", {"url": ""}),
        ("pagerduty", {"key": "short"}),
    ]
    for kind, extra in bad:
        assert add(client, kind, **extra).status_code == 422, (kind, extra)


def test_loopback_is_refused(client, monkeypatch):
    import security

    setup(client)
    monkeypatch.undo()
    assert security.internal_target("127.0.0.1")


def test_permanent_refusal_is_not_retried(client):
    uid = setup(client)
    slack = add(client, "slack").json()["id"]
    rule(client, "device", "ch:" + slack)
    look(uid, status="error")
    assert len(drain(lambda r: httpx.Response(404, text="no_service"))) == 1
    (event,) = history(client)
    assert event["outcome"] == "failed"
    assert "no longer knows" in event["problem"]
    (channel,) = client.get("/alerts").json()["channels"]
    assert "no longer knows" in channel["problem"]
    look(uid, status="online")
    drain(lambda r: httpx.Response(503))
    assert {e["outcome"] for e in history(client)} == {"failed", "queued"}


def test_test_button(client, monkeypatch):
    setup(client)
    uid = add(client, "pagerduty").json()["id"]
    sent = []

    def handle(request):
        sent.append(json.loads(request.content))
        return httpx.Response(202)

    monkeypatch.setattr(alert_channels, "transport", httpx.MockTransport(handle))
    assert client.post(f"/alerts/channels/{uid}/test", json={}).json()["sent"]
    assert [s["event_action"] for s in sent] == ["trigger", "resolve"]
    assert sent[0]["dedup_key"] == sent[1]["dedup_key"]
    monkeypatch.setattr(
        alert_channels,
        "transport",
        httpx.MockTransport(lambda r: httpx.Response(400)),
    )
    r = client.post(f"/alerts/channels/{uid}/test", json={}).json()
    assert not r["sent"] and "integration key" in r["problem"]


def test_change_and_remove(client):
    uid = setup(client)
    made = add(client, "webhook", "ops").json()
    token = "ch:" + made["id"]
    rule(client, "device", "email", token)
    with db.engine.connect() as c:
        detail = db.run(
            c, "SELECT detail FROM audit WHERE action='Alert rule'"
        ).scalar()
    assert "ops" in detail and made["id"] not in detail
    # An empty address keeps the saved one, and the signing secret stays.
    r = add(client, "webhook", "ops2", id=made["id"], url="")
    assert r.is_success and "signing_secret" not in r.json()
    assert add(client, "slack", "ops2").status_code == 409
    look(uid, status="error")
    assert client.post(f"/alerts/channels/{made['id']}/remove", json={}).is_success
    data = client.get("/alerts").json()
    assert data["rules"][0]["channels"] == ["email"] and not data["channels"]
    assert {e["channel"]: e["outcome"] for e in data["events"]}[token] == "cancelled"


def test_site_channels_and_other_organizations(client):
    setup(client)
    client.post("/sites", json={"name": "branch"})
    org = add(client, "slack", "org").json()["id"]
    own = add(client, "webhook", "own", site="branch").json()["id"]
    bad = {"site": "sandbox", "kind": "device", "channels": ["ch:" + own]}
    assert client.post("/alerts", json=bad).status_code == 422
    bad["channels"] = ["ch:nothing"]
    assert client.post("/alerts", json=bad).status_code == 422
    rule(client, "device", "ch:" + own, "ch:" + org, site="branch")
    assert client.post(
        "/sites", json={"name": "copy", "copy_alerts": "branch"}
    ).is_success
    rules = {r["site"]: r["channels"] for r in client.get("/alerts").json()["rules"]}
    assert rules["copy"] == ["ch:" + org]
    # A site administrator uses organization channels but manages only the site's.
    user = {
        "name": "local",
        "role": "admin",
        "tenant": "default",
        "scope": "branch",
        "platform_admin": False,
    }
    with db.engine.connect() as c:
        seen = {x["name"]: x["editable"] for x in alert_channels.listing(c, user)}
    assert seen == {"org": False, "own": True}
    with pytest.raises(Exception, match="unavailable"):
        alert_channels.remove(user, org)
    with pytest.raises(Exception, match="unavailable"):
        alert_channels.save(
            user, alert_channels.Channel(name="x", kind="slack", url=URLS["slack"])
        )
    other = {**user, "tenant": "other", "scope": ""}
    with pytest.raises(Exception, match="unavailable"):
        alert_channels.test(other, org)


# ================================================================ maintenance


def window(client, **extra):
    r = client.post(
        "/alerts/maintenance",
        json={"name": "work", "sites": ["sandbox"], "minutes": 60, **extra},
    )
    assert r.is_success, r.text
    return r.json()["id"]


def finish():
    """Move every window into the past, settling time included."""
    with db.engine.begin() as c:
        db.run(c, "UPDATE maintenance_windows SET starts=starts-100000")


def test_window_mutes_and_speaks_up_afterwards(client):
    uid = setup(client)
    rule(client, "device", "email")
    look(uid, status="online")
    window(client)
    look(uid, status="error")
    look(uid, status="error")
    assert [e["outcome"] for e in history(client)] == ["muted"]
    finish()
    look(uid, status="error")
    assert sorted(e["outcome"] for e in history(client)) == ["muted", "queued"]
    look(uid, status="error")
    assert len(history(client)) == 2


def test_down_and_back_inside_a_window_stays_quiet(client):
    uid = setup(client)
    rule(client, "device", "email")
    rule(client, "port", "email")
    up = [{"port": "Gi1", "state": "connected"}]
    down = [{"port": "Gi1", "state": "down"}]
    look(uid, status="online", ports=up)
    window(client)
    look(uid, status="online", ports=down)
    look(uid, status="error")
    look(uid, status="online", ports=up)
    finish()
    look(uid, status="online", ports=up)
    assert {e["outcome"] for e in history(client)} == {"muted"}


def test_recovery_from_before_the_window_is_sent_after_it(client):
    uid = setup(client)
    rule(client, "device", "email")
    look(uid, status="error")
    window(client)
    look(uid, status="online")
    finish()
    look(uid, status="online")
    words = [(e["message"], e["outcome"]) for e in history(client)]
    assert words.count(("core · recovered", "queued")) == 1


def test_device_window_leaves_the_rest_of_the_site(client):
    uid = setup(client)
    other = setup(client, "edge", "192.0.2.11")
    rule(client, "device", "email")
    window(client, sites=[], devices=[uid])
    look(uid, status="error")
    look(other, status="error")
    out = {(e["message"], e["outcome"]) for e in history(client)}
    assert out == {("core · down", "muted"), ("edge · down", "queued")}
    with db.engine.begin() as c:
        offboard._clear_alert_state(c, "default", "sandbox", uid)
        left = db.run(c, "SELECT snapshot FROM alert_rules").scalar()
        offboard.purge(c, uid)
        assert not db.run(c, "SELECT 1 FROM maintenance_targets").first()
    assert uid not in left and other in left


def test_config_and_backup_alerts(client):
    uid = setup(client)
    rule(client, "config", "email")
    rule(client, "backup", "email")
    window(client)
    with db.engine.begin() as c:
        alerts.config_changed(c, uid)
        # Not taken as sent, so backups.py raises it again after the window.
        assert alerts.backup(c, uid, "failing", failing=True) is False
        assert alerts.backup(c, uid, "works", failing=False) is True
        due = db.run(c, "SELECT due FROM alert_events WHERE outcome='queued'").scalar()
    assert due > db.now() + 3600
    assert sorted(e["outcome"] for e in history(client)) == ["muted", "queued"]
    assert backups.ALERT_AFTER


def test_drift_waits_for_the_end_of_the_window(client):
    uid = setup(client)
    rule(client, "compliance", "email")
    window(client)
    with db.engine.begin() as c:
        alerts.drift(c, uid, "drifted", failing=True)
        (row,) = db.run(c, "SELECT outcome,due FROM alert_events").all()
        assert row.outcome == "queued" and row.due > db.now() + 3600
        alerts.drift(c, uid, "meets its baseline again", failing=False)
    assert {e["outcome"] for e in history(client)} == {"muted"}
    finish()
    with db.engine.begin() as c:
        alerts.drift(c, uid, "drifted", failing=True)
        alerts.drift(c, uid, "meets its baseline again", failing=False)
    assert sum(e["outcome"] == "queued" for e in history(client)) == 2


def test_an_address_conflict_waits_for_the_end_of_the_window(client):
    setup(client)
    rule(client, "address", "ch:" + add(client, "webhook").json()["id"])
    window(client)
    with db.engine.begin() as c:
        db.run(
            c,
            """INSERT INTO ip_conflicts(tenant,site,ip,kind,macs,detail,first_seen,last_seen)
            SELECT tenant,name,'192.0.2.50','duplicate','[]','{}',:a,:b FROM sites
            WHERE name='sandbox'""",
            a=db.now() - 7200,
            b=db.now(),
        )
    alerts.evaluate()
    assert not drain()
    finish()
    with db.engine.begin() as c:
        db.run(c, "UPDATE alert_rules SET due=0")
    alerts.evaluate()
    (sent,) = drain()
    assert "192.0.2.50" in sent.content.decode()


def test_settling_time_and_end_now(client):
    uid = setup(client)
    rule(client, "device", "email")
    look(uid, status="online")
    wid = window(client)
    assert client.get("/alerts").json()["maintenance"][0]["state"] == "active"
    assert client.post(f"/alerts/maintenance/{wid}/remove", json={}).status_code == 409
    time.sleep(1.1)
    assert client.post(f"/alerts/maintenance/{wid}/end", json={}).is_success
    assert client.post(f"/alerts/maintenance/{wid}/end", json={}).status_code == 409
    assert client.get("/alerts").json()["maintenance"][0]["state"] == "ended"
    look(uid, status="error")
    assert history(client)[0]["outcome"] == "muted"
    with db.engine.connect() as c:
        later = db.now() + maintenance.settle() + 5
        assert maintenance.coverage(c, "default", later) == ({}, {})
    assert client.post(f"/alerts/maintenance/{wid}/remove", json={}).is_success


def weekly(**extra):
    tz = ZoneInfo("America/New_York")
    return {
        "repeats": "weekly",
        "starts": int(datetime(2026, 1, 1, 2, 30, tzinfo=tz).timestamp()),
        "minutes": 120,
        "timezone": "America/New_York",
        "local_time": "02:30",
        "days": [6],
        "week": 0,
        "until": "",
        "skipped": 0,
        **extra,
    }


def periods(w, start, stop):
    tz = ZoneInfo(w["timezone"])
    a, b = (int(datetime(*x, tzinfo=tz).timestamp()) for x in (start, stop))
    return [
        datetime.fromtimestamp(s, tz).strftime("%m-%d %H:%M")
        for s, _ in maintenance._periods(w, a, b)
    ]


def test_repeats_follow_the_clock():
    # Daylight saving starts on March 8, 2026: 02:30 does not exist that night.
    got = periods(weekly(), (2026, 3, 1, 12), (2026, 3, 16))
    assert got == ["03-08 03:30", "03-15 02:30"]
    second_tuesday = weekly(repeats="monthly", days=[1], week=2)
    got = periods(second_tuesday, (2026, 1, 1), (2026, 4, 1))
    assert got == ["01-13 02:30", "02-10 02:30", "03-10 02:30"]
    last_friday = weekly(repeats="monthly", days=[4], week=-1, until="2026-02-28")
    assert periods(last_friday, (2026, 1, 1), (2026, 6, 1)) == [
        "01-30 02:30",
        "02-27 02:30",
    ]
    # Still running past midnight.
    late = weekly(local_time="23:30")
    assert periods(late, (2026, 1, 5, 0, 30), (2026, 1, 5, 0, 30)) == ["01-04 23:30"]


def test_ending_one_period_keeps_the_next(client):
    w = weekly()
    start, end = next(maintenance._periods(w, w["starts"], w["starts"] + 14 * 86400))
    w["skipped"] = start + 600
    pairs = list(maintenance._periods(w, start, start + 8 * 86400))
    assert pairs[0] == (start, start + 600) and pairs[1][0] > end


def test_window_checks(client):
    setup(client)
    base = {"name": "w", "sites": ["sandbox"], "minutes": 60}
    bad = [
        {"sites": []},
        {"date": "2020-01-01", "time": "01:00"},
        {"date": "2030-01-01"},
        {"timezone": "Mars/Base"},
        {"repeats": "weekly", "time": "01:00"},
        {"repeats": "weekly", "time": "01:00", "days": [9]},
        {"repeats": "weekly", "time": "01:00", "days": [1], "minutes": 3000},
        {"repeats": "weekly", "time": "25:00", "days": [1]},
        {"repeats": "monthly", "time": "01:00", "days": [1]},
        {"date": "9999-12-31", "time": "23:59", "repeats": "weekly", "days": [1]},
    ]
    for extra in bad:
        r = client.post("/alerts/maintenance", json={**base, **extra})
        assert r.status_code == 422, (extra, r.status_code, r.text)
    for extra in ({"sites": ["elsewhere"]}, {"devices": ["nothing"]}):
        r = client.post("/alerts/maintenance", json={**base, **extra})
        assert r.status_code == 404
    login(client, "viewer")
    assert client.post("/alerts/maintenance", json=base).status_code == 403


def test_site_administrator_sees_only_their_part(client):
    setup(client)
    client.post("/sites", json={"name": "branch"})
    both = window(client, sites=["sandbox", "branch"])
    user = {"name": "x", "role": "admin", "tenant": "default", "scope": "branch"}
    with db.engine.connect() as c:
        (seen,) = maintenance.listing(c, user)
    assert seen["sites"] == ["branch"] and not seen["editable"]
    with pytest.raises(Exception, match="other sites"):
        maintenance.end(user, both)
    # Renaming a site keeps it covered.
    r = client.post("/sites?original=sandbox", json={"name": "lab"})
    assert r.is_success, r.text
    with db.engine.connect() as c:
        assert set(maintenance.coverage(c, "default")[0]) == {"lab", "branch"}
