"""Automations engine (automations.py): definitions, detection, durable runs,
scheduling, notifications, simulation and tenant isolation.

Everything runs against an isolated database with simulated poll results and
mocked notification endpoints. Nothing reaches a device or a real service.
"""

import asyncio
import hashlib
import hmac
import json
from datetime import datetime
from zoneinfo import ZoneInfo

import httpx
import pytest

import automation_catalog as catalog
import automations
import db
import poll
from test_app import login
from test_tenant_isolation import TENANT, provision
from test_workflows import enroll


def teams(client, name="NOC"):
    r = client.post(
        "/automations/destinations",
        json={
            "name": name,
            "kind": "teams",
            "url": "https://contoso.webhook.office.com/webhookb2/abc",
        },
    )
    assert r.status_code == 201, r.text
    return r.json()["id"]


def email(client, name="Admins"):
    r = client.post(
        "/automations/destinations",
        json={"name": name, "kind": "email", "recipients": ["noc@example.com"]},
    )
    assert r.status_code == 201, r.text
    return r.json()["id"]


def offline_definition(dest, **extra):
    return {
        "name": "Switch down",
        "sites": ["sandbox"],
        "trigger": {"type": "device.offline", "params": {"minutes": 3}},
        "conditions": {"match": "all", "rules": []},
        "then": [
            {"action": "diag.connector", "params": {}},
            {"action": "diag.site", "params": {}},
            {"action": "incident.open", "params": {"severity": "major"}},
        ],
        "finally": [{"action": "notify.teams", "params": {"destination": dest}}],
        "recovery": [
            {"action": "incident.resolve", "params": {}},
            {"action": "notify.teams", "params": {"destination": dest}},
        ],
        "options": {"cooldown_minutes": 30},
        **extra,
    }


def create(client, body):
    r = client.post("/automations", json=body)
    assert r.status_code == 201, r.text
    uid = r.json()["id"]
    r = client.post(f"/automations/{uid}/status", json={"status": "enabled", "confirm": True})
    assert r.is_success, r.text
    return uid


def poll_result(uid, result):
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET due=CASE WHEN id=:i THEN 0 ELSE 9999999999 END", i=uid)
    d = poll.claim()
    assert d and d["id"] == uid
    poll.record(d, result)


def drain(worker="w1"):
    done = 0
    while claimed := automations.claim(worker):
        automations.execute(claimed["id"], worker=worker)
        done += 1
        assert done < 50
    return done


def runs(client, **params):
    return client.get("/automations/runs", params=params).json()


def test_catalog_is_consistent():
    available = {k for k, v in catalog.ACTIONS.items() if v["available"]}
    assert available == set(automations.STEPS)
    for key, meta in catalog.ACTIONS.items():
        assert meta["risk"] in catalog.RISKS
        # No configuration change is available before ChangeGuard integration. Holding a
        # client at a firewall has its own permissions (test_automation_quarantine.py).
        changes = meta["available"] and not meta["read_only"]
        assert changes == (key == "quarantine.firewall"), key
        assert set(meta["triggers"]) <= set(catalog.TRIGGERS)
    for t in catalog.TEMPLATES:
        for section in catalog.SECTIONS:
            for s in t["definition"].get(section) or []:
                assert catalog.ACTIONS[s["action"]]["available"], (t["id"], s)
        assert catalog.TRIGGERS[t["definition"]["trigger"]["type"]]["available"]
    for key, meta in catalog.TRIGGERS.items():
        assert meta["available"] or meta["needs"], key


def test_validation_refuses_unsafe_or_unknown_definitions(client):
    login(client)
    enroll(client)
    dest = teams(client)
    base = offline_definition(dest)
    bad = [
        {**base, "trigger": {"type": "env.temperature"}},  # unavailable telemetry
        {**base, "then": [{"action": "config.poe_cycle", "params": {}}]},  # Phase 4
        {**base, "then": [{"action": "shell", "params": {"command": "reload"}}]},
        {**base, "sites": ["nowhere"]},
        {**base, "finally": [{"action": "notify.teams", "params": {"destination": "x"}}]},
        {**base, "trigger": {"type": "schedule.cron", "params": {"expression": "61 * * * *"}}},
        {
            **base,
            "trigger": {"type": "config.changed"},
            "then": [{"action": "backup.run", "params": {}}],
            "recovery": [],
        },
    ]
    for body in bad:
        r = client.post("/automations", json=body)
        assert r.status_code in (404, 422), (body, r.text)
    # Teams destinations must be Teams or Power Automate addresses, never internal ones.
    for url in ("https://example.com/hook", "https://127.0.0.1/hook", "http://contoso.webhook.office.com/x"):
        r = client.post("/automations/destinations", json={"name": "x", "kind": "teams", "url": url})
        assert r.status_code == 422, url
    uid = client.post("/automations", json=base).json()["id"]
    # Enabling needs the summary to be confirmed.
    assert client.post(f"/automations/{uid}/status", json={"status": "enabled"}).status_code == 409
    detail = client.get(f"/automations/{uid}").json()
    assert detail["status"] == "disabled"
    assert detail["summary"].startswith("When a device stays unreachable for 3 minutes at sandbox")
    assert "NOC" in detail["summary"]


def test_device_offline_fires_once_and_recovers(client):
    login(client)
    uid = enroll(client)
    dest = teams(client)
    auto = create(client, offline_definition(dest))
    poll_result(uid, {"status": "error", "reason": "Timeout"})
    t = automations.now()
    # Not yet three minutes.
    assert automations.detect(t + 60) == 0
    assert automations.detect(t + 200) == 1
    # The same episode never fires twice, on any number of detectors.
    assert automations.detect(t + 260) == 0
    assert automations.detect(t + 400) == 0
    assert drain() == 1
    [first] = runs(client)
    assert first["state"] == "succeeded", first
    detail = client.get(f"/automations/runs/{first['id']}").json()
    assert [s["state"] for s in detail["steps"]] == ["done", "done", "done", "done"]
    assert detail["steps"][0]["summary"] == "Polled centrally"
    overview = client.get("/automations/overview").json()
    assert overview["enabled"] == 1 and overview["succeeded"] == 1
    assert overview["minutes_saved"] > 0
    assert len(overview["incidents"]) == 1
    # Exactly one notification queued.
    with db.engine.connect() as c:
        assert db.run(c, "SELECT COUNT(*) FROM automation_outbox").scalar() == 1
    # Recovery: the issue closes, the recovery steps run once.
    poll_result(uid, {"status": "online", "release": "17.12", "ports": []})
    automations.detect()
    automations.detect()
    assert drain() == 1
    kinds = [r["kind"] for r in runs(client)]
    assert sorted(kinds) == ["event", "recovery"]
    assert client.get("/automations/overview").json()["incidents"] == []
    with db.engine.connect() as c:
        bodies = db.run(c, "SELECT subject FROM automation_outbox ORDER BY stamp").scalars().all()
    assert len(bodies) == 2 and bodies[1].startswith("Recovered")
    # A second outage inside the cooldown does not notify again.
    poll_result(uid, {"status": "error", "reason": "Timeout"})
    assert automations.detect(automations.now() + 400) == 0
    assert client.get(f"/automations/{auto}").json()["runs"] == 2


def test_conditions_and_stale_telemetry(client):
    login(client)
    uid = enroll(client)
    dest = teams(client)
    body = offline_definition(
        dest,
        conditions={"match": "all", "rules": [{"field": "platform", "op": "equals", "value": "eos"}]},
        otherwise=[{"action": "diag.events", "params": {}}],
    )
    create(client, body)
    poll_result(uid, {"status": "error", "reason": "Timeout"})
    automations.detect(automations.now() + 200)
    drain()
    [r] = runs(client)
    detail = client.get(f"/automations/runs/{r['id']}").json()
    assert detail["branch"] == "otherwise"
    assert detail["conditions"] == [{"rule": "platform is eos", "passed": False, "value": "iosxe"}]
    # Stale or missing data never satisfies a condition.
    assert automations.check({"field": "model", "op": "equals", "value": "C9300"}, None)[0] is False
    assert automations.check({"field": "metric", "op": "gt", "value": 5.0}, None)[0] is False
    assert automations.check({"field": "time_of_day", "op": "between", "value": "22:00", "value2": "06:00"}, "23:15")[0]
    assert not automations.check({"field": "time_of_day", "op": "between", "value": "22:00", "value2": "06:00"}, "12:00")[0]


def test_worker_crash_resumes_without_repeating(client):
    login(client)
    uid = enroll(client)
    dest = teams(client)
    create(client, offline_definition(dest))
    poll_result(uid, {"status": "error", "reason": "Timeout"})
    automations.detect(automations.now() + 200)
    claimed = automations.claim("dead-worker")
    assert claimed
    # A second worker cannot take a run under a live lease.
    assert automations.claim("other") is None
    # The first worker died: its lease expires and another worker resumes.
    with db.engine.begin() as c:
        db.run(c, "UPDATE automation_runs SET lease_until=1")
    again = automations.claim("w2")
    assert again["id"] == claimed["id"] and again["attempts"] == 2
    automations.execute(again["id"], worker="w2")
    # The dead worker coming back finds its lease gone and changes nothing.
    automations.execute(claimed["id"], worker="dead-worker")
    [r] = runs(client)
    assert r["state"] == "succeeded"
    with db.engine.connect() as c:
        assert db.run(c, "SELECT COUNT(*) FROM automation_outbox").scalar() == 1
        assert db.run(c, "SELECT COUNT(*) FROM automation_incidents").scalar() == 1


def test_simulation_sends_and_changes_nothing(client):
    login(client)
    uid = enroll(client)
    dest = teams(client)
    body = offline_definition(dest)
    body["then"].insert(0, {"action": "diag.poll", "params": {"wait": 3}})
    auto = client.post("/automations", json=body).json()["id"]
    before = client.get("/inventory").json()["devices"][0]
    sim = client.post(f"/automations/{auto}/simulate")
    assert sim.is_success, sim.text
    sim = sim.json()
    assert sim["state"] == "succeeded" and sim["kind"] == "simulation"
    states = [s["state"] for s in sim["steps"]]
    assert states[0] == "simulated" and states[-1] == "simulated"
    assert sim["steps"][-1]["preview"]["subject"]
    with db.engine.connect() as c:
        assert db.run(c, "SELECT COUNT(*) FROM automation_outbox").scalar() == 0
        assert db.run(c, "SELECT COUNT(*) FROM automation_incidents").scalar() == 0
        due = db.run(c, "SELECT due FROM devices WHERE id=:i", i=uid).scalar()
    assert due == before.get("due", due) and due != 0
    # Simulations do not count as executions.
    assert client.get("/automations/overview").json()["succeeded"] == 0


def test_site_outage_one_incident_and_suppressed_children(client):
    login(client)
    ids = [enroll(client, name=f"sw{i}", address=f"192.0.2.{40 + i}") for i in range(5)]
    dest = teams(client)
    outage = {
        "name": "Site outage",
        "sites": ["sandbox"],
        "trigger": {"type": "site.outage", "params": {"count": 3, "percent": 30, "minutes": 2}},
        "then": [
            {"action": "diag.connector", "params": {}},
            {"action": "diag.upstream", "params": {}},
            {"action": "incident.open", "params": {"severity": "critical", "correlate": False}},
        ],
        "finally": [{"action": "notify.teams", "params": {"destination": dest}}],
        "recovery": [{"action": "incident.resolve", "params": {}}],
    }
    create(client, outage)
    per_device = offline_definition(dest)
    per_device["then"][-1]["params"]["correlate"] = True
    per_device["finally"][0]["params"]["suppress_correlated"] = True
    per_device["options"] = {"cooldown_minutes": 0}
    create(client, per_device)
    for uid in ids[:4]:
        poll_result(uid, {"status": "error", "reason": "Timeout"})
    t = automations.now() + 200
    # An event storm: many detector turns, one run per subject.
    for _ in range(5):
        automations.detect(t)
    all_runs = runs(client)
    assert len(all_runs) == 5  # one site outage plus four devices
    # The site outage runs first so its incident is open when the devices are handled.
    outage_run = next(r for r in all_runs if r["automation_name"] == "Site outage")
    automations.execute(automations.claim("w") and outage_run["id"], worker=None)
    drain()
    with db.engine.connect() as c:
        parents = db.run(c, "SELECT id FROM automation_incidents WHERE parent IS NULL").scalars().all()
        children = db.run(c, "SELECT COUNT(*) FROM automation_incidents WHERE parent=:p", p=parents[0]).scalar()
        sent = db.run(c, "SELECT COUNT(*) FROM automation_outbox").scalar()
    assert len(parents) == 1 and children == 4
    # One notification for the outage; the four device notifications were suppressed.
    assert sent == 1
    skipped = [
        s
        for r in runs(client)
        for s in client.get(f"/automations/runs/{r['id']}").json()["steps"]
        if s["state"] == "skipped"
    ]
    assert len(skipped) == 4 and "Suppressed" in skipped[0]["summary"]


def test_interface_utilization_hysteresis(client):
    login(client)
    uid = enroll(client)
    dest = teams(client)
    create(
        client,
        {
            "name": "Busy uplink",
            "sites": ["sandbox"],
            "trigger": {
                "type": "interface.utilization",
                "params": {"threshold": 80, "recovery": 60, "minutes": 0, "direction": "either"},
            },
            "then": [{"action": "diag.interfaces", "params": {}}, {"action": "diag.trend", "params": {}}],
            "finally": [{"action": "notify.teams", "params": {"destination": dest}}],
            "recovery": [{"action": "notify.teams", "params": {"destination": dest}}],
        },
    )

    def rate(mbps):
        poll_result(
            uid,
            {"status": "online", "ports": [{"port": "Te1", "state": "up", "speed": "1G", "rx_bps": mbps * 1e6, "tx_bps": 0}]},
        )
        automations.detect()

    rate(950)
    assert drain() == 1
    rate(700)  # below the trigger, above recovery: still the same episode
    rate(900)
    assert drain() == 0
    rate(100)  # below recovery: one recovery notification
    assert drain() == 1
    detail = client.get(f"/automations/runs/{runs(client)[-1]['id']}").json()
    assert "95% receive" in detail["subject"]
    lines = " ".join(line for s in detail["steps"] for line in s["lines"])
    assert "Te1: up" in lines and "average" in lines


def test_nightly_backups_and_health_report(client, monkeypatch):
    login(client)
    uid = enroll(client)
    dest = email(client)
    r = client.post(
        "/automations/templates",
        json={"template": "nightly-backups", "sites": ["sandbox"], "destination": dest},
    )
    assert r.status_code == 201, r.text
    auto = r.json()["id"]
    assert client.get(f"/automations/{auto}").json()["status"] == "disabled"
    rid = client.post(f"/automations/{auto}/run").json()["id"]
    claimed = automations.claim("w")
    assert claimed["id"] == rid
    automations.execute(rid, worker="w")
    # Waiting for the backup: the worker does not hold the run while it waits.
    assert client.get(f"/automations/runs/{rid}").json()["state"] == "waiting"
    d = poll.claim()
    assert d["id"] == uid and d["backup"]
    poll.record(d, {"status": "online", "release": "17.12", "_config": "hostname lab"})
    with db.engine.begin() as c:
        db.run(c, "UPDATE automation_runs SET due=0")
    drain()
    detail = client.get(f"/automations/runs/{rid}").json()
    assert detail["state"] == "succeeded", detail
    verify = detail["steps"][1]
    assert verify["summary"].startswith("1 backups: 0 changed, 0 unchanged, 1 first backups, 0 failed")
    preview = detail["steps"][2]["preview"]["body"]
    assert "Configuration backups" in preview
    # The daily health report uses only collected data and says what is not collected.
    r = client.post(
        "/automations/templates",
        json={"template": "daily-health", "sites": ["sandbox"], "destination": dest},
    )
    sim = client.post(f"/automations/{r.json()['id']}/simulate").json()
    body = sim["steps"][-1]["preview"]["body"]
    assert "Devices: 1 of 1 reachable" in body
    assert "Environmental warnings: not collected yet" in body


def test_delivery_teams_webhook_email(client, monkeypatch):
    login(client)
    team = teams(client)
    hook = client.post(
        "/automations/destinations",
        json={"name": "Hook", "kind": "webhook", "url": "https://hooks.example.com/stratum"},
    ).json()
    mailbox = email(client)
    for dest in (team, hook["id"], mailbox):
        assert client.post(f"/automations/destinations/{dest}/test").is_success
    sent = []

    def send(request):
        sent.append(request)
        return httpx.Response(200)

    mails = []
    monkeypatch.setattr(automations, "mail", lambda settings, to, subject, body: mails.append((settings["host"], to)))
    for _ in range(3):
        assert asyncio.run(automations.deliver(httpx.MockTransport(send)))
    assert not asyncio.run(automations.deliver(httpx.MockTransport(send)))
    card = json.loads(sent[0].content)
    assert card["attachments"][0]["contentType"] == "application/vnd.microsoft.card.adaptive"
    signed = sent[1]
    stamp = signed.headers["x-stratum-timestamp"]
    expected = hmac.new(hook["signing_secret"].encode(), stamp.encode() + b"." + signed.content, hashlib.sha256)
    assert signed.headers["x-stratum-signature"] == "sha256=" + expected.hexdigest()
    # Email needs the platform's email server; without one the delivery says so.
    states = {d["destination"]: d for d in client.get("/automations/deliveries").json()}
    assert states["Admins"]["outcome"] == "queued"
    assert "No mailbox" in states["Admins"]["problem"]
    r = client.post(
        "/automations/settings/platform",
        json={"smtp": {"host": "smtp.example.com", "sender": "stratum@example.com", "password": "pw"}},
    )
    assert r.is_success and r.json()["platform"]["smtp"]["password_set"]
    assert "pw" not in r.text
    with db.engine.begin() as c:
        db.run(c, "UPDATE automation_outbox SET due=0")
    assert asyncio.run(automations.deliver())
    assert mails == [("smtp.example.com", ["noc@example.com"])]


def test_tenant_isolation_and_roles(client):
    _uid, bravo = provision(client)
    login(client)
    alpha_dest = teams(client, "Alpha NOC")
    auto = client.post(
        "/automations",
        json=offline_definition(alpha_dest, sites=["alphasite"]),
    ).json()["id"]
    login(client, "bravo-admin")
    assert client.get("/automations").json() == []
    assert client.get(f"/automations/{auto}").status_code == 404
    assert client.post(f"/automations/{auto}/run").status_code == 404
    assert client.get("/automations/destinations").json() == []
    assert client.post(f"/automations/destinations/{alpha_dest}/test").status_code == 404
    # Bravo cannot reference Alpha's destination or sites.
    assert client.post("/automations", json=offline_definition(alpha_dest, sites=[])).status_code == 422
    assert client.post("/automations", json=offline_definition(alpha_dest, sites=["alphasite"])).status_code == 404
    # Alpha's organization stop does not stop Bravo, and only admins set it.
    login(client, "alpha-noc")
    assert client.post("/automations/settings/organization", json={"suspended": True}).is_success
    with db.engine.connect() as c:
        assert automations.stopped(c, "default") and not automations.stopped(c, bravo)
    # A read-only member sees the automation and sanitized history but cannot act.
    login(client)
    assert client.post("/members", json={"username": "alpha-ro", "password": "only-for-testing", "access": "read"}).is_success
    login(client, "alpha-ro")
    assert [a["id"] for a in client.get("/automations").json()] == [auto]
    assert client.post(f"/automations/{auto}/run").status_code == 403
    assert client.post(f"/automations/{auto}/simulate").status_code == 403
    assert client.post("/automations", json=offline_definition(alpha_dest)).status_code == 403
    assert client.get("/automations/destinations").json() == []


def test_owner_access_revoked_stops_runs(client):
    login(client)
    uid = enroll(client)
    assert client.post("/members", json={"username": "ops", "password": "only-for-testing", "access": "full"}).is_success
    dest = teams(client)
    login(client, "ops")
    auto = create(client, offline_definition(dest))
    login(client)
    with db.engine.begin() as c:
        db.run(c, "UPDATE memberships SET access='read' WHERE username='ops'")
    poll_result(uid, {"status": "error", "reason": "Timeout"})
    automations.detect(automations.now() + 200)
    drain()
    [r] = runs(client)
    assert r["state"] == "blocked"
    detail = client.get(f"/automations/{auto}").json()
    assert detail["status"] == "suspended" and "owner" in detail["problem"]
    with db.engine.connect() as c:
        assert db.run(c, "SELECT COUNT(*) FROM automation_outbox").scalar() == 0
    # Another administrator re-enables it and becomes the owner.
    assert client.post(f"/automations/{auto}/status", json={"status": "enabled", "confirm": True}).is_success
    assert client.get(f"/automations/{auto}").json()["owner"] == "admin"


def test_emergency_stop(client):
    login(client)
    uid = enroll(client)
    dest = teams(client)
    auto = create(client, offline_definition(dest))
    poll_result(uid, {"status": "error", "reason": "Timeout"})
    automations.detect(automations.now() + 200)
    assert client.post("/automations/settings/platform", json={"suspended": True}).is_success
    assert automations.claim("w") is None
    assert client.post(f"/automations/{auto}/run").status_code == 409
    assert client.post("/automations/settings/platform", json={"suspended": False}).is_success
    assert drain() == 1
    login(client, "viewer")
    assert client.post("/automations/settings/platform", json={"suspended": True}).status_code == 403


def test_disable_cancels_waiting_runs_and_retry(client):
    login(client)
    enroll(client)
    dest = teams(client)
    body = offline_definition(dest)
    body["then"] = [{"action": "flow.delay", "params": {"minutes": 5}}]
    auto = create(client, body)
    rid = client.post(f"/automations/{auto}/run").json()["id"]
    drain()
    assert client.get(f"/automations/runs/{rid}").json()["state"] == "waiting"
    assert client.post(f"/automations/{auto}/status", json={"status": "disabled"}).is_success
    assert client.get(f"/automations/runs/{rid}").json()["state"] == "cancelled"
    # Removing a destination in use is refused; a deleted one fails the step, then retry.
    assert client.post(f"/automations/destinations/{dest}/remove").status_code == 409
    other = teams(client, "Spare")
    body = offline_definition(other, recovery=[])
    body["then"] = [{"action": "diag.site", "params": {}}]
    auto2 = client.post("/automations", json=body).json()["id"]
    with db.engine.begin() as c:
        db.run(c, "DELETE FROM automation_destinations WHERE id=:i", i=other)
    rid = client.post(f"/automations/{auto2}/run").json()["id"]
    drain()
    failed = client.get(f"/automations/runs/{rid}").json()
    assert failed["state"] == "failed" and failed["retry"]
    assert [s["state"] for s in failed["steps"]] == ["done", "failed"]
    retried = client.post(f"/automations/runs/{rid}/retry")
    assert retried.is_success
    drain()
    again = client.get(f"/automations/runs/{retried.json()['id']}").json()
    assert again["kind"] == "retry" and [s["action"] for s in again["steps"]] == ["notify.teams"]


@pytest.mark.parametrize(
    "kind,params,after,expected",
    [
        # Spring forward in Chicago: 02:30 does not exist on 8 March 2026 and runs at 03:30.
        ("schedule.daily", {"time": "02:30"}, "2026-03-08T00:00", "2026-03-08T03:30"),
        # Fall back: 01:30 happens twice on 1 November 2026 and runs once, the first time (CDT).
        ("schedule.daily", {"time": "01:30"}, "2026-11-01T00:00", "2026-11-01T01:30-05:00"),
        ("schedule.daily", {"time": "01:30"}, "2026-11-01T01:31", "2026-11-02T01:30"),
        ("schedule.weekly", {"time": "07:00", "days": [0, 4]}, "2026-12-19T12:00", "2026-12-21T07:00"),
        ("schedule.monthly", {"time": "06:00", "day": 31}, "2027-02-01T00:00", "2027-02-28T06:00"),
        ("schedule.cron", {"expression": "*/15 9-17 * * 1-5"}, "2026-12-19T12:00", "2026-12-21T09:00"),
        ("schedule.cron", {"expression": "0 0 1 1 *"}, "2026-12-19T12:00", "2027-01-01T00:00"),
        ("schedule.once", {"at": "2026-12-24T18:00"}, "2026-12-19T12:00", "2026-12-24T18:00"),
    ],
)
def test_schedules_across_time_zones(kind, params, after, expected):
    tz = ZoneInfo("America/Chicago")
    start = int(datetime.fromisoformat(after).replace(tzinfo=tz).timestamp())
    slot = automations.next_fire({"type": kind, "params": params}, "America/Chicago", start)
    want = datetime.fromisoformat(expected)
    want = want if want.tzinfo else want.replace(tzinfo=tz)
    assert slot == int(want.timestamp())


def test_scheduled_runs_per_site_time_zone(client):
    login(client)
    enroll(client)
    assert client.post("/sites", json={"name": "tokyo"}).is_success
    with db.engine.begin() as c:
        db.run(c, "UPDATE sites SET timezone='Asia/Tokyo' WHERE name='tokyo'")
        db.run(c, "UPDATE sites SET timezone='America/Chicago' WHERE name='sandbox'")
    dest = email(client)
    r = client.post("/automations/templates", json={"template": "daily-health", "sites": ["sandbox", "tokyo"], "destination": dest})
    auto = r.json()["id"]
    client.post(f"/automations/{auto}/status", json={"status": "enabled", "confirm": True})
    slots = client.get("/automations/scheduled").json()
    assert {s["site"] for s in slots} == {"sandbox", "tokyo"}
    assert all(s["local"].endswith("T07:00") for s in slots)
    first = min(s["at"] for s in slots)
    assert automations.schedules(first) == 1
    assert automations.schedules(first) == 0  # the same slot never runs twice
    assert automations.schedules(first + 3) == 0
    with db.engine.connect() as c:
        state = db.run(c, "SELECT since FROM automation_state WHERE automation=:a", a=auto).scalars().all()
    assert all(s > first for s in state if s != max(state)) or len(set(state)) == 2


def test_tenant_header_cannot_reach_other_organization_runs(client):
    _uid, bravo = provision(client)
    login(client)
    dest = teams(client)
    auto = create(client, offline_definition(dest, sites=["alphasite"]))
    rid = client.post(f"/automations/{auto}/run").json()["id"]
    login(client, "bravo-admin")
    client.headers[TENANT] = bravo
    assert client.get(f"/automations/runs/{rid}").status_code == 404
    assert client.post(f"/automations/runs/{rid}/cancel").status_code == 404
    assert runs(client) == []
