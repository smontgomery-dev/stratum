"""Dismissed alerts of the Security section (security_alerts.py)."""

import pytest

import db
import security_alerts
from test_app import login
from test_site_isolation import MINE, OTHER, one_site  # noqa: F401
from test_tenant_isolation import TEST_PASS


def alert(site="A", item="CVE-2026-0001", page="cves", **more):
    return {"page": page, "site": site, "item": item, "severity": "high"} | more


def send(client, what, *alerts):
    return client.post(f"/security-alerts/{what}", json={"alerts": list(alerts)})


def listed(client, site=""):
    got = client.get("/security-alerts/dismissed", params={"site": site})
    assert got.is_success, got.text
    return {(x["page"], x["site"], x["item"]) for x in got.json()["dismissed"]}


@pytest.fixture
def two(client):
    login(client)
    for name in ("A", "B"):
        assert client.post("/sites", json={"name": name}).is_success
    return client


def test_dismiss_and_bring_back(two):
    assert listed(two) == set()
    assert send(two, "dismiss", alert(), alert("B"), alert(page="suspicious", item="x@A")).is_success  # fmt: skip
    # Once more, and twice in one request, is one entry that starts again.
    assert send(two, "dismiss", alert(), alert()).is_success
    assert listed(two) == {
        ("cves", "A", "CVE-2026-0001"),
        ("cves", "B", "CVE-2026-0001"),
        ("suspicious", "A", "x@A"),
    }
    assert listed(two, "B") == {("cves", "B", "CVE-2026-0001")}
    row = two.get("/security-alerts/dismissed?site=B").json()["dismissed"][0]
    assert row["actor"] == "admin" and row["severity"] == "high"
    assert row["until"] - row["stamp"] == security_alerts.STATE
    assert send(two, "restore", alert()).is_success
    assert listed(two, "A") == {("suspicious", "A", "x@A")}
    with db.engine.connect() as c:
        said = [
            tuple(r)
            for r in db.run(
                c,
                "SELECT action,subject,site FROM audit WHERE action LIKE '%security alerts' ORDER BY site,action,subject",
            )
        ]
    assert ("bring back security alerts", "cves", "A") in said
    assert ("dismiss security alerts", "cves", "B") in said


def test_it_returns_after_a_while(two, monkeypatch):
    t = db.now()
    assert send(two, "dismiss", alert(), alert(page="security", item="d|Gi1/0/1")).is_success  # fmt: skip
    monkeypatch.setattr(security_alerts, "now", lambda: t + security_alerts.EVENT + 60)
    assert listed(two) == {("cves", "A", "CVE-2026-0001")}
    monkeypatch.setattr(security_alerts, "now", lambda: t + security_alerts.STATE + 60)
    assert listed(two) == set()
    # Old entries are removed with the next one.
    assert send(two, "dismiss", alert("B")).is_success
    with db.engine.connect() as c:
        assert db.run(c, "SELECT COUNT(*) FROM security_dismissed").scalar() == 1


def test_what_is_refused(two):
    assert send(two, "dismiss").status_code == 422
    assert send(two, "dismiss", alert(page="settings")).status_code == 422
    assert send(two, "dismiss", alert(severity="low")).status_code == 422
    assert send(two, "dismiss", alert("Nowhere")).status_code == 404
    # One wrong site refuses all of it.
    assert send(two, "dismiss", alert(), alert("Nowhere")).status_code == 404
    assert listed(two) == set()


def test_people_without_administration_only_read(two):
    assert send(two, "dismiss", alert(), alert(page="quarantine", item="q1")).is_success
    login(two, "viewer")
    # A viewer does not open Quarantine, so its alerts are not named either.
    assert listed(two) == {("cves", "A", "CVE-2026-0001")}
    assert send(two, "dismiss", alert()).status_code == 403
    assert send(two, "restore", alert()).status_code == 403


def test_monitor_only_sees_no_client(two):
    assert send(two, "dismiss", alert(), alert(page="threatintel", item="192.0.2.9|bad.example")).is_success  # fmt: skip
    body = {"username": "watch", "password": TEST_PASS, "access": "none"}
    body["sites"] = [{"site": "A", "privilege": "monitor"}]
    made = two.post("/members", json=body)
    assert made.is_success, made.text
    login(two, "watch")
    assert two.get("/inventory").json()["user"]["monitor_only"]
    assert listed(two) == {("cves", "A", "CVE-2026-0001")}
    assert two.get("/threat-intel/summary").json()["alerts"] == []


def test_one_site_never_dismisses_for_another(one_site):  # noqa: F811
    client, _ = one_site
    assert send(client, "dismiss", alert(MINE)).is_success
    assert send(client, "dismiss", alert(OTHER)).status_code == 404
    login(client)
    assert send(client, "dismiss", alert(OTHER)).is_success
    login(client, "one")
    assert listed(client) == {("cves", MINE, "CVE-2026-0001")}
    assert send(client, "restore", alert(OTHER)).status_code == 404


def test_a_removed_site_takes_them_along(two):
    assert send(two, "dismiss", alert(), alert("B")).is_success
    with db.engine.begin() as c:
        db.run(c, "UPDATE sites SET name='C' WHERE name='A'")
        db.run(c, "DELETE FROM sites WHERE name='B'")
    assert listed(two) == {("cves", "C", "CVE-2026-0001")}
