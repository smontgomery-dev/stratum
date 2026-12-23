"""Administration › Lifecycle (assets.py, lifecycle.HARDWARE): vendor dates per model,
warranties, support contracts, CSV import and the alert rule."""

import datetime
import json
import re

import pytest

import alerts
import assets
import db
import lifecycle
from test_app import device, login

DAY = datetime.date(2026, 12, 22)
TENANT = "X-Stratum-Organization"


@pytest.fixture
def fleet(client, monkeypatch):
    """Two sites with four devices on a fixed day."""
    monkeypatch.setattr(assets, "today", lambda: DAY)
    login(client)
    ids = {}
    for n, (name, site, model, serial) in enumerate(
        (
            ("core", "HQ", "C9300-48P", "FOC1"),
            ("old", "HQ", "WS-C3850-48P", "FOC2"),
            ("leaf", "HQ", "Nexus9000 C93180YC-EX Chassis", "FDO3"),
            ("branch", "Branch", "WS-C3850-24T", "FOC4"),
        )
    ):
        if site not in [s["name"] for s in client.get("/inventory").json()["sites"]]:
            assert client.post("/sites", json={"name": site}).is_success
        body = dict(device, name=name, site=site, address=f"192.0.2.{50 + n}")
        ids[name] = client.post("/devices", json=body).json()["id"]
        report(ids[name], model=model, serial=serial)
    return ids


def report(uid, **values):
    with db.engine.begin() as c:
        old = db.run(c, "SELECT latest FROM devices WHERE id=:i", i=uid).scalar()
        latest = {**json.loads(old or "{}"), "status": "online", **values}
        db.run(
            c,
            "UPDATE devices SET latest=:l,due=:n WHERE id=:i",
            l=json.dumps(latest),
            n=db.now() + 10**6,
            i=uid,
        )


def seen(client, name, **params):
    rows = client.get("/lifecycle", params=params).json()["devices"]
    return next(d for d in rows if d["name"] == name)


def contract(client, *devices, **values):
    body = {"name": "SmartNet", "ends": "2027-02-01", "devices": list(devices)}
    return client.post("/lifecycle/contracts", json={**body, **values})


@pytest.mark.parametrize(
    ("model", "support"),
    [
        ("WS-C2960X-48FPS-L", "2027-10-31"),
        ("WS-C2960XR-24PS-I", "2027-10-31"),
        ("WS-C2960X-24PSQ-L", None),  # its own notice
        ("WS-C3850-48P", "2025-10-31"),
        ("WS-C3850-12X48U", "2025-10-31"),
        ("WS-C3850-24XU-S", "2025-10-31"),
        ("WS-C3850-24XS", "2027-04-30"),
        ("ws-c3650-24ts", "2026-10-31"),
        ("C9500-40X", "2029-04-30"),
        ("C9500-48Y4C", None),
        ("C9300-48P", None),
        ("Nexus9000 C93180YC-FX Chassis", "2029-07-31"),
        ("N9K-C93180YC-FX", "2029-07-31"),
        ("N9K-C93180YC-FX3", None),
        ("N9K-C93108TC-EX", "2027-08-31"),
        ("N9K-C9364C", "2029-01-31"),
        ("N9K-C9364C-GX", None),
        ("N9K-C9372PX", "2023-02-28"),
        ("N9K-C9372PX-E", "2023-10-31"),
        ("C9800-40-K9", "2030-12-31"),
        ("C9800-L-F-K9", "2032-06-30"),
        ("C9800-CL-K9", None),
        ("DCS-7050SX2-128-F", "2025-03-20"),
        ("DCS-7050SX3-48YC8", None),
        ("Aruba3810M-48G-PoE+-1-slot", "2028-06-30"),
        ("MS120-8", "2030-03-28"),
        ("MS250-48FP", "2030-08-08"),
        ("MS220-8P", "2025-09-21"),
        ("MS220-24", "2024-07-29"),
        ("MR42E", "2026-07-21"),
        ("MR46", "2031-12-31"),
        ("MX67C-NA", "2031-11-30"),
        ("MX67", None),
        ("MX85", None),
        ("PA-220", "2028-01-31"),
        ("PA-220R", "2030-01-31"),
        ("PA-3410", None),
        ("U6 Mesh", None),
        (None, None),
    ],
)
def test_models_match_only_their_own_notice(model, support):
    assert (lifecycle.hardware(model) or {}).get("support") == support


def test_the_table_is_well_formed():
    for name, pattern, sale, security, support, source in lifecycle.HARDWARE:
        re.compile(pattern)
        for day in filter(None, (sale, security, support)):
            datetime.date.fromisoformat(day)
        assert support >= (security or support) and support > (sale or ""), name
        assert source.startswith("https://"), name


def test_hardware_states():
    def state(day, **dates):
        return lifecycle.hardware_state(dates, datetime.date.fromisoformat(day))

    assert state("2027-01-31", support="2027-01-31") == "ending"
    assert state("2027-02-01", support="2027-01-31") == "ended"
    assert state("2026-01-31", support="2027-01-31") == "ending"
    assert state("2026-01-30", support="2027-01-31") == "supported"
    both = {"security": "2025-08-08", "support": "2027-08-31"}
    assert state("2026-12-22", **both) == "security_ended"
    # Without a date nothing is claimed, least of all "supported".
    assert state("2026-12-22", sale="2020-01-01") is None
    assert lifecycle.hardware_state(None, DAY) is None


def test_overview_uses_vendor_dates(client, fleet):
    data = client.get("/lifecycle").json()
    states = {d["name"]: d["hardware_state"] for d in data["devices"]}
    assert states == {
        "core": None,
        "old": "ended",
        "leaf": "security_ended",
        "branch": "ended",
    }
    models = {m["model"]: m for m in data["models"]}
    assert models["WS-C3850-48P"]["dates"]["typed"] is False
    assert models["C9300-48P"]["dates"] is None
    assert [x["title"] for x in data["coming"]] == ["Nexus9000 C93180YC-EX Chassis"]
    assert {
        d["name"] for d in client.get("/lifecycle?site=Branch").json()["devices"]
    } == {"branch"}


def test_warranty_belongs_to_the_serial_number(client, fleet):
    path = f"/lifecycle/devices/{fleet['core']}"
    body = {"purchased": "2024-03-01", "warranty_end": "2027-03-01", "warranty": "NBD"}
    assert client.post(path, json=body).is_success
    d = client.get(path).json()
    assert (d["coverage"], d["attention"]) == ("soon", True)
    client.post(path, json={**body, "warranty_end": "2029-03-01"})
    assert client.get(path).json()["coverage"] == "covered"
    # Swapped hardware is never shown as covered until someone says so.
    report(fleet["core"], serial="NEW9")
    d = client.get(path).json()
    assert d["coverage"] == "check" and d["asset"]["serial"] == "FOC1"
    # A poll that did not report the serial changes nothing.
    report(fleet["core"], serial=None)
    assert client.get(path).json()["coverage"] == "covered"
    report(fleet["core"], serial="NEW9")
    client.post(path, json={**body, "warranty_end": "2029-03-01"})
    assert client.get(path).json()["coverage"] == "covered"
    # The last day still counts.
    client.post(path, json={"warranty_end": "2026-12-22"})
    assert client.get(path).json()["coverage"] == "soon"
    client.post(path, json={"warranty_end": "2026-12-21"})
    assert client.get(path).json()["coverage"] == "ended"
    client.post(path, json={})
    assert client.get(path).json()["coverage"] == "none"
    log = [a["action"] for a in client.get("/audit").json()]
    assert "save warranty" in log and "clear warranty" in log


@pytest.mark.parametrize(
    "body",
    [
        {"warranty_end": "03/01/2027"},
        {"warranty_end": "2027-02-30"},
        {"warranty_end": "0027-02-03"},
        {"purchased": "2027-01-01", "warranty_end": "2026-01-01"},
    ],
)
def test_bad_dates_are_refused(client, fleet, body):
    r = client.post(f"/lifecycle/devices/{fleet['core']}", json=body)
    assert r.status_code == 422
    assert seen(client, "core")["coverage"] == "none"


def test_typed_model_dates_win_and_can_be_removed(client, fleet):
    body = {
        "model": "c9300-48p",
        "support": "2027-06-30",
        "source": "https://x.example/",
    }
    assert client.post("/lifecycle/models", json=body).is_success
    d = seen(client, "core")
    assert d["hardware"]["typed"] and d["hardware_state"] == "ending"
    body = {"model": "WS-C3850-48P", "support": "2030-01-01"}
    client.post("/lifecycle/models", json=body)
    assert seen(client, "old")["hardware_state"] == "supported"
    assert seen(client, "branch")["hardware_state"] == "ended"
    client.post("/lifecycle/models", json={"model": "WS-C3850-48P"})
    assert seen(client, "old")["hardware_state"] == "ended"
    for bad in (
        {"sale": "2020-01-01"},
        {"support": "2027-01-01", "security": "2028-01-01"},
        {"support": "2027-01-01", "source": "javascript:alert(1)"},
    ):
        r = client.post("/lifecycle/models", json={"model": "X", **bad})
        assert r.status_code == 422


def test_contracts(client, fleet):
    made = contract(client, fleet["core"], fleet["branch"], number="C-1")
    assert made.is_success, made.text
    uid = made.json()["id"]
    d = seen(client, "core")
    assert d["coverage"] == "soon" and d["contracts"][0]["name"] == "SmartNet"
    assert contract(client).status_code == 409  # the name is taken
    assert contract(client, "nope", name="Other").status_code == 404
    assert contract(client, name="Other", starts="2028-01-01").status_code == 422
    assert contract(client, name="Other", ends="").status_code == 422
    # New hardware under the same name is not covered until the contract is saved again.
    report(fleet["core"], serial="NEW9")
    assert seen(client, "core")["coverage"] == "check"
    assert client.get("/lifecycle").json()["contracts"][0]["swapped"] == 1
    contract(client, fleet["core"], id=uid, ends="2028-02-01")
    assert seen(client, "core")["coverage"] == "covered"
    assert seen(client, "branch")["coverage"] == "none"
    # One that renews itself has not lapsed, but its date needs a look.
    contract(client, fleet["core"], id=uid, ends="2026-12-01", renews=True)
    assert seen(client, "core")["coverage"] == "check"
    contract(client, fleet["core"], id=uid, ends="2026-12-01")
    assert seen(client, "core")["coverage"] == "ended"
    contract(client, fleet["core"], id=uid, starts="2027-01-01", ends="2028-01-01")
    assert seen(client, "core")["coverage"] == "planned"
    assert client.post(f"/lifecycle/contracts/{uid}/remove").is_success
    assert client.get("/lifecycle").json()["contracts"] == []


def test_who_may_change_what(client, fleet):
    uid = contract(client, fleet["core"], number="C-1").json()["id"]
    word = "only-for-testing"
    for name, access, site in (
        ("hq-viewer", "read", None),
        ("branch-admin", "full", "Branch"),
    ):
        body = {"username": name, "password": word, "access": access}
        if site:
            body |= {"access": "none", "sites": [{"site": site, "privilege": "full"}]}
        r = client.post("/members", json=body)
        assert r.is_success, r.text
    login(client, "hq-viewer")
    data = client.get("/lifecycle").json()
    assert data["contracts"][0]["number"] is None
    assert (
        client.post(f"/lifecycle/devices/{fleet['core']}", json={}).status_code == 403
    )
    assert client.post("/lifecycle/import", json={"text": "Serial"}).status_code == 403
    login(client, "branch-admin")
    data = client.get("/lifecycle").json()
    assert [d["name"] for d in data["devices"]] == ["branch"]
    # The contract covers nothing at this site.
    assert data["contracts"] == [] and data["sites"] == ["Branch"]
    ends = {"warranty_end": "2028-01-01"}
    path = "/lifecycle/devices/"
    assert client.post(path + fleet["branch"], json=ends).is_success
    assert client.post(path + fleet["core"], json=ends).status_code == 404
    assert client.get(path + fleet["core"]).status_code == 404
    assert client.get("/lifecycle?site=HQ").status_code == 403
    assert contract(client, fleet["branch"], name="Mine").status_code == 403
    assert client.post(f"/lifecycle/contracts/{uid}/remove").status_code == 403
    dates = {"model": "X", "support": "2028-01-01"}
    assert client.post("/lifecycle/models", json=dates).status_code == 403


def test_another_organization_sees_and_changes_nothing(client, fleet):
    uid = contract(client, fleet["core"]).json()["id"]
    client.post(
        "/lifecycle/models", json={"model": "C9300-48P", "support": "2027-01-01"}
    )
    other = client.post("/organizations", json={"name": "Bravo", "collector": "b"})
    client.headers[TENANT] = other.json()["id"]
    data = client.get("/lifecycle").json()
    assert (data["devices"], data["contracts"], data["models"]) == ([], [], [])
    assert contract(client, id=uid).status_code == 404
    assert contract(client, fleet["core"], name="Theirs").status_code == 404
    assert client.post(f"/lifecycle/contracts/{uid}/remove").status_code == 404
    client.post("/lifecycle/models", json={"model": "C9300-48P"})
    del client.headers[TENANT]
    assert seen(client, "core")["hardware"]["typed"]


def load(client, text, **values):
    r = client.post("/lifecycle/import", json={"text": text, **values})
    assert r.is_success, r.text
    return r.json()


def test_import(client, fleet):
    contract(client, number="C-1")
    client.post(f"/lifecycle/devices/{fleet['old']}", json={"note": "rack 4"})
    text = (
        "\ufeffSerial;Device;Warranty End;Contract;Purchased\r\n"
        "foc1;;31-OCT-2028;c-1;2024-01-02\r\n"
        ';old;"Mar 5, 2027";;\r\n'
        ";;;;\r\n"
        "NOPE;;2027-01-01;;\r\n"
        "FOC1;;2027-01-01;;\r\n"
        "FOC4;;;Missing;\r\n"
        "FDO3;;soon;;\r\n"
    )
    r = load(client, text)
    assert (r["ready"], r["warranties"], r["contracts"], r["applied"]) == (
        2,
        2,
        1,
        False,
    )
    # The rows as a spreadsheet numbers them, with the blank one counted.
    assert [(p["line"], p["device"]) for p in r["problems"]] == [
        (5, "NOPE"),
        (6, "FOC1"),
        (7, "FOC4"),
        (8, "FDO3"),
    ]
    assert seen(client, "core")["coverage"] == "none"
    assert load(client, text, apply=True)["applied"]
    d = seen(client, "core")
    assert d["asset"]["warranty_end"] == "2028-10-31"
    assert [x["name"] for x in d["contracts"]] == ["SmartNet"]
    old = seen(client, "old")["asset"]
    assert (old["warranty_end"], old["note"]) == ("2027-03-05", "rack 4")


def test_import_never_guesses_the_month(client, fleet):
    r = load(client, "Serial,Warranty end\nFOC1,03/04/2027\n", apply=True)
    assert r["ask_order"] and not r["applied"]
    assert seen(client, "core")["coverage"] == "none"
    text = "Serial,Warranty end\nFOC1,03/04/2027\n"
    load(client, text, order="dmy", apply=True)
    assert seen(client, "core")["asset"]["warranty_end"] == "2027-04-03"
    # Another row proves the order.
    load(client, text + "FOC2,12/31/2027\n", order="dmy", apply=True)
    assert seen(client, "core")["asset"]["warranty_end"] == "2027-03-04"
    mixed = {"text": text + "FOC2,12/31/2027\nFDO3,31/12/2027\n"}
    assert client.post("/lifecycle/import", json=mixed).status_code == 422
    for bad in ("", "Name\nx", "Model,Warranty end\nx,2027-01-01"):
        r = client.post("/lifecycle/import", json={"text": bad})
        assert r.status_code == 422


def sent():
    with db.engine.begin() as c:
        db.run(c, "UPDATE alert_rules SET due=0")
    alerts.evaluate()
    with db.engine.begin() as c:
        rows = db.run(c, "SELECT message,state,outcome FROM alert_events").all()
        db.run(c, "DELETE FROM alert_events")
    assert all(r.state == "info" and r.outcome == "queued" for r in rows)
    return sorted(r.message for r in rows)


def rule(client, site):
    body = {"site": site, "kind": "lifecycle", "channels": ["email"]}
    assert client.post("/alerts", json=body).is_success


def test_alerts_tell_each_stage_once(client, fleet, monkeypatch):
    uid = contract(client, fleet["branch"], ends="2027-06-01", notice=60).json()["id"]
    rule(client, "Branch")
    assert sent() == [
        "WS-C3850-24T · vendor support ended 2025-10-31 (1 device)",
    ]
    assert sent() == []
    monkeypatch.setattr(assets, "today", lambda: datetime.date(2027, 4, 2))
    assert sent() == ["Contract SmartNet · ends 2027-06-01 (1 device)"]
    # A poll without a model must not repeat what was told.
    report(fleet["branch"], model=None)
    assert sent() == []
    report(fleet["branch"], model="WS-C3850-24T")
    assert sent() == []
    monkeypatch.setattr(assets, "today", lambda: datetime.date(2027, 6, 2))
    assert sent() == ["Contract SmartNet · ended 2027-06-01 (1 device)"]
    contract(client, fleet["branch"], id=uid, ends="2028-06-01", notice=60)
    assert sent() == []


def test_a_new_rule_starts_with_one_summary(client, fleet):
    for name, day in (("core", "2027-01-05"), ("old", "2027-01-05")):
        client.post(f"/lifecycle/devices/{fleet[name]}", json={"warranty_end": day})
    client.post(
        f"/lifecycle/devices/{fleet['leaf']}", json={"warranty_end": "2025-01-05"}
    )
    rule(client, "HQ")
    (message,) = sent()
    assert message.startswith("5 lifecycle dates already passed or near")
    assert sent() == []


def test_alerts_wait_for_the_end_of_maintenance(client, fleet, monkeypatch):
    rule(client, "Branch")
    covered = {"Branch": db.now() + 3600}
    monkeypatch.setattr(alerts.maintenance, "coverage", lambda *a: (covered, {}))
    assert sent() == []
    covered.clear()
    assert len(sent()) == 1


def test_recommendations_name_old_hardware(client, fleet, monkeypatch):
    found = client.get("/recommendations").json()["findings"]
    rules = {(f["rule"], f["device_name"]) for f in found}
    assert ("hardware_ended", "old") in rules
    assert ("hardware_security_ended", "leaf") in rules
    assert not any(r.startswith("hardware") and n == "core" for r, n in rules)


def test_deleting_a_device_removes_its_dates(client, fleet):
    contract(client, fleet["core"])
    client.post(f"/lifecycle/devices/{fleet['core']}", json={"note": "x"})
    import offboard

    with db.engine.begin() as c:
        offboard.purge(c, fleet["core"])
        for table in ("device_assets", "contract_devices"):
            assert not db.run(c, f"SELECT COUNT(*) FROM {table}").scalar()
