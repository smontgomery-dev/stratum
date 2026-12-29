"""The monthly report about Stratum Flare (flare_report.py)."""

import json
import os
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

import db
import flare
import flare_report as fr
import reports
from test_app import login
from test_connectors import SITE
from test_flare import (
    ATTACKER,
    DAY,
    GUESSER,
    SCANNER,
    bravo,
    firewall,
    flow,
    guesses,
    plug,
    scan,
    told,
)
from test_flare_hits import on_since
from test_reports import CHICAGO, words

__all__ = ["firewall"]
TZ = ZoneInfo(CHICAGO)


def at(*when):
    return int(datetime(*when, tzinfo=TZ).timestamp())


def finish():
    for _ in range(5):
        if not reports.work():
            return


def pdf(client, uid):
    got = client.get(f"/reports/{uid}/pdf")
    assert got.status_code == 200, got.text
    return got, words(got.content)


def test_the_first_of_the_month_and_the_month_before():
    assert fr.next_due(7, TZ, at(2026, 12, 29, 12)) == at(2027, 1, 1, 7)
    assert fr.next_due(7, TZ, at(2027, 1, 1, 6)) == at(2027, 1, 1, 7)
    assert fr.next_due(7, TZ, at(2027, 1, 1, 7)) == at(2027, 2, 1, 7)
    assert fr.month(at(2027, 1, 1, 7), TZ) == (at(2026, 12, 1), at(2027, 1, 1))
    # With the change to summer time in it.
    assert fr.month(at(2027, 4, 1, 7), TZ) == (at(2027, 3, 1), at(2027, 4, 1))
    assert fr._utc(at(2026, 12, 1), TZ) == int(datetime(2026, 12, 1, tzinfo=ZoneInfo("UTC")).timestamp())  # fmt: skip


def seen(address, tenant, days):
    """This organization saw the address so many days ago for the first time."""
    with db.engine.begin() as c:
        db.run(c, "UPDATE flare_known SET first_seen=:f WHERE address=:a AND tenant=:t", f=db.now() - days * DAY, a=address, t=tenant)  # fmt: skip


def test_what_was_blocked_and_who_caught_it_first(client, firewall):
    other = bravo(client)
    plug(other, "Bravo HQ")
    told(firewall, [*scan(SCANNER), *guesses(GUESSER)])
    for port in (22, 23, 445, 3389, 5900):
        flow("Bravo HQ", ATTACKER, "93.184.216.34", port, "block", other)
        flow("Bravo HQ", SCANNER, "93.184.216.34", port, "block", other)
    flare.make()
    on_since(10 * DAY)
    seen(SCANNER, other, 9)  # Bravo first
    seen(SCANNER, "default", 3)
    seen(ATTACKER, other, 5)
    yesterday = db.now() - DAY
    for ip, n in ((SCANNER, 3), (GUESSER, 2), (ATTACKER, 4)):
        for k in range(n):
            flow(SITE, ip, f"192.0.2.{30 + k}", 3389, "block", at=yesterday)
    flow(SITE, "192.168.5.5", GUESSER, 443, "block", at=yesterday)
    flow(SITE, SCANNER, "192.0.2.80", 25, at=yesterday)
    flare.make()
    made = client.post("/reports", json={"timezone": "UTC", "kind": "flare"})
    assert made.is_success, made.text
    finish()
    page = client.get("/reports").json()
    [row] = page["reports"]
    assert page["flare"] and row["kind"] == "flare" and row["state"] == "done", row
    s = row["summary"]
    # GUESSER came up nowhere else.
    assert (s["blocked"], s["elsewhere"], s["passed"], s["out"]) == (3, 2, 1, 1)
    got, text = pdf(client, row["id"])
    if folder := os.getenv("SHOTS"):
        Path(folder, "flare-report.pdf").write_bytes(got.content)
    assert "-stratum-flare-report-" in got.headers["content-disposition"]
    assert "Monthly Stratum Flare report" in text
    assert "Caught first at other clients" in text and SCANNER in text
    assert "Noticed first by your own firewalls" in text and GUESSER in text
    # Other clients stay unnamed, also for a platform administrator who made it.
    assert "Bravo" not in text and other not in text
    assert "Bravo" not in json.dumps(row)
    # And Bravo's own says nothing about this one.
    login(client, "bravo-admin")
    assert client.get("/reports").json()["reports"] == []
    client.post("/reports", json={"timezone": "UTC", "kind": "flare"})
    finish()
    [row] = client.get("/reports").json()["reports"]
    _, text = pdf(client, row["id"])
    assert f"{SITE}\n" not in text and GUESSER not in text


def test_the_schedule_makes_one_each_month(client, firewall, monkeypatch):
    clock = {"now": at(2027, 1, 30, 12)}
    for module in (reports, fr):
        monkeypatch.setattr(module, "now", lambda: clock["now"])
    body = {"enabled": True, "weekday": 0, "hour": 7, "timezone": CHICAGO, "recipients": [], "flare": True}  # fmt: skip
    saved = client.post("/reports/schedule", json=body).json()["schedule"]
    assert saved["flare"] and saved["flare_due"] == at(2027, 2, 1, 7)
    # 2027-02-01 is a Monday: the weekly one ends at the same midnight.
    assert saved["due"] == saved["flare_due"]
    clock["now"] = at(2027, 2, 1, 7, 1)
    assert reports.due() == 2 and reports.due() == 0
    finish()
    rows = {r["kind"]: r for r in client.get("/reports").json()["reports"]}
    assert (rows["flare"]["started"], rows["flare"]["ended"]) == (at(2027, 1, 1), at(2027, 2, 1))  # fmt: skip
    assert {r["state"] for r in rows.values()} == {"done"}
    assert client.get("/reports").json()["schedule"]["flare_due"] == at(2027, 3, 1, 7)
    # Only the monthly one, and none where Flare is off.
    client.post("/reports/schedule", json=body | {"enabled": False})
    client.post("/plugins", json={"plugin": "flare", "sites": {SITE: False}})
    clock["now"] = at(2027, 3, 1, 7, 1)
    assert reports.due() == 0
    assert client.post("/reports", json={"timezone": "UTC", "kind": "flare"}).status_code == 409  # fmt: skip


def test_the_email_has_the_figures(client):
    figures = {"blocked": 1200, "elsewhere": 900, "in": 5000, "out": 7, "passed": 0}
    row = {"kind": "flare", "timezone": "UTC", "started": at(2026, 12, 1), "ended": at(2027, 1, 1)}  # fmt: skip
    subject, text = reports.message("Clinic", row, figures)
    assert subject.startswith("Stratum Flare report · Clinic")
    assert "Attackers blocked: 1,200" in text and "at other clients: 900" in text
    assert "Connections blocked: 5,007" in text
