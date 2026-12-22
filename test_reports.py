"""Weekly reports: the schedule, what is in the PDF, email, and who may see it."""

import base64
import json
import re
import zlib
from datetime import UTC, datetime
from zoneinfo import ZoneInfo

import pytest

import db
import history
import mail
import pdf
import report_layout
import reports
from db import run
from test_app import login
from test_mail import provider  # noqa: F401 - a fixture
from test_tenant_isolation import provision

CHICAGO = "America/Chicago"
TZ = ZoneInfo(CHICAGO)
# Monday 2026-12-14, 07:00 in Chicago.
MONDAY = int(datetime(2026, 12, 14, 7, tzinfo=TZ).timestamp())
HOUR = 3600


def execute(sql, **params):
    with db.engine.begin() as c:
        return run(c, sql, **params)


def words(content):
    """The text of a PDF made by pdf.py."""
    found = []
    for body in re.findall(rb"stream\n(.*?)\nendstream", content, re.DOTALL):
        for line in re.findall(rb"\((.*)\) Tj", zlib.decompress(body)):
            found.append(re.sub(rb"\\(.)", rb"\1", line).decode("cp1252"))
    return "\n".join(found)


@pytest.fixture
def site(client, monkeypatch):
    clock = {"now": MONDAY - HOUR}
    for module in (reports, history, mail):
        monkeypatch.setattr(module, "now", lambda: clock["now"])
    login(client)
    execute(
        "INSERT INTO sites(tenant,name) VALUES('default','Campus') ON CONFLICT DO NOTHING"
    )
    latest = {
        "status": "online",
        "ports": [{"port": "Te1/1", "description": "ISP uplink", "state": "connected"}],
        "neighbors": [{"port": "Te1/1", "remote_name": "core-1"}],
    }
    execute(
        """INSERT INTO devices(id,name,site,address,secret,platform,tenant,latest,collector)
        VALUES('sw1','switch-1','Campus','192.0.2.1','x','iosxe','default',:l,'local')""",
        l=json.dumps(latest),
    )
    client.clock = clock
    return client


def hour(at, online=30, error=0, rate=0, cpu=20):
    ports = {"Te1/1": [30, rate * 30, 0, rate, 0, 30, 10**9]}
    execute(
        """INSERT INTO history(device,step,bucket,online,partial,error,metrics,ports,rolled)
        VALUES('sw1',3600,:b,:o,0,:e,:m,:p,1)""",
        b=at,
        o=online,
        e=error,
        m=json.dumps({"cpu": [30, cpu * 30, cpu, cpu]}),
        p=json.dumps(ports),
    )


def schedule(client, **changes):
    body = {
        "enabled": True,
        "weekday": 0,
        "hour": 7,
        "timezone": CHICAGO,
        "recipients": ["Client@example.com"],
    } | changes
    return client.post("/reports/schedule", json=body)


def finish():
    while reports.work():
        pass


def test_next_time_and_period_follow_the_time_zone():
    after = int(datetime(2027, 3, 8, 7, tzinfo=TZ).timestamp())
    due = reports.next_due(0, 7, TZ, after)
    # The clocks go forward on March 14, so this week is an hour shorter.
    assert due - after == 7 * 86400 - HOUR
    assert datetime.fromtimestamp(due, TZ).hour == 7
    assert reports.next_due(0, 7, TZ, after - 1) == after
    marks = reports.period(due, TZ)
    assert len(marks) == 8 and marks[-1] - marks[0] == 7 * 86400 - HOUR
    assert {datetime.fromtimestamp(m, TZ).hour for m in marks} == {0}


def test_a_schedule_makes_one_report_and_emails_it(site, provider):  # noqa: F811
    saved = schedule(site)
    assert saved.status_code == 200, saved.text
    assert saved.json()["schedule"]["due"] == MONDAY
    assert saved.json()["schedule"]["recipients"] == ["client@example.com"]
    assert reports.due() == 0
    site.clock["now"] = MONDAY + 5
    execute(
        """INSERT INTO mail_settings(tenant,site,provider,method,sender,config,secret,
        recipients,status,updated,actor) VALUES('default','','microsoft','app',
        'alerts@contoso.com',:config,:secret,'[]','ready',1,'admin')""",
        config=json.dumps(
            {"client_id": "id", "directory": "contoso.com", "credential": "secret"}
        ),
        secret=mail._seal({"client_secret": "only-for-testing"}),
    )
    assert reports.due() == 1
    assert reports.due() == 0, "a second worker finds nothing"
    # The same week again, as after a restart with an old schedule row.
    execute("UPDATE report_schedules SET due=:d", d=MONDAY)
    assert reports.due() == 0
    finish()
    page = site.get("/reports").json()
    (made,) = page["reports"]
    assert made["state"] == "done" and made["emailed"] and made["scheduled"]
    assert page["schedule"]["due"] == MONDAY + 7 * 86400
    ((_, request),) = provider.sent
    message = json.loads(request.content)["message"]
    assert message["toRecipients"] == [
        {"emailAddress": {"address": "client@example.com"}}
    ]
    (attached,) = message["attachments"]
    assert attached["name"].endswith("weekly-report-2026-12-13.pdf")
    content = base64.b64decode(attached["contentBytes"])
    assert content.startswith(b"%PDF-1.4")
    got = site.get(f"/reports/{made['id']}/pdf")
    assert got.content == content and got.headers["content-type"] == "application/pdf"
    assert b"%PDF" not in execute("SELECT content FROM report_files").scalar().encode()


def test_a_failed_email_keeps_the_report_and_is_tried_again(
    site,
    provider,  # noqa: F811
    monkeypatch,
):
    schedule(site)
    site.clock["now"] = MONDAY
    reports.due()
    built = []
    build = reports._build
    monkeypatch.setattr(reports, "_build", lambda row: built.append(1) or build(row))
    for _ in range(12):
        finish()
        site.clock["now"] += 20000
    (row,) = site.get("/reports").json()["reports"]
    assert row["state"] == "failed" and "No mailbox" in row["problem"]
    assert built == [1] and row["bytes"]
    assert site.get(f"/reports/{row['id']}/pdf").status_code == 200
    assert site.post(f"/reports/{row['id']}/email", json={}).status_code == 409


def test_a_build_that_fails_is_given_up(site, monkeypatch):
    def broken(*_):
        raise ValueError("secret detail")

    monkeypatch.setattr(reports, "gather", broken)
    assert site.post("/reports", json={"timezone": CHICAGO}).status_code == 202
    assert site.post("/reports", json={"timezone": CHICAGO}).status_code == 409
    for _ in range(12):
        finish()
        site.clock["now"] += 20000
    (row,) = site.get("/reports").json()["reports"]
    assert row["state"] == "failed" and "secret" not in row["problem"]
    assert site.get(f"/reports/{row['id']}/pdf").status_code == 409


def test_figures_of_the_week(site):
    marks = reports.period(MONDAY, TZ)
    hour(marks[0] - HOUR, online=20, error=10)  # the week before
    for n in range(100):
        hour(marks[0] + n * HOUR, rate=900_000_000 if n < 10 else 10_000_000, cpu=90)
    hour(marks[-1] - HOUR, online=20, error=10, cpu=90)
    hour(marks[-1], online=0, error=30)  # after the week
    for at, down in ((marks[0], 0), (marks[1], 30), (marks[-1], 300)):
        execute(
            """INSERT INTO site_ping_history(tenant,site,bucket,seconds,down)
            VALUES('default','Campus',:b,300,:d)""",
            b=at,
            d=down,
        )
    execute(
        "INSERT INTO site_outages(tenant,site,started,ended) VALUES('default','Campus',:a,:b)",
        a=marks[0] - 100,
        b=marks[0] + 40,
    )
    data = reports.gather("default", MONDAY, CHICAGO)
    assert data["answered"] == round(100 * 3020 / 3030, 2)
    assert data["answered_before"] == round(100 * 20 / 30, 2)
    assert data["days"][0] == 100 and data["days"][6] == round(100 * 20 / 30, 2)
    assert data["days"][5] is None, "no polls is not an answered day"
    assert data["internet"] == 95.0
    assert data["outages"] == [{"site": "Campus", "started": marks[0], "seconds": 40}]
    (port,) = data["ports"]
    assert port["to"] == "core-1" and round(port["p95"]) == 90 and port["busy"] == 10
    assert data["devices"][0]["figures"]["cpu"] == {"avg": 90.0, "max": 90}
    text = words(report_layout.draw(data))
    for part in ("switch-1", "core-1", "Dec 7 to Dec 13, 2026", "Fullest ports", "95%"):
        assert part in text, part
    assert "secret" not in text


def test_whole_percentages_keep_their_zeros():
    assert [report_layout.percent(n, 0) for n in (100, 40.2, 0)] == [
        "100%",
        "40%",
        "0%",
    ]
    assert (
        report_layout.percent(99.5) == "99.5%" and report_layout.percent(100) == "100%"
    )


def test_a_part_that_cannot_be_read_is_named(site, monkeypatch):
    import recommendations

    def broken(*_):
        raise RuntimeError

    monkeypatch.setattr(recommendations, "evaluate", broken)
    text = words(report_layout.draw(reports.gather("default", MONDAY, CHICAGO)))
    assert "The recommendations could not be read for this report." in text
    assert "No device was polled this week." in text


def test_only_organization_administrators(client):
    _, bravo = provision(client)
    login(client, "alpha-admin")
    assert client.post("/reports", json={"timezone": "UTC"}).status_code == 202
    uid = client.get("/reports").json()["reports"][0]["id"]
    reports.work()
    assert client.get(f"/reports/{uid}/pdf").status_code == 200
    login(client, "bravo-admin")
    assert client.get("/reports").json()["reports"] == []
    assert client.get(f"/reports/{uid}/pdf").status_code == 404
    assert client.post(f"/reports/{uid}/email", json={}).status_code == 404
    assert "alphaswitch" not in words(
        report_layout.draw(reports.gather(bravo, MONDAY, "UTC"))
    )
    login(client, "viewer")
    for r in (
        client.get("/reports"),
        client.get(f"/reports/{uid}/pdf"),
        client.post("/reports", json={"timezone": "UTC"}),
        schedule(client),
    ):
        assert r.status_code == 403


def test_bad_schedules_and_closed_organizations(site):
    for bad in (
        {"weekday": 7},
        {"hour": 0},
        {"timezone": "Mars/Olympus"},
        {"recipients": ["not an address"]},
        {"recipients": ["a@example.com\nBcc: b@example.com"]},
    ):
        assert schedule(site, **bad).status_code == 422, bad
    schedule(site)
    execute("UPDATE organizations SET status='suspended' WHERE id='default'")
    site.clock["now"] = MONDAY + 60
    assert reports.due() == 0
    assert execute("SELECT due FROM report_schedules").scalar() > MONDAY + 60


def test_old_reports_go_with_their_files(site):
    site.post("/reports", json={"timezone": "UTC"})
    finish()
    history.prune(site.clock["now"] + 399 * 86400)
    assert execute("SELECT COUNT(*) FROM report_files").scalar() == 1
    history.prune(site.clock["now"] + 401 * 86400)
    assert execute("SELECT COUNT(*) FROM report_files").scalar() == 0


def test_pdf_writer():
    doc = pdf.Document(
        "Zażółć (week) \\", created=int(datetime(2026, 1, 1, tzinfo=UTC).timestamp())
    )
    doc.text(10, 20, "Zürich (A\\B) Łódź 東京 €5\x00\n")
    doc.add_page()
    doc.rect(1, 2, 3, 4, "#ff0000")
    content = doc.output()
    assert words(content) == "Zürich (A\\B) ?ódz ?? €5 "
    # Every object is where the table says.
    start = int(re.search(rb"startxref\n(\d+)", content)[1])
    places = [int(x) for x in re.findall(rb"(\d{10}) 00000 n", content[start:])]
    for number, place in enumerate(places, 1):
        assert content[place:].startswith(f"{number} 0 obj".encode())
    assert pdf.width("Hello", 1000) == 2278  # Adobe's figures
    assert pdf.fit("abcdef", 10, 20).endswith("…")
    assert pdf.width(pdf.fit("abcdef", 10, 20), 10) <= 20
    lines = pdf.wrap("a bb " + "c" * 50, 10, 60)
    assert "".join(lines).replace(" ", "") == "abb" + "c" * 50
    assert all(pdf.width(line, 10) <= 60 for line in lines)
