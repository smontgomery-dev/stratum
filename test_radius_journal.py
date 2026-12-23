"""The RADIUS log: one plain sentence per line, with user, device and IP address tied
together. Addresses are documentation ranges and every name is made up."""

import csv
import io

import pytest

import radius_auth
import radius_journal
from radius_auth import DAY, HOUR
from test_app import login
from test_connectors import SITE
from test_radius_auth import (
    AAA,
    MAC,
    PHONE,
    PORT,
    SWITCH,
    account,
    add_server,
    events,
    failure,
    got,
    record,
    syslog,
    turn_on,
)
from test_receiver_ports import paired


@pytest.fixture
def site(client):
    _, identity = paired(client)
    assert turn_on(client).is_success
    return client, identity


def lines(client, **params):
    return got(client, "log", **params)["lines"]


def sql(text, **params):
    with radius_auth.db.engine.begin() as c:
        return radius_auth.run(c, text, **params)


def seen_at(ip, mac=PHONE, since=0, last=0):
    """What netsearch stores when a switch's tables show a client."""
    with radius_auth.db.engine.begin() as c:
        device = radius_auth.run(c, "SELECT id FROM devices WHERE address=:a", a=SWITCH)
        radius_auth.run(
            c,
            """INSERT INTO client_places(tenant,site,mac,since,last_seen,device,kind,port,
            how,ip) VALUES('default',:s,:m,:a,:b,:d,'switch','1','learned',:ip)""",
            s=SITE, m=mac, a=since, b=last, d=device.scalar(), ip=ip,
        )  # fmt: skip


def test_each_line_is_a_sentence(site):
    client, identity = site
    t = radius_auth.now()
    events(*[failure("CORP\\dana", port=PORT, detail="24408 wrong password")] * 3, at=t - 900)  # fmt: skip
    events({"outcome": "passed", "user": "CORP\\dana", "mac": MAC, "nas": SWITCH, "port": PORT, "method": "dot1x", "origin": "ise"}, at=t - 800)  # fmt: skip
    account(identity, record(at=t - 795))
    account(identity, record("stop", at=t - 95, seconds=700, cause=2))
    said = lines(client)
    assert [(line["kind"], line["text"]) for line in said] == [
        ("ended", "Dana disconnected at lab, port Gi1/0/14 after 12 min: link lost."),
        ("started", "Dana connected at lab, port Gi1/0/14."),
        ("passed", "dana signed in at lab, port Gi1/0/14 with 802.1X."),
        ("failed", "dana could not sign in at lab, port Gi1/0/14: wrong user name or password, 3 times."),
    ]  # fmt: skip
    failed = said[-1]
    assert failed["realm"] == "CORP" and failed["hits"] == 3
    assert failed["about"] and failed["fix"] and "24408" in failed["detail"]
    assert len({line["id"] for line in said}) == 4
    # A sign-in is before the device has an address. Its session tells which it got.
    assert {line["ip"] for line in said[:3]} == {"192.0.2.50"}
    assert said[2]["ip_from"] == "session" and said[0]["ip_from"] == "radius"
    # Reading it twice gives the same lines in the same order.
    assert lines(client) == said


def test_other_names_and_places(site):
    client, _ = site
    t = radius_auth.now()
    events(
        failure("aabbcc001133", PHONE, "unknown_device", method="mab", nas="192.0.2.77", nas_name="ap-hall"),
        failure("host/pc-1.corp.example", "", "cert_expired", nas=""),
        failure("", "", "server_down", nas=""),
        at=t - 60,
    )  # fmt: skip
    assert {line["text"] for line in lines(client)} == {
        f"Device {PHONE} could not sign in at ap-hall: device not known.",
        "Computer pc-1.corp.example could not sign in: the device's certificate has expired.",
        "An unnamed device could not sign in: RADIUS server did not answer.",
    }
    sql("INSERT INTO client_aliases(tenant,site,mac,name,updated,actor) VALUES('default',:s,:m,'Hall printer',1,'x')", s=SITE, m=PHONE)  # fmt: skip
    [printer] = lines(client, q="hall printer")
    assert printer["text"].startswith("Device Hall printer could not sign in")


def test_wireless_place(site):
    client, identity = site
    account(identity, record(port="", medium=19, ssid="Staff WiFi", ap_name="ap-lobby"))
    [line] = lines(client, kind="session")
    assert line["text"] == "Dana connected on Wi-Fi Staff WiFi, ap-lobby."


def test_addresses_the_network_saw_fill_in_what_radius_leaves_out(site):
    client, identity = site
    t = radius_auth.now()
    account(identity, record(mac=PHONE, ip="", at=t - 2 * HOUR))
    account(identity, record("update", mac=PHONE, ip="", at=t - 60))
    assert got(client, "sessions")["sessions"][0]["ip"] == ""
    seen_at("192.0.2.60", since=t - 2 * HOUR, last=t - HOUR)
    seen_at("192.0.2.61", since=t - 9 * DAY, last=t - 8 * DAY)
    seen_at("192.0.2.62", mac=MAC, since=t - 2 * HOUR, last=t)
    [held] = got(client, "sessions")["sessions"]
    assert (held["ip"], held["ip_from"]) == ("192.0.2.60", "network")
    [line] = lines(client, q="192.0.2.60")
    assert line["ip"] == "192.0.2.60" and line["mac"] == PHONE
    # Looking the address up finds the user, at the time it was theirs and not later.
    found = got(client, "identities", q="192.0.2.60")
    assert found["summary"]["items"][0]["name"] == "Dana"
    assert got(client, "identities", q="192.0.2.60", at=t - 90 * 60)["timeline"]
    assert not got(client, "identities", q="192.0.2.60", at=t - 60)["timeline"]
    assert not lines(client, q="192.0.2.61")


def test_search_and_kinds(site):
    client, identity = site
    t = radius_auth.now()
    events(failure(port=PORT), failure("pat", PHONE, "cert_expired"), at=t - 300)
    account(identity, record(at=t - 290))
    whole = got(client, "log")
    assert whole["counts"] == {"failed": 2, "passed": 0, "session": 1, "server": 0}
    assert whole["total"] == len(whole["lines"]) == 3
    failed = got(client, "log", kind="failed")
    assert failed["total"] == 2 and {line["kind"] for line in failed["lines"]} == {"failed"}  # fmt: skip
    assert len(lines(client, limit=1)) == 1 and got(client, "log", limit=1)["total"] == 3  # fmt: skip
    for q, want in (
        ("AA-BB-CC-00-11-22", 2),
        ("dana", 2),
        ("192.0.2.50", 2),  # the session and the sign-in just before it
        (SWITCH, 3),
        ("lab", 3),  # the switch by the name it has in Stratum
        ("wrong user", 1),  # Stratum's own words
        ("nobody", 0),
        ("100%", 0),
    ):
        assert len(lines(client, q=q)) == want, q
    assert client.get("/authentication/log?hours=5").status_code == 422
    assert client.get("/authentication/log?kind=x").status_code == 422
    events(failure(), at=t - 3 * DAY)
    assert len(lines(client)) == 3 and len(lines(client, hours=168)) == 4


def test_a_sign_in_known_from_accounting_alone_is_one_line(site):
    client, identity = site
    account(identity, record())
    assert got(client, "signins")["passed"] == 1
    assert [line["kind"] for line in lines(client)] == ["started"]


def test_a_switch_and_accounting_tell_of_one_sign_in(site):
    client, identity = site
    ok = "<189>4612: %DOT1X-5-SUCCESS: Authentication successful for client (aabb.cc00.1122) on Interface Gi1/0/14 AuditSessionID 0A00000200000031 Username: dana"
    for first, second in ((True, False), (False, True)):
        sql("DELETE FROM radius_events")
        sql("DELETE FROM radius_sessions")
        for by_switch in (first, second):
            if by_switch:
                syslog(identity, ok, source=SWITCH)
            else:
                account(identity, record())
        assert got(client, "signins")["passed"] == 1
        assert sorted(line["kind"] for line in lines(client)) == ["passed", "started"]


def test_server_trouble(site):
    client, _ = site
    uid = add_server(client).json()["id"]
    t = radius_auth.now()
    start = t - t % 300 - 3 * HOUR
    device = sql("SELECT id FROM devices WHERE address=:a", a=SWITCH).scalar()
    add = """INSERT INTO radius_outages(id,tenant,site,server,device,device_name,started,ended)
        VALUES(:i,'default',:s,:a,:d,'lab',:b,:e)"""
    sql(add, i="one", s=SITE, a=AAA, d=device, b=t - 5000, e=t - 4400)
    sql(add, i="two", s=SITE, a="", d=device, b=t - 100, e=0)
    for i in range(12):
        # One missed check is no news. From the sixth on nothing answers for 15 minutes.
        answered = 5 if i < 5 or i > 7 else 0
        sql("INSERT INTO radius_checks(server,bucket,sent,answered) VALUES(:i,:b,5,:a)", i=uid, b=start + 300 * i, a=answered - (i == 2))  # fmt: skip
    said = got(client, "log", kind="server")
    assert [line["text"] for line in said["lines"]] == [
        "lab got no answer from any RADIUS server.",
        "lab gets answers from RADIUS server ise01 again after 10 min.",
        "lab got no answer from RADIUS server ise01.",
        "RADIUS server ise01 passes the health check again after about 15 min.",
        "RADIUS server ise01 stopped passing the health check.",
    ]
    assert [line["bad"] for line in said["lines"]] == [True, False, True, False, True]
    assert said["counts"]["server"] == 5
    assert len(lines(client, q="ise01")) == 4 and lines(client, q=MAC) == []
    # What began before the period is not told as if it began in it.
    assert len(lines(client, kind="server", hours=1)) == 1


def test_download(site):
    client, _ = site
    events(failure("=cmd|'/c calc'!A1", port=PORT), failure("dana", PHONE))
    answer = client.post("/authentication/log/export", params={"q": "dana"})
    assert answer.is_success and answer.headers["content-type"].startswith("text/csv")
    [head, row] = csv.reader(io.StringIO(answer.text.lstrip("\ufeff")))
    line = dict(zip(head, row, strict=True))
    assert line["User"] == "dana" and line["MAC address"] == PHONE
    assert line["What happened"].startswith("dana could not sign in")
    # No cell can start a formula.
    whole = client.post("/authentication/log/export").text
    assert not any(cell[:1] in "=+-@" for r in csv.reader(io.StringIO(whole.lstrip("\ufeff"))) for cell in r if cell)  # fmt: skip
    assert "download RADIUS log" in client.get("/audit").text


def test_access(site):
    client, _ = site
    events(failure(), site="local")
    events(failure("pat", PHONE))
    assert len(lines(client)) == 2 and len(lines(client, site=SITE)) == 1
    base = {"password": "only-for-testing", "access": "none"}
    for name, sites in (
        ("noc", [{"site": SITE, "privilege": "monitor"}]),
        ("branch", [{"site": SITE, "privilege": "full"}]),
    ):
        assert client.post("/members", json={"username": name, "sites": sites, **base}).is_success  # fmt: skip
    login(client, "branch")
    assert [line["name"] for line in lines(client)] == ["pat"]
    login(client, "noc")
    assert client.get("/authentication/log").status_code == 403
    assert client.post("/authentication/log/export").status_code == 403


def test_many_devices_keep_their_names(site):
    """Names and addresses are read a few hundred at a time, not only the first."""
    client, _ = site
    macs = [f"02:00:00:00:{i >> 8:02x}:{i & 255:02x}" for i in range(900)]
    events(*[failure(f"u{i}", m) for i, m in enumerate(macs)])
    sql("INSERT INTO client_aliases(tenant,site,mac,name,updated,actor) VALUES('default',:s,:m,'Last one',1,'x')", s=SITE, m=macs[-1])  # fmt: skip
    found = lines(client, limit=1000)
    assert len(found) == 900
    assert [line["client"] for line in found if line["mac"] == macs[-1]] == ["Last one"]


def test_words():
    lasted = radius_journal.lasted
    assert [lasted(s) for s in (0, 45, 600, 7500, 7199, 200_000)] == [
        "0 s", "45 s", "10 min", "2 h 5 min", "2 h 0 min", "2 days 8 h",
    ]  # fmt: skip
    short = radius_journal.short_port
    assert short("TenGigabitEthernet1/1/1") == "Te1/1/1" and short("ge-0/0/1") == "ge-0/0/1"  # fmt: skip


def test_the_maker_of_a_device(site, monkeypatch):
    class Vendors:
        @staticmethod
        def name(mac):
            return "Example Printers" if mac == PHONE else None

    client, _ = site
    events(failure("aabbcc001133", PHONE, "unknown_device", method="mab"), failure())
    monkeypatch.setattr(radius_auth, "mac_vendors", None)
    assert {line["vendor"] for line in lines(client)} == {""}
    monkeypatch.setattr(radius_auth, "mac_vendors", Vendors)
    [line] = lines(client, q=PHONE)
    assert line["text"].startswith(f"Example Printers device {PHONE} could not sign in")
    found = got(client, "signins")
    assert {s["vendor"] for s in found["signins"]} == {"Example Printers", ""}
    assert "Example Printers" in {d["vendor"] for d in found["failing_devices"]}
