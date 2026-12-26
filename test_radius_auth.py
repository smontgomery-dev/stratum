"""Authentication on the hub: settings and the shared secret, accounting records and
sign-in logs from a connector, what the pages answer, access, alerts and retention.
Addresses are documentation ranges and every name is made up."""

import base64
import json

import pytest

import connector_hub
import hub_traffic
import radius_auth
import radius_collector
from conftest import site_exchange
from radius_auth import DAY, HOUR
from test_app import login
from test_connectors import EMPTY, SITE
from test_receiver_ports import paired

SWITCH = "192.0.2.20"  # the enrolled device "lab"
AAA = "192.0.2.9"
MAC, PHONE = "aa:bb:cc:00:11:22", "aa:bb:cc:00:11:33"
PORT = "GigabitEthernet1/0/14"
ISE_FAILED = (
    "<181>Dec 22 10:15:30 ise01 CISE_Failed_Attempts 0000012345 1 0 2026-12-22 10:15:30.123 -05:00 "
    "0001234567 5400 NOTICE Failed-Attempt: Authentication failed, ConfigVersionId=123, "
    "UserName={user}, Protocol=Radius, NetworkDeviceName=sw-floor2, NAS-IP-Address=192.0.2.20, "
    "Calling-Station-ID={mac}, NAS-Port-Id=GigabitEthernet1/0/14, cisco-av-pair=method=dot1x, "
    "FailureReason=24408 User authentication against Active Directory failed since user has "
    "entered the wrong password, AuthenticationMethod=MSCHAPV2, EapTunnel=PEAP,"
)  # fmt: skip
ISE_PASSED = (
    "<181>Dec 22 10:16:01 ise01 CISE_Passed_Authentications 0000012346 1 0 2026-12-22 10:16:01.004 "
    "-05:00 0001234570 5200 NOTICE Passed-Authentication: Authentication succeeded, "
    "UserName=host/pc-114.corp.example, Protocol=Radius, NetworkDeviceName=sw-floor2, "
    "NAS-IP-Address=192.0.2.20, NAS-Port-Id=GigabitEthernet1/0/14, Calling-Station-ID=AA-BB-CC-00-11-22, "
    "cisco-av-pair=method=dot1x, AuthenticationMethod=x509_PKI, EapAuthentication=EAP-TLS, "
    "SelectedAuthorizationProfiles=Corp-Access, Subject - Common Name=pc-114.corp.example, "
    "Issuer - Common Name=Example Issuing CA, Serial Number=61 00 00 0A 2B, Days to Expiry=12,"
)  # fmt: skip
DOT1X_FAIL = (
    "<189>4611: %DOT1X-5-FAIL: Authentication failed for client (aabb.cc00.1122) with reason "
    "(Cred Fail) on Interface Gi1/0/14 AuditSessionID 0A00000200000031 Username: dana"
)
DEAD = (
    "<187>%RADIUS-4-RADIUS_DEAD: RADIUS server 192.0.2.9:1812,1813 is not responding."
)
ALIVE = "<187>%RADIUS-4-RADIUS_ALIVE: RADIUS server 192.0.2.9:1812,1813 is being marked alive."


def exchange(identity, radius=None, **more):

    message = EMPTY | {"config": None} | more
    return site_exchange(identity, message | ({"radius": radius} if radius else {}))


def turn_on(client, **more):
    return client.post("/authentication/settings", json={"site": SITE, "enabled": True, **more})  # fmt: skip


def add_server(client, **more):
    body = {"site": SITE, "name": "ise01", "address": AAA, "kind": "ise", **more}
    return client.post("/authentication/servers", json=body)


def record(kind="start", session="s1", at=None, **more):
    """An accounting record as radius_collector.record() makes it."""
    return {
        "kind": kind,
        "session": session,
        "user": "CORP\\Dana",
        "mac": MAC,
        "ip": "192.0.2.50",
        "nas": SWITCH,
        "nas_name": "sw-floor2",
        "port": PORT,
        "medium": 15,
        "vlan": "20",
        "method": "dot1x",
        "source": SWITCH,
        "at": at or radius_auth.now(),
        **more,
    }


def settings():
    with radius_auth.db.engine.connect() as c:
        return radius_auth.config(c, "default", SITE)


def shared_secret():
    return settings()["secret"]


def account(identity, *records):
    digest = radius_auth.now()
    return exchange(
        identity, {"digest": "x", "clock": digest, "records": list(records)}
    )


def syslog(identity, *lines, source=AAA):
    records = [{"source": source, "raw": line, "transport": "udp"} for line in lines]
    return exchange(identity, syslog=records)


def place(client):
    """What the RADIUS servers page says about the site with the connector."""
    return got(client, "servers", site=SITE)["sites"][0]


def got(client, page, **params):
    answer = client.get(f"/authentication/{page}", params=params)
    assert answer.is_success, answer.text
    return answer.json()


@pytest.fixture
def site(client):
    _, identity = paired(client)
    assert turn_on(client).is_success
    return client, identity


# ------------------------------------------------------------------ settings


def test_off_until_an_administrator_turns_it_on(client):
    _, identity = paired(client)
    assert "radius" not in exchange(identity)  # a connector from before this
    assert "radius" not in exchange(identity, {"digest": ""})
    # Off: records that come anyway are not stored.
    account(identity, record())
    assert got(client, "sessions")["sessions"] == []
    assert not got(client, "overview")["enabled"]
    assert turn_on(client, port=1899).is_success
    told = exchange(identity, {"digest": ""})["radius"]
    # The connector is told which port to open and nothing else.
    assert told == {"port": 1899, "digest": told["digest"]}
    first = shared_secret()
    assert len(first) >= 24
    assert "radius" not in exchange(identity, {"digest": told["digest"]})
    # Saving again keeps the secret; typing one replaces it.
    assert turn_on(client, port=1899).is_success
    assert "radius" not in exchange(identity, {"digest": told["digest"]})
    assert turn_on(client, port=1899, secret="typed-by-hand-123").is_success
    assert shared_secret() == "typed-by-hand-123" != first
    assert "radius" not in exchange(identity, {"digest": told["digest"]})
    # A connector that still holds the settings of before gets the new, shorter ones.
    assert exchange(identity, {"digest": "ab" * 32})["radius"] == told
    off = {"site": SITE, "enabled": False}
    assert client.post("/authentication/settings", json=off).is_success
    assert exchange(identity, {"digest": told["digest"]})["radius"] == {"digest": ""}


def test_the_secret_is_stored_encrypted_and_shown_to_administrators_only(site):
    client, identity = site
    secret = shared_secret()
    message = EMPTY | {"config": None, "radius": {"digest": ""}}
    sent = json.dumps(connector_hub.exchange(identity, message))
    assert '"radius"' in sent and secret not in sent
    with radius_auth.db.engine.connect() as c:
        stored = radius_auth.run(c, "SELECT secret FROM radius_sites").scalar()
        assert secret not in stored
    shown = client.post("/authentication/secret", json={"site": SITE})
    assert shown.json() == {"secret": secret}
    audit = json.dumps(client.get("/audit").json())
    assert "show RADIUS shared secret" in audit and secret not in audit
    assert secret not in json.dumps(got(client, "servers"))
    assert client.post("/authentication/secret", json={"site": "local"}).status_code == 404  # fmt: skip
    login(client, "viewer")
    assert client.post("/authentication/secret", json={"site": SITE}).status_code == 403
    assert turn_on(client).status_code == 403
    assert add_server(client).status_code == 403


@pytest.mark.parametrize(
    "body",
    [
        {"port": 514},
        {"port": 2055},
        {"port": 0},
        {"secret": "fifteen-chars-x"},
        {"extra": 1},
    ],
)
def test_refused_settings(client, body):
    paired(client)
    assert turn_on(client, **body).status_code == 422
    assert client.post("/authentication/settings", json={"site": "x", "enabled": True}).status_code == 404  # fmt: skip


def test_servers(site):
    client, identity = site
    uid = add_server(client, probe="status", certificate=True).json()["id"]
    assert add_server(client, name="again").status_code == 409
    for bad in (
        {"address": "127.0.0.1"},
        {"address": "ise.example"},
        {"address": "192.0.2.10", "kind": "nope"},
        {"address": "192.0.2.10", "probe": "always"},
    ):
        assert add_server(client, **bad).status_code == 422
    assert "servers" not in exchange(identity, {"digest": ""})["radius"]
    assert settings()["servers"] == [
        {
            "id": uid,
            "address": AAA,
            "port": 1812,
            "check": "status",
            "certificate": True,
        }
    ]
    assert add_server(client, id=uid, name="ise-main", port=1645).is_success
    [listed] = place(client)["servers"]
    assert listed["name"] == "ise-main" and listed["port"] == 1645
    assert listed["probe"] == "off" and not listed["certificate"]
    assert listed["state"] == "unchecked" and listed["kind_name"]
    assert client.post("/authentication/servers/nope/remove").status_code == 404
    assert client.post(f"/authentication/servers/{uid}/remove").is_success
    assert place(client)["servers"] == []


# ------------------------------------------------------------------ sessions


def test_accounting_becomes_sessions(site):
    client, identity = site
    t = radius_auth.now()
    account(identity, record(at=t - 600))
    [live] = got(client, "sessions")["sessions"]
    assert live["user"] == "CORP\\Dana" and live["who"] == "dana" and live["person"]
    assert live["mac"] == MAC and live["ip"] == "192.0.2.50" and live["vlan"] == "20"
    assert live["nas_name"] == "lab" and live["device"]  # the enrolled switch
    assert live["port"] == PORT and live["medium"] == "wired"
    assert live["method"] == "dot1x" and not live["ended"] and live["seconds"] >= 600
    # An update fills in what it knows and keeps the rest.
    account(identity, record("update", at=t - 300, ip="", seconds=300, rx=1000, tx=50))
    [live] = got(client, "sessions")["sessions"]
    assert live["ip"] == "192.0.2.50" and (live["rx"], live["tx"]) == (1000, 50)
    account(identity, record("stop", at=t - 60, seconds=540, rx=4000, tx=900, cause=1))
    assert got(client, "sessions")["sessions"] == []
    [over] = got(client, "sessions", state="ended")["sessions"]
    assert over["ended"] == t - 60 and over["seconds"] == 540 and over["rx"] == 4000
    assert over["cause"] == "Disconnected by the user or device"
    # News that arrives late changes nothing, and a number used again is a new session.
    account(identity, record("update", at=t - 120, rx=9))
    assert got(client, "sessions", state="ended")["sessions"][0]["rx"] == 4000
    account(identity, record(at=t - 30, user="pat"))
    assert got(client, "sessions")["sessions"][0]["user"] == "pat"
    # The earlier session keeps its place in the history.
    both = got(client, "sessions", state="all")["sessions"]
    assert {(s["user"], bool(s["ended"])) for s in both} == {("pat", False), ("CORP\\Dana", True)}  # fmt: skip
    with radius_auth.db.engine.connect() as c:
        assert not radius_auth.run(c, "SELECT COUNT(*) FROM radius_events WHERE outcome='failed'").scalar()  # fmt: skip


def test_a_restart_ends_what_was_open_and_search_finds_sessions(site):
    client, identity = site
    t = radius_auth.now()
    account(
        identity,
        record(at=t - 500),
        record(
            session="s2", user="aabbcc001133", mac=PHONE, ip="192.0.2.51", port="",
            medium=19, ssid="Staff WiFi", ap_name="ap-lobby", method="", at=t - 400,
        ),
        record(session="s3", nas="192.0.2.21", source="192.0.2.21", user="pat", mac="", ip="", at=t - 300),
        # Outside the site's networks, not a record, and nothing a connector sends.
        record(session="s4", source="198.51.100.7"),
        {"kind": "start"},
        "nonsense",
    )  # fmt: skip
    listed = got(client, "sessions")["sessions"]
    assert [s["user"] for s in listed] == ["pat", "aabbcc001133", "CORP\\Dana"]
    phone = listed[1]
    assert phone["medium"] == "wireless" and phone["method"] == "mab" and not phone["person"]  # fmt: skip
    assert phone["ssid"] == "Staff WiFi" and phone["ap"] == "ap-lobby"
    for q, want in (
        ("AA-BB-CC-00-11-33", ["aabbcc001133"]),
        ("dana", ["CORP\\Dana"]),
        ("staff", ["aabbcc001133"]),
        ("192.0.2.50", ["CORP\\Dana"]),
        ("100%", []),
    ):
        assert [s["user"] for s in got(client, "sessions", q=q)["sessions"]] == want
    account(identity, record("on", session="", at=t - 100))
    assert [s["user"] for s in got(client, "sessions")["sessions"]] == ["pat"]
    ended = got(client, "sessions", state="ended")["sessions"]
    assert {s["cause"] for s in ended} == {"Switch or access point restarted"}
    assert client.get("/authentication/sessions?state=odd").status_code == 422


def test_a_connector_with_a_wrong_clock(site):
    client, identity = site
    t = radius_auth.now()
    wrong = t - 7200
    exchange(identity, {"digest": "x", "clock": wrong, "records": [record(at=wrong - 60)]})  # fmt: skip
    [live] = got(client, "sessions")["sessions"]
    assert abs(live["started"] - (t - 60)) < 5


# ------------------------------------------------------------------ sign-ins


def test_a_servers_log_becomes_sign_ins(site):
    client, identity = site
    add_server(client)
    failed = ISE_FAILED.format(user="CORP\\\\dana", mac="AA-BB-CC-00-11-22")
    probe = ISE_FAILED.format(
        user="stratum-health-check", mac=""
    )  # the connector's own check
    syslog(
        identity, failed, failed, ISE_PASSED, probe, "<30>ise01 something else entirely"
    )
    # The server's lines are read here and never shown as switch syslog.
    assert client.get("/syslog/messages?severity=7").json()["messages"] == []
    answer = got(client, "signins")
    assert (answer["passed"], answer["failed"]) == (1, 2)
    bad = next(s for s in answer["signins"] if s["outcome"] == "failed")
    assert bad["hits"] == 2 and bad["user"] == "CORP\\dana" and bad["who"] == "dana"
    assert bad["reason"] == "credentials" and bad["title"] == radius_auth.REASONS["credentials"][0]  # fmt: skip
    assert bad["mac"] == MAC and bad["port"] == PORT and bad["method"] == "dot1x"
    assert bad["nas_name"] == "lab" and bad["device"] and bad["server"] == "ise01"
    [why] = answer["reasons"]
    assert why["reason"] == "credentials" and why["hits"] == 2 and why["fix"]
    assert answer["failing_users"][0]["who"] == "dana" and answer["failing_users"][0]["hits"] == 2  # fmt: skip
    assert answer["failing_devices"][0]["mac"] == MAC
    assert got(client, "signins", outcome="passed")["signins"][0]["reason"] == ""
    assert got(client, "signins", reason="cert_expired")["signins"] == []
    assert len(got(client, "signins", q="dana")["signins"]) == 1
    assert len(got(client, "signins", q=MAC)["signins"]) == 2
    assert client.get("/authentication/signins?hours=5").status_code == 422
    # The certificate the computer signed in with, and when it ends.
    [cert] = got(client, "servers")["certificates"]
    assert cert["subject"] == "pc-114.corp.example" and cert["issuer"] == "Example Issuing CA"  # fmt: skip
    assert cert["mac"] == MAC and cert["state"] == "soon" and 11 <= cert["days"] <= 12
    [server] = place(client)["servers"]
    assert server["log"]["state"] == "ready" and (server["passed"], server["failed"]) == (1, 2)  # fmt: skip
    assert server["hour"] == 3
    over = got(client, "overview")
    assert over["signins"] == {"passed": 1, "failed": 2} and over["enabled"]
    assert over["reasons"][0]["title"] and over["reasons"][0]["users"] == 1
    [user] = over["failing_users"]
    assert user["who"] == "dana" and user["hits"] == 2 and user["reason"] == "credentials"  # fmt: skip
    assert over["failing_devices"][0]["mac"] == MAC
    assert sum(b["failed"] for b in over["timeline"]) == 2
    # With the server's log arriving, accounting and switches are not counted again.
    account(identity, record())
    syslog(identity, DOT1X_FAIL, source=SWITCH)
    answer = got(client, "signins")
    assert (answer["passed"], answer["failed"]) == (1, 2)


def test_a_server_whose_lines_cannot_be_read(site):
    client, identity = site
    add_server(client)
    syslog(identity, "<30>ise01 CISE_System_Statistics nothing about a sign-in")
    [server] = place(client)["servers"]
    assert server["log"]["state"] == "unread"


def test_switches_tell_when_no_server_does(site):
    client, identity = site
    syslog(identity, DOT1X_FAIL, DOT1X_FAIL, source=SWITCH)
    [bad] = got(client, "signins")["signins"]
    assert bad["origin"] == "switch" and bad["hits"] == 2 and bad["reason"] == "credentials"  # fmt: skip
    assert bad["user"] == "dana" and bad["mac"] == MAC and bad["port"] == "Gi1/0/14"
    assert bad["nas"] == SWITCH and bad["nas_name"] == "lab" and bad["device"]
    # The line itself stays in switch syslog as before.
    assert len(client.get("/syslog/messages?severity=7").json()["messages"]) == 2
    # A session that starts is a sign-in that passed.
    account(identity, record())
    answer = got(client, "signins", outcome="passed")
    assert answer["passed"] == 1 and answer["signins"][0]["origin"] == "accounting"


def test_switches_that_get_no_answer(site):
    client, identity = site
    add_server(client)
    syslog(identity, DEAD, DEAD, source=SWITCH)
    [outage] = got(client, "servers")["outages"]
    assert outage["server"] == AAA and outage["server_name"] == "ise01"
    assert outage["device_name"] == "lab" and not outage["ended"]
    assert place(client)["servers"][0]["outages"] == 1
    [found] = got(client, "overview")["attention"]
    assert found["key"] == f"dead/{AAA}" and found["text"] == "lab gets no answer from it"  # fmt: skip
    syslog(identity, ALIVE, source=SWITCH)
    assert got(client, "servers")["outages"][0]["ended"]
    assert place(client)["servers"][0]["outages"] == 0
    assert got(client, "overview")["attention"] == []


# ------------------------------------------------------------------ servers


def checks(identity, *items):
    connector_hub.work(identity["uid"], {"radius": list(items)})


def test_checks_become_server_health(site):
    client, identity = site
    uid = add_server(client, probe="status", certificate=True).json()["id"]
    t = radius_auth.now()

    def server():
        return place(client)["servers"][0]

    assert server()["state"] == "" and server()["cert"]["state"] == "pending"
    checks(
        identity,
        {"server": uid, "at": t - 120, "mode": "status", "ms": 12.4},
        {"server": uid, "at": t - 60, "mode": "status", "ms": 30},
        {"server": "someone-elses", "at": t, "ms": 1},
        "nonsense",
    )
    seen = server()
    assert seen["state"] == "up" and seen["ms"] == 30 and seen["text"] == "Answers in 30 ms."  # fmt: skip
    assert seen["answered"] == 100 and seen["average"] and seen["slowest"] == 30
    # One or two checks without an answer are not an outage; three are.
    late = {"server": uid, "mode": "status", "error": "timeout"}
    checks(identity, late | {"at": t - 50}, late | {"at": t - 40})
    assert server()["state"] == "up" and server()["timeouts"] == 2
    checks(identity, late | {"at": t - 30})
    seen = server()
    assert (
        seen["state"] == "down" and "No answer" in seen["text"] and seen["ms"] is None
    )
    assert got(client, "overview")["servers"] == {"total": 1, "down": 1}
    [found] = got(client, "overview")["attention"]
    assert found["key"] == f"server/{uid}" and found["label"] == "RADIUS server ise01"
    checks(identity, {"server": uid, "at": t - 20, "mode": "status", "error": "secret"})
    assert server()["state"] == "secret" and "shared secret" in server()["text"]
    checks(identity, {"server": uid, "at": t - 10, "mode": "status", "ms": 9})
    assert server()["state"] == "up" and got(client, "overview")["attention"] == []
    # The certificate the server shows.
    checks(identity, {"server": uid, "at": t, "certificate_error": "rejected"})
    assert server()["cert"]["state"] == "problem" and "rejected" in server()["cert"]["text"]  # fmt: skip
    shown = {
        "subject": "ise01.corp.example",
        "issuer": "Example Issuing CA",
        "starts": t - 300 * DAY,
        "expires": t + 20 * DAY + 60,
        "serial": "0a2b",
        "fingerprint": "ab" * 32,
    }
    checks(identity, {"server": uid, "at": t, "certificate": shown})
    cert = server()["cert"]
    assert cert["state"] == "soon" and cert["subject"] == "ise01.corp.example"
    assert "in 20 days" in cert["text"]
    [found] = got(client, "overview")["attention"]
    assert found["key"] == f"cert/{uid}" and found["text"].startswith("expires on ")
    checks(identity, {"server": uid, "at": t, "certificate": shown | {"expires": t - 60}})  # fmt: skip
    assert server()["cert"]["state"] == "expired"
    assert "can no longer sign in" in got(client, "overview")["attention"][0]["text"]


@pytest.mark.parametrize(
    "said,state,text",
    [
        ({"wanted": 1813, "port": 1813, "failed": None, "docker": False}, "ready", "UDP 1813"),
        ({"wanted": 1813, "port": None, "failed": "UDP 1813 is in use on this computer", "docker": False}, "failed", "in use"),
        ({"wanted": 1813, "port": None, "failed": None, "docker": True}, "host", "install.sh"),
        ({"wanted": 1813, "port": 1813, "failed": None, "docker": False, "windows_firewall": False}, "blocked", "netsh"),
    ],
)  # fmt: skip
def test_the_connector_says_what_is_wrong(site, said, state, text):
    client, identity = site
    said = said | {"senders": [{"address": SWITCH, "packets": 9, "bad": 1, "seen": 5}], "refused": {"secret": 2, "x": "y"}}  # fmt: skip
    exchange(identity, {"digest": "x", "status": said})
    [connector] = place(client)["connectors"]
    assert connector["state"] == state and text in connector["text"]
    assert connector["senders"] == [{"address": SWITCH, "packets": 9, "bad": 1, "seen": 5}]  # fmt: skip
    assert connector["refused"] == {"secret": 2}


def test_accounting_is_read_with_the_secret_here(site):
    """The connector passes on what it heard. Only the server can tell what is real."""
    client, identity = site
    client.post("/authentication/settings", json={"site": SITE, "enabled": True, "secret": "right-secret-0001"})  # fmt: skip
    hub_traffic.TALLY.clear()
    t = radius_auth.now()

    def packet(ident, secret):
        listed = [(40, (1).to_bytes(4, "big")), (1, b"dana"), (44, b"s%d" % ident)]
        body = radius_collector.encode(4, ident, bytes(16), listed)
        signed = body[:4] + radius_collector.md5(body, secret) + body[20:]
        sealed = base64.b64encode(signed).decode()
        return {"source": SWITCH, "at": t, "sealed": sealed}

    records = [packet(1, b"right-secret-0001"), packet(2, b"wrong-secret-0002")]
    payload = {"digest": "x", "clock": t, "records": [*records, {"sealed": 5}]}
    exchange(identity, payload)
    [session] = got(client, "sessions")["sessions"]
    assert session["user"] == "dana"
    # The connector counted three packets from this sender; the refusals show here.
    said = {"wanted": 1813, "port": 1813, "failed": None, "docker": False}
    said |= {"senders": [{"address": SWITCH, "packets": 2, "seen": 5}], "refused": {}}
    exchange(identity, {"digest": "x", "status": said})
    [connector] = place(client)["connectors"]
    assert connector["senders"] == [{"address": SWITCH, "packets": 1, "bad": 1, "seen": 5}]  # fmt: skip
    assert connector["refused"] == {"wrong shared secret": 2}


# ------------------------------------------------------------------ users and devices


def elsewhere(*records):
    """Sessions at the other site, which has no connector in these tests."""
    with radius_auth.db.engine.begin() as c:
        radius_auth._sessions(c, "default", "local", list(records), radius_auth.now())


def test_users_and_devices(site):
    client, identity = site
    t = radius_auth.now()
    account(
        identity,
        record(at=t - 5 * HOUR),
        record("stop", at=t - 4 * HOUR, seconds=3600, rx=100, tx=20),
        record(session="s2", mac=PHONE, ip="192.0.2.77", port="", medium=19, ssid="Staff WiFi", at=t - 900),
        record(session="s3", user="pat", ip="192.0.2.50", port="Gi1/0/3", at=t - 600),
        record(session="s4", user="host/pc-114.corp.example", mac="aa:bb:cc:00:11:44", ip="", at=t - 300),
    )  # fmt: skip
    syslog(identity, DOT1X_FAIL, source=SWITCH)
    answer = got(client, "identities")
    assert answer["kind"] == "directory"
    assert [u["who"] for u in answer["users"]] == [
        "pat",
        "dana",
    ]  # computers are not users
    dana = answer["users"][1]
    assert dana["devices"] == 2 and dana["active"] == 1 and dana["failed"] == 1
    assert {d["mac"] for d in answer["devices"]} == {MAC, PHONE, "aa:bb:cc:00:11:44"}
    desk = next(d for d in answer["devices"] if d["mac"] == MAC)
    assert desk["user"] == "pat" and desk["users"] == 2 and desk["where"] == "lab · Gi1/0/3"  # fmt: skip
    # A user: every device they signed in from, where and when.
    answer = got(client, "identities", q="corp\\DANA")
    assert answer["kind"] == "user" and answer["subject"] == {"name": "Dana", "user": "CORP\\Dana", "who": "dana"}  # fmt: skip
    summary = answer["summary"]
    assert [i["mac"] for i in summary["items"]] == [PHONE, MAC]
    assert summary["items"][0]["active"] and summary["items"][0]["where"] == "Staff WiFi · lab"  # fmt: skip
    assert (
        summary["sessions"] == 2 and summary["active"] == 1 and summary["failed"] == 1
    )
    assert summary["sites"] == [SITE] and summary["data"] == 120
    assert [e["type"] for e in answer["timeline"]] == ["signin", "session", "session"]
    # A device: who used it.
    answer = got(client, "identities", q="AABB.CC00.1122")
    assert answer["kind"] == "device" and answer["subject"]["mac"] == MAC
    assert [i["who"] for i in answer["summary"]["items"]] == ["pat", "dana"]
    # An address: who has it, and who had it at a given moment.
    answer = got(client, "identities", q="192.0.2.50")
    assert answer["kind"] == "address" and len(answer["timeline"]) == 2
    then = got(client, "identities", q="192.0.2.50", at=t - 4 * HOUR - 1800)
    assert [e["user"] for e in then["timeline"]] == ["CORP\\Dana"] and then["at"]
    assert got(client, "identities", q="192.0.2.50", at=t - 2 * HOUR)["timeline"] == []
    # Part of a name lists the names it could be.
    answer = got(client, "identities", q="da")
    assert answer["kind"] == "matches" and [m["who"] for m in answer["matches"]] == ["dana"]  # fmt: skip
    assert got(client, "identities", q="nobody")["matches"] == []
    # People move: a search looks at every site.
    elsewhere(record(session="b1", nas="192.0.2.160", source="192.0.2.160", mac="aa:bb:cc:00:11:55"))  # fmt: skip
    assert got(client, "identities", q="dana")["summary"]["sites"] == ["local", SITE]


# ------------------------------------------------------------------ access


def test_monitor_only_sees_totals_without_people(site):
    client, identity = site
    add_server(client)
    failed = ISE_FAILED.format(user="dana", mac="AA-BB-CC-00-11-22")
    syslog(identity, failed, ISE_PASSED)
    account(identity, record())
    body = {
        "username": "noc",
        "password": "only-for-testing",
        "access": "none",
        "sites": [{"site": SITE, "privilege": "monitor"}],
    }
    assert client.post("/members", json=body).is_success
    login(client, "noc")
    over = got(client, "overview")
    assert over["clients_hidden"] and over["active"]["sessions"] == 1
    assert over["signins"] == {"passed": 1, "failed": 1} and over["reasons"]
    assert over["failing_users"] == over["failing_devices"] == []
    listed = got(client, "servers")
    assert listed["certificates"] == [] and listed["clients_hidden"]
    assert place(client)["servers"][0]["failed"] == 0
    for text in (json.dumps(over), json.dumps(listed)):
        assert "dana" not in text.lower() and MAC not in text
    for page in ("sessions", "signins", "identities"):
        assert client.get(f"/authentication/{page}").status_code == 403
    assert turn_on(client).status_code == 403


def test_one_site_does_not_see_another(site):
    client, identity = site
    account(identity, record())
    syslog(identity, DOT1X_FAIL, source=SWITCH)
    elsewhere(record(session="b1", user="lee", nas="192.0.2.160", source="192.0.2.160", mac=PHONE))  # fmt: skip
    assert got(client, "sessions")["total"] == 2
    assert [s["user"] for s in got(client, "sessions", site="local")["sessions"]] == ["lee"]  # fmt: skip
    body = {
        "username": "branch",
        "password": "only-for-testing",
        "access": "none",
        "sites": [{"site": "local", "privilege": "read"}],
    }
    assert client.post("/members", json=body).is_success
    login(client, "branch")
    assert [s["user"] for s in got(client, "sessions")["sessions"]] == ["lee"]
    assert [s["user"] for s in got(client, "signins")["signins"]] == ["lee"]
    assert got(client, "identities", q="dana")["matches"] == []
    assert [s["site"] for s in got(client, "overview")["sites"]] == ["local"]
    assert [s["site"] for s in got(client, "servers")["sites"]] == ["local"]
    for page in ("overview", "sessions", "signins", "servers"):
        assert client.get(f"/authentication/{page}?site={SITE}").status_code == 403
    assert client.get("/authentication/overview").json()["active"]["sessions"] == 1


def test_signed_out(client):
    client.post("/logout")
    for page in ("overview", "sessions", "signins", "identities", "servers"):
        assert client.get(f"/authentication/{page}").status_code == 401
    assert client.post("/authentication/secret", json={"site": SITE}).status_code in (401, 403)  # fmt: skip


# ------------------------------------------------------------------ alerts


def events(*items, at=None, site=SITE):
    t = radius_auth.now()
    with radius_auth.db.engine.begin() as c:
        radius_auth._events(
            c, "default", site, [{"at": at or t - 600, **e} for e in items], t
        )


def failure(user="dana", mac=MAC, reason="credentials", **more):
    return {"outcome": "failed", "user": user, "mac": mac, "reason": reason, "nas": SWITCH, **more}  # fmt: skip


def test_alerts(site):
    import alerts

    client, identity = site
    assert client.post(
        "/alerts", json={"site": SITE, "kind": "authentication", "channels": ["email"]}
    ).is_success

    phone = {}

    def told():
        with radius_auth.db.engine.begin() as c:
            radius_auth.run(c, "UPDATE alert_rules SET due=0")
        alerts.evaluate()
        phone.update(client.get("/mobile/home").json())
        with radius_auth.db.engine.begin() as c:
            found = radius_auth.run(c, "SELECT message,state FROM alert_events ORDER BY message").all()  # fmt: skip
            radius_auth.run(c, "DELETE FROM alert_events")
        return [tuple(r) for r in found]

    def forget():
        with radius_auth.db.engine.begin() as c:
            radius_auth.run(c, "DELETE FROM radius_events")
            radius_auth.run(c, "DELETE FROM radius_sessions")

    assert told() == []
    # Many more failures than usual.
    events(*[failure(user=f"user{i % 4}", mac=f"aa:bb:cc:00:22:{i:02x}", reason="cert_expired") for i in range(30)])  # fmt: skip
    [(words, state)] = told()
    assert state == "down" and words == (
        "Sign-in failures · 30 failed sign-ins in the last 20 minutes, usually about 0. "
        "Most often: the device's certificate has expired"
    )
    [problem] = phone["problems"]
    assert problem["title"] == "Sign-in problem"
    assert told() == []
    forget()
    assert told() == [("Sign-in failures · back to the usual number", "up")]
    assert not phone["problems"]
    # A site where that many fail every day says nothing.
    events(*[failure(reason="cert_expired") for _ in range(4000)], at=radius_auth.now() - 5 * HOUR)  # fmt: skip
    events(*[failure(reason="cert_expired") for _ in range(60)])
    assert told() == []
    forget()
    # One device trying many names, and many devices trying one name.
    events(*[failure(user=f"user{i}") for i in range(5)])
    assert told() == [(f"Password guessing from {MAC} · 5 different user names failed from this one device in 20 minutes", "down")]  # fmt: skip
    forget()
    events(*[failure(mac=f"aa:bb:cc:00:22:{i % 3:02x}") for i in range(15)])
    assert told() == [
        ("Password guessing against dana · 15 failed sign-ins from 3 devices in 20 minutes", "down"),
        (f"Password guessing from {MAC} · stopped", "up"),
    ]  # fmt: skip
    forget()
    assert told() == [("Password guessing against dana · stopped", "up")]
    # A computer that fails over and over is not someone guessing.
    events(*[failure(user="aabbcc001122", reason="unknown_user", mac=f"aa:bb:cc:00:22:{i % 3:02x}") for i in range(15)])  # fmt: skip
    assert told() == []
    forget()
    # One person at two sites at once, on two devices.
    account(identity, record())
    elsewhere(record(session="b1", nas="192.0.2.160", source="192.0.2.160"))
    assert told() == []  # the same device: it moved
    elsewhere(record(session="b2", nas="192.0.2.160", source="192.0.2.160", mac=PHONE))  # fmt: skip
    assert told() == [(f"Dana at two sites · signed in at {SITE} and at another site at the same time", "down")]  # fmt: skip
    elsewhere(record("stop", session="b2", nas="192.0.2.160", source="192.0.2.160", mac=PHONE))  # fmt: skip
    assert told() == [("dana at two sites · no longer at two sites", "up")]
    forget()
    # A RADIUS server that stops answering, and its certificate.
    uid = add_server(client, probe="status", certificate=True).json()["id"]
    late = {"server": uid, "mode": "status", "error": "timeout"}
    checks(identity, late, late)
    assert told() == []
    checks(identity, late)
    assert told() == [("RADIUS server ise01 · no answer within 3 seconds, asked twice", "down")]  # fmt: skip
    checks(identity, {"server": uid, "mode": "status", "ms": 5})
    assert told() == [("RADIUS server ise01 · answers again", "up")]
    t = radius_auth.now()
    shown = {"subject": "ise01", "issuer": "ca", "expires": t + 9 * DAY}
    checks(identity, {"server": uid, "certificate": shown})
    [(words, state)] = told()
    assert state == "down" and words.startswith("Certificate of RADIUS server ise01 · expires on 20")  # fmt: skip
    checks(identity, {"server": uid, "certificate": shown | {"expires": t + 300 * DAY}})  # fmt: skip
    assert told() == [("Certificate of RADIUS server ise01 · renewed", "up")]
    # Certificates of devices that end soon are one alert, not one each.
    syslog(identity, ISE_PASSED, ISE_PASSED.replace("pc-114", "pc-115"))
    [(words, state)] = told()
    assert state == "down" and words.startswith("Device certificates · 2 expire within 14 days, the first on 20")  # fmt: skip
    # Switches that get no answer.
    syslog(identity, DEAD, source=SWITCH)
    assert told() == [("RADIUS server ise01 · lab gets no answer from it", "down")]
    syslog(identity, ALIVE, source=SWITCH)
    assert told() == [("RADIUS server ise01 · answers the switches again", "up")]
    # Turning authentication off settles what was open.
    off = {"site": SITE, "enabled": False}
    assert client.post("/authentication/settings", json=off).is_success
    assert told() == [("Device certificates · none expire soon", "up")]


# ------------------------------------------------------------------ retention


def test_old_rows_go(site):
    client, identity = site
    t = radius_auth.now()
    uid = add_server(client, probe="status").json()["id"]
    account(identity, record(at=t - 600), record(session="s2", user="pat", at=t - 500))
    checks(identity, {"server": uid, "ms": 4})
    syslog(identity, DEAD, source=SWITCH)
    syslog(identity, ALIVE, source=SWITCH)
    old = t - (radius_auth.days() + 2) * DAY
    events(failure(), at=old)
    events(failure())
    with radius_auth.db.engine.begin() as c:
        radius_auth.run(c, "UPDATE radius_sessions SET updated=:o,started=:o WHERE session='s1'", o=t - 2 * DAY)  # fmt: skip
        radius_auth.prune(c)
    # Nobody ended the first session and nothing was heard of it for a day.
    [live] = got(client, "sessions")["sessions"]
    assert live["user"] == "pat"
    [lost] = got(client, "sessions", state="ended")["sessions"]
    assert lost["cause"] == "No more news of it"
    with radius_auth.db.engine.begin() as c:
        radius_auth.run(c, "UPDATE radius_sessions SET ended=:o,updated=:o WHERE session='s1'", o=old)  # fmt: skip
        radius_auth.run(c, "UPDATE radius_checks SET bucket=:o", o=old)
        radius_auth.run(c, "UPDATE radius_outages SET started=:o,ended=:o", o=old)
        radius_auth.prune(c)
        counts = {
            table: radius_auth.run(c, f"SELECT COUNT(*) FROM {table}").scalar()
            for table in ("radius_sessions", "radius_events", "radius_checks", "radius_outages")
        }  # fmt: skip
    assert counts == {"radius_sessions": 1, "radius_events": 3, "radius_checks": 0, "radius_outages": 0}  # fmt: skip


def test_history_and_failover_know_the_tables():
    import dbfailover
    import history

    assert "authentication" in history.KINDS
    for table in ("radius_events", "radius_checks", "radius_sessions"):
        assert table in dbfailover.HISTORY_TABLES


def test_removing_a_site_forgets_it(client):
    login(client)
    assert client.post("/sites", json={"name": "branch"}).is_success
    body = {"site": "branch", "enabled": True}
    assert client.post("/authentication/settings", json=body).is_success
    assert add_server(client, site="branch").is_success
    t = radius_auth.now()
    with radius_auth.db.engine.begin() as c:
        radius_auth._sessions(c, "default", "branch", [record()], t)
        radius_auth._events(c, "default", "branch", [failure()], t)
    assert got(client, "sessions", site="branch")["total"] == 1
    removed = client.post("/sites/remove", json={"name": "branch"})
    assert removed.is_success, removed.text
    with radius_auth.db.engine.begin() as c:
        radius_auth.run(c, "INSERT INTO radius_checks(server,bucket,sent) VALUES('gone',:b,1)", b=t)  # fmt: skip
        radius_auth.run(c, "INSERT INTO radius_receivers VALUES('gone','{}',:t)", t=t)
        radius_auth.prune(c)
        for table in ("radius_sites", "radius_servers", "radius_sessions", "radius_events", "radius_checks", "radius_receivers"):  # fmt: skip
            assert not radius_auth.run(c, f"SELECT COUNT(*) FROM {table}").scalar(), table  # fmt: skip
