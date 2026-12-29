"""Client VPN: reading connected users from each vendor, their logs, the sessions kept
on the hub and what the page answers. Addresses are documentation ranges, names are made
up, and answers follow the vendors' documents and MIBs, not captures."""

import asyncio
import json

import httpx
import pytest

import db
import drivers
import firewall_logs as fw
import offboard
import poll
import remote_results
import vpn_clients as vc
from conftest import site_exchange
from test_connectors import EMPTY, SITE
from test_firewall_logs import PAIR, site_with_firewall
from test_firewall_vendors import (
    TOKEN,
    Session,
    asa,
    fortigate,
    paloalto,
    read,
    system,
    watchguard,
)

KEY = "LUFRPT1" + "aB3/+" * 20 + "=="
PASSWORDS = "authentication-pw\nprivacy-password"
GP = """<response status="success"><result>
<entry><domain>corp</domain><islocal>no</islocal><username>dana.reyes</username>
<computer>LT-114</computer><client>Microsoft Windows 11 Pro</client><vpn-type>Device Level VPN</vpn-type>
<virtual-ip>10.99.0.10</virtual-ip><public-ip>198.51.100.24</public-ip><tunnel-type>IPSec</tunnel-type>
<login-time>Dec.23 08:00:00</login-time><login-time-utc>{began}</login-time-utc><lifetime>2592000</lifetime></entry>
<entry><domain></domain><username>sam@corp.example</username><computer>MBP-7</computer><client>Mac OS X 15.2</client>
<virtual-ip>10.99.0.11</virtual-ip><virtual-ipv6>::</virtual-ipv6><public-ip>203.0.113.77</public-ip><tunnel-type>SSL</tunnel-type></entry>
<entry><username></username><virtual-ip>0.0.0.0</virtual-ip></entry>
</result></response>"""


@pytest.fixture(autouse=True)
def permitted(monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")


def answering(status=200, text=GP, seen=None):
    def respond(request):
        if seen is not None:
            seen.append(request)
        return httpx.Response(status, text=text.replace("{began}", str(db.now() - 600)))

    return httpx.MockTransport(respond)


def api_read(data, platform, transport, key=KEY):
    driver = drivers.SnmpFirewall()
    driver.api_transport, driver.host = transport, "192.0.2.92"
    driver.rest = (key, 443, None)
    result = asyncio.run(driver.read(Session(data)))
    return remote_results.normalize(result, platform)


# ------------------------------------------------------------ what a poll reads


def test_palo_alto_users_with_an_api_key():
    seen = []
    clean = api_read(paloalto(), "panos", answering(seen=seen))
    report = clean["_vpn_clients"]
    assert (report["source"], report["state"], report["complete"]) == (
        "api",
        "ok",
        True,
    )
    dana, sam = report["sessions"]
    assert dana["username"] == "corp\\dana.reyes"
    assert (dana["ip"], dana["public_ip"]) == ("10.99.0.10", "198.51.100.24")
    assert (dana["computer"], dana["kind"]) == ("LT-114", "GlobalProtect (IPsec)")
    assert 595 <= dana["seconds"] <= 610
    assert (sam["username"], sam["seconds"]) == ("sam@corp.example", None)
    # One fixed read-only command, and now and then whether Stratum Flare's rules are there
    # (test_flare_guard.py). The key is in a header, never in the URL or body.
    request, *others = seen
    assert all("action=show" in r.content.decode() for r in others)
    body = request.content.decode()
    assert request.url.path == "/api/" and not request.url.query
    assert "type=op" in body and "current-user" in body and KEY not in body
    assert request.headers["X-PAN-KEY"] == KEY


@pytest.mark.parametrize(
    "transport,state",
    [
        (answering(403, "<response status='error' code='403'/>"), "denied"),
        (answering(200, "<response status='error' code='16'><msg/></response>"), "unavailable"),
        (answering(200, "<html>Sign in"), "unavailable"),
        (answering(200, "<!DOCTYPE x [<!ENTITY a 'b'>]><response><result/></response>"), "unavailable"),
    ],
)  # fmt: skip
def test_a_refused_palo_alto_key_keeps_the_rest_of_the_poll(transport, state):
    clean = api_read(paloalto(), "panos", transport)
    assert clean["_vpn_clients"]["sessions"] is None
    assert clean["_vpn_clients"]["state"] == clean["api_read"]["state"] == state
    assert clean["health"]["cpu"] is not None


def test_an_unreachable_api_and_no_key():
    def lost(request):
        raise httpx.ConnectError("no route", request=request)

    clean = api_read(paloalto(), "panos", httpx.MockTransport(lost))
    assert clean["_vpn_clients"]["state"] == "unreachable"
    clean, _ = read(paloalto(), "panos")
    assert clean["_vpn_clients"] == {
        "source": "api",
        "state": "no_key",
        "complete": False,
        "sessions": None,
    }


def test_nobody_connected_is_an_empty_list():
    text = '<response status="success"><result/></response>'
    report = api_read(paloalto(), "panos", answering(text=text))["_vpn_clients"]
    assert report["sessions"] == [] and report["complete"]


def forti_api(missing=()):
    began = db.now() - 3600
    replies = {
        "/api/v2/monitor/vpn/ssl": [
            {
                "user_name": "dana",
                "remote_host": "198.51.100.24",
                "last_login_timestamp": began,
                "subsessions": [
                    {"aip": "10.212.134.200", "in_bytes": 100, "out_bytes": 200}
                ],
            },
            {"user_name": "web", "remote_host": "198.51.100.25", "subsessions": []},
        ],
        "/api/v2/monitor/vpn/ipsec": [
            {"name": "to-branch", "type": "automatic", "rgwy": "198.51.100.9"},
            {
                "name": "FCT_0",
                "parent": "FCT",
                "type": "dialup",
                "rgwy": "203.0.113.8",
                "username": "lee",
                "creation_time": 90,
                "incoming_bytes": 7,
                "outgoing_bytes": 8,
                "proxyid": [
                    {
                        "proxy_dst": [
                            {"subnet": "10.212.135.4/255.255.255.255", "port": 0}
                        ]
                    }
                ],
            },
            {
                "name": "Spoke_0",
                "type": "dialup",
                "rgwy": "203.0.113.9",
                "proxyid": [{"proxy_dst": [{"subnet": "10.50.0.0/255.255.0.0"}]}],
            },
        ],
    }

    def respond(request):
        if request.url.path in missing or request.url.path not in replies:
            return httpx.Response(403 if request.url.path in missing else 404)
        body = {"status": "success", "results": replies[request.url.path]}
        return httpx.Response(200, json=body)

    return httpx.MockTransport(respond)


def with_ssl_table(data):
    table = "1.3.6.1.4.1.12356.101.12.2.4.1."
    data.update(
        {
            table + "3.1.1": b"dana",
            table + "4.1.1": "198.51.100.24",
            table + "5.1.1": "10.212.134.200",
            table + "6.1.1": 360000,
            table + "7.1.1": 100,
            table + "8.1.1": 200,
        }
    )
    return data


def test_fortigate_users_over_the_rest_api():
    report = api_read(fortigate(), "fortigate", forti_api(), TOKEN)["_vpn_clients"]
    assert (report["source"], report["state"]) == ("api", "ok")
    found = {s["username"]: s for s in report["sessions"]}
    assert set(found) == {"dana", "web", "lee"}  # No branch, no spoke.
    assert (found["dana"]["ip"], found["dana"]["kind"]) == ("10.212.134.200", "SSL VPN")
    assert (found["lee"]["ip"], found["lee"]["group"]) == ("10.212.135.4", "FCT")
    assert (found["lee"]["kind"], found["lee"]["seconds"]) == ("IPsec", 90)
    assert found["web"]["kind"] == "SSL VPN (web)"


def test_fortigate_falls_back_to_its_ssl_vpn_table():
    data = with_ssl_table(fortigate())
    both = ("/api/v2/monitor/vpn/ssl", "/api/v2/monitor/vpn/ipsec")
    report = api_read(data, "fortigate", forti_api(both), TOKEN)["_vpn_clients"]
    assert (report["source"], report["state"]) == ("snmp", "denied")
    assert [s["username"] for s in report["sessions"]] == ["dana"]
    clean, _ = read(with_ssl_table(fortigate()), "fortigate")
    assert clean["_vpn_clients"]["state"] == "no_key"
    assert clean["_vpn_clients"]["sessions"][0]["public_ip"] == "198.51.100.24"


def with_asa_users(data, *names):
    table = "1.3.6.1.4.1.9.9.392.1.3.21.1."
    for n, name in enumerate(names, 1):
        index = ".".join(map(str, [len(name), *name.encode(), 4096 + n]))
        data.update(
            {
                f"{table}2.{index}": b"GroupPolicy_Staff",
                f"{table}6.{index}": 1200,
                f"{table}8.{index}": f"10.77.0.{n}",
                f"{table}10.{index}": "198.51.100.24",
                f"{table}11.{index}": 7,
                f"{table}18.{index}": b"Cisco AnyConnect VPN Agent for Windows 5.1.2.42",
                f"{table}20.{index}": b"Windows",
                f"{table}35.{index}": 1000,
                f"{table}36.{index}": 2000,
            }
        )
    return data


def test_asa_users_are_named_by_the_table_index():
    data = with_asa_users(asa(), "dana.reyes", "lee")
    # A site-to-site session in the same table is named by its peer.
    peer = ".".join(map(str, [11, *b"192.0.2.200", 9]))
    data["1.3.6.1.4.1.9.9.392.1.3.21.1.8." + peer] = "0.0.0.0"
    clean, _ = read(data, "asa")
    report = clean["_vpn_clients"]
    assert [(s["username"], s["ip"]) for s in report["sessions"]] == [
        ("dana.reyes", "10.77.0.1"),
        ("lee", "10.77.0.2"),
    ]
    first = report["sessions"][0]
    assert (first["kind"], first["group"]) == ("Cisco Secure Client", "GroupPolicy_Staff")  # fmt: skip
    assert (first["in_bytes"], first["out_bytes"]) == (1000, 2000)


def test_check_point_lists_addresses_and_watchguard_nothing():
    table = "1.3.6.1.4.1.2620.500.9000.1."
    data = system("1.3.6.1.4.1.2620.1.6.123.1.62", "Linux gw 4.18")
    for index, status in (("10.88.0.5.0", 3), ("10.88.0.6.0", 131)):
        data[f"{table}19.{index}"] = "198.51.100.24"
        data[f"{table}20.{index}"] = status
        data[f"{table}29.{index}"] = db.now() - 60
    clean, _ = read(data, "checkpoint")
    (only,) = clean["_vpn_clients"]["sessions"]
    assert (only["username"], only["ip"]) == (None, "10.88.0.5")
    clean, _ = read(watchguard(), "watchguard")
    assert clean["_vpn_clients"] is None if "_vpn_clients" in clean else True


# ------------------------------------------------------------ what a log line says

PANOS_LOG = (
    '<14>Dec 23 08:00:01 pa 1,2026/12/23 08:00:00,0123,GLOBALPROTECT,0,2817,2026/12/23 08:00:00,vsys1,{event},{stage},,IPSec,"corp\\dana",'
    "US,LT-114,198.51.100.24,0.0.0.0,10.99.0.10,0.0.0.0,guid,serial,6.2.4,Windows,"
    '"Microsoft Windows 11 Pro , 64-bit",1,,,,{status},,{seconds},,0,0,2026-12-23T08:00:00.000+01:00,,,,,,0,GP-Gateway'
)
LOGS = {
    "watchguard in": (
        '<142>Dec 23 08:00:00 FB (2026-12-23T07:00:00) sessiond[2]: msg_id="3E00-0002" SSL VPN user dana@Firebox-DB from 198.51.100.24 logged in assigned virtual IP is 10.66.0.2',
        ("up", "dana@Firebox-DB", "10.66.0.2", "198.51.100.24"),
    ),
    "watchguard out": (
        '<142>Dec 23 09:00:00 FB (2026-12-23T08:00:00) sessiond[2]: msg_id="3E00-0004" SSL VPN user dana@Firebox-DB from 198.51.100.24 logged out assigned virtual IP is 10.66.0.2',
        ("down", "dana@Firebox-DB", "10.66.0.2", "198.51.100.24"),
    ),
    "asa in": (
        "<164>Dec 23 2026 08:00:00: %ASA-4-722051: Group <Staff> User <dana> IP <198.51.100.24> IPv4 Address <10.77.0.1> IPv6 address <::> assigned to session",
        ("up", "dana", "10.77.0.1", "198.51.100.24"),
    ),
    "asa ike": (
        "<165>%ASA-5-713228: Group = Staff, Username = dana, IP = 198.51.100.24, Assigned private IP address 10.77.0.1 to remote user",
        ("up", "dana", "10.77.0.1", "198.51.100.24"),
    ),
    "asa out": (
        "<164>%FTD-4-113019: Group = Staff, Username = dana, IP = 198.51.100.24, Session disconnected. Session Type: SSL, Duration: 1h:01m:05s, Bytes xmt: 2000, Bytes rcv: 1000, Reason: User Requested",
        ("down", "dana", None, "198.51.100.24"),
    ),
    "panos in": (
        PANOS_LOG.format(event="gateway-connected", stage="connected", status="success", seconds=0),
        ("up", "corp\\dana", "10.99.0.10", "198.51.100.24"),
    ),
    "panos out": (
        PANOS_LOG.format(event="gateway-logout", stage="logout", status="success", seconds=3600),
        ("down", "corp\\dana", "10.99.0.10", "198.51.100.24"),
    ),
    "fortigate ssl": (
        '<190>date=2026-12-23 devid="FG60F" logid="0101039947" type="event" subtype="vpn" action="tunnel-up" tunneltype="ssl-tunnel" remip=198.51.100.24 tunnelip=10.212.134.200 user="dana" group="staff"',
        ("up", "dana", "10.212.134.200", "198.51.100.24"),
    ),
    "fortigate stats": (
        '<190>devid="FG60F" type="event" subtype="vpn" action="tunnel-stats" tunneltype="ipsec" remip=198.51.100.24 user="N/A" xauthuser="dana" xauthgroup="staff" assignip=10.212.135.4 duration=600 sentbyte=20 rcvdbyte=10',
        ("update", "dana", "10.212.135.4", "198.51.100.24"),
    ),
    "check point": (
        '<134>1 2026-12-23T08:00:00Z cp CheckPoint 1 - [action:"Log In"; origin:"192.0.2.1"; src:"198.51.100.24"; user:"Dana Reyes (dana)"; office_mode_ip:"10.88.0.5"; client_name:"Endpoint Security VPN"; os_name:"Windows"; product:"VPN-1 & FireWall-1"]',
        ("up", "Dana Reyes (dana)", "10.88.0.5", "198.51.100.24"),
    ),
}  # fmt: skip


@pytest.mark.parametrize("name", LOGS)
def test_every_vendors_log_names_who_connected(name):
    line, expected = LOGS[name]
    record = fw.parse(line)
    assert record["kind"] == "event"
    s = record["session"]
    assert (s["action"], s["username"], s["ip"], s["public_ip"]) == expected
    assert vc.who(s["username"]) == "dana"


def test_details_from_the_logs():
    out = fw.parse(LOGS["asa out"][0])["session"]
    assert (out["seconds"], out["in_bytes"], out["out_bytes"]) == (3665, 1000, 2000)
    assert (out["reason"], out["group"]) == ("User Requested", "Staff")
    pa = fw.parse(LOGS["panos in"][0])["session"]
    assert (pa["computer"], pa["client"], pa["group"]) == (
        "LT-114",
        "6.2.4",
        "GP-Gateway",
    )
    assert pa["os"] == "Windows Microsoft Windows 11 Pro , 64-bit"


@pytest.mark.parametrize(
    "line",
    [
        PANOS_LOG.format(event="gateway-connected", stage="", status="failure", seconds=0),
        PANOS_LOG.format(event="portal-auth", stage="login", status="success", seconds=0),
        '<190>devid="FG60F" type="event" subtype="vpn" action="tunnel-up" tunneltype="ipsec" remip=198.51.100.9 user="N/A" assignip=N/A vpntunnel="to-branch"',
        "<164>%ASA-4-113019: Group = 198.51.100.9, Username = 198.51.100.9, IP = 198.51.100.9, Session disconnected. Session Type: LAN-to-LAN, Duration: 1h:00m:00s, Bytes xmt: 1, Bytes rcv: 1, Reason: Idle Timeout",
        '<134>1 - cp CheckPoint 1 - [action:"Log In"; user:"admin"; product:"SmartConsole"; src:"192.0.2.9"]',
        '<134>1 - cp CheckPoint 1 - [action:"Log In"; user:"pc"; product:"Identity Awareness"; src:"192.0.2.9"]',
        "<38>sshd[1]: user VPN logged in",
        PANOS_LOG[:200],
        "<13>" + "VPN user a from " * 400 + " logged in",
    ],
)  # fmt: skip
def test_other_lines_are_not_client_vpn(line):
    assert not (fw.parse(line) or {}).get("session")


# ------------------------------------------------------------ sessions on the hub


def enroll(client, platform="panos", address="192.0.2.95", name="edge-vpn"):
    body = {"name": name, "address": address, "site": SITE, "platform": platform}
    made = client.post("/devices", json=body | {"username": "stratum", "password": PASSWORDS})  # fmt: skip
    assert made.status_code == 201, made.text
    return made.json()["id"]


def firewall(client, platform="panos"):
    site_with_firewall(client)
    return enroll(client, platform)


def user(name, ip, seconds=600, **more):
    return drivers.vpn_client(name, ip, seconds=seconds, **more)


def polled(uid, clients, platform="panos", source="api", state="ok", t=None, **more):
    report = {"source": source, "state": state, "sessions": clients}
    report["complete"] = more.get("complete", clients is not None)
    device = {"id": uid, "tenant": "default", "site": SITE, "platform": platform}
    with db.engine.begin() as c:
        vc.sync(c, device, report, t or db.now())


def logged(uid, *items, t=None):
    t = t or db.now()
    with db.engine.begin() as c:
        address = db.run(c, "SELECT address FROM devices WHERE id=:i", i=uid).scalar()
        listener = db.run(c, "SELECT id FROM firewalls WHERE address=:a", a=address).scalar()  # fmt: skip
        vc.log(c, "default", SITE, listener, list(items), t)


def line(action, username, ip, public="198.51.100.24", **more):
    return vc._item(action, username, ip, public, **more)


def shown(client, state="active", **more):
    return client.get("/vpn/clients", params={"state": state, **more}).json()["sessions"]  # fmt: skip


def test_a_poll_reaches_the_page_and_leaves_no_names_in_the_device(client):
    uid = firewall(client)
    clean = api_read(paloalto(), "panos", answering())
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET lease='L' WHERE id=:i", i=uid)
    poll.record({"id": uid, "lease": "L", "platform": "panos"}, clean)
    rows = shown(client)
    assert {r["who"] for r in rows} == {"dana.reyes", "sam"}
    dana = next(r for r in rows if r["who"] == "dana.reyes")
    assert (dana["firewall"], dana["device"], dana["ended"]) == ("edge-vpn", uid, None)
    assert dana["started_exact"] and 590 <= dana["seconds"] <= 620
    with db.engine.connect() as c:
        latest = db.run(c, "SELECT latest FROM devices WHERE id=:i", i=uid).scalar()
    assert "dana" not in latest and "_vpn_clients" not in latest
    page = client.get("/vpn/clients/overview").json()
    assert (page["connected"], page["users"], page["peak"]) == (2, 2, 2)
    (seen,) = [f for f in page["firewalls"] if f["id"] == uid]
    assert (seen["state"], seen["fresh"], seen["connected"]) == ("ok", True, 2)
    assert page["timeline"][-1]["connected"] == 2


def test_leaving_coming_back_and_failed_reads(client):
    uid, t = firewall(client), db.now() - 1000
    polled(uid, [user("dana", "10.99.0.10"), user("lee", "10.99.0.11")], t=t)
    # No list this time: nobody left.
    polled(uid, None, state="unreachable", t=t + 60)
    assert len(shown(client)) == 2
    # A cut list says nothing about who is missing.
    polled(uid, [user("dana", "10.99.0.10", 720)], t=t + 120, complete=False)
    assert len(shown(client)) == 2
    polled(uid, [user("dana", "10.99.0.10", 780)], t=t + 180)
    (dana,) = shown(client)
    assert dana["started"] == t - 600
    (lee,) = shown(client, "ended")
    assert (lee["who"], lee["ended"]) == ("lee", t + 180)
    # The same address and user, but connected later than last seen: a new session.
    polled(uid, [user("dana", "10.99.0.10", 10)], t=t + 400)
    # The address given to somebody else.
    polled(uid, [user("kim", "10.99.0.10", 5)], t=t + 460)
    assert [r["who"] for r in shown(client)] == ["kim"]
    assert sorted(r["who"] for r in shown(client, "ended")) == ["dana", "dana", "lee"]


def test_log_and_poll_make_one_session(client):
    uid, t = firewall(client, "checkpoint"), db.now() - 900
    polled(uid, [user(None, "10.88.0.5", 60)], "checkpoint", "snmp", t=t)
    assert shown(client)[0]["username"] is None
    logged(uid, line("up", "Dana Reyes (dana)", "10.88.0.5", computer="LT-114"), t=t + 5)  # fmt: skip
    polled(uid, [user(None, "10.88.0.5", 120)], "checkpoint", "snmp", t=t + 60)
    (row,) = shown(client)
    assert (row["who"], row["computer"], row["started"]) == ("dana", "LT-114", t - 60)
    # The sign-out arrives first; a poll that started before it does not bring it back.
    logged(uid, line("down", "Dana Reyes (dana)", "10.88.0.5", reason="Idle"), t=t + 70)
    polled(uid, [user(None, "10.88.0.5", 131)], "checkpoint", "snmp", t=t + 71)
    assert shown(client) == []
    (row,) = shown(client, "ended")
    assert (row["reason"], row["ended"]) == ("Idle", t + 70)


def test_fortigate_snmp_does_not_end_ipsec_users(client):
    uid, t = firewall(client, "fortigate"), db.now() - 900
    logged(uid, line("up", "lee", "10.212.135.4", kind="IPsec"), t=t)
    polled(uid, [user("dana", "10.212.134.200")], "fortigate", "snmp", "no_key", t=t + 300)  # fmt: skip
    polled(uid, [], "fortigate", "snmp", "no_key", t=t + 360)
    assert [r["who"] for r in shown(client)] == ["lee"]
    polled(uid, [], "fortigate", "api", t=t + 420)
    assert shown(client) == []


def test_sign_outs_without_an_address_and_without_a_start(client):
    uid, t = firewall(client, "asa"), db.now() - 900
    logged(uid, line("up", "dana", "10.77.0.1"), t=t)
    logged(uid, line("down", "DANA", None, seconds=60, in_bytes=5, out_bytes=6), t=t + 60)  # fmt: skip
    logged(uid, line("down", "dana", None, seconds=60), t=t + 61)  # The same, repeated.
    logged(uid, line("down", "lee", None, seconds=3600, reason="Idle Timeout"), t=t + 90)  # fmt: skip
    rows = {r["who"]: r for r in shown(client, "ended")}
    assert len(shown(client, "ended")) == 2
    assert (rows["dana"]["in_bytes"], rows["dana"]["ended"]) == (5, t + 60)
    assert (rows["lee"]["started"], rows["lee"]["ended"]) == (t + 90 - 3600, t + 90)
    # A late sign-out of the previous user leaves the new holder of the address alone.
    logged(uid, line("up", "kim", "10.77.0.1"), t=t + 100)
    logged(uid, line("down", "dana", "10.77.0.1"), t=t + 101)
    assert [r["who"] for r in shown(client)] == ["kim"]


def test_syslog_from_a_connector_reaches_the_page(client, monkeypatch, tmp_path):
    import connector_pki
    import connectors
    from test_tunnel import site_folder

    monkeypatch.setenv("CONNECTOR_HOST", "hub.example.net")
    connector_pki.hub_folder()
    uid = site_with_firewall(client)  # A firewall that only sends logs.
    code = client.post("/connectors", json=dict(PAIR, name="branch-2")).json()["code"]
    _, fingerprint = site_folder(tmp_path, connector_pki)
    session = connectors.authenticate(fingerprint, code)
    raw = {"source": "192.0.2.1", "raw": LOGS["watchguard in"][0], "transport": "udp"}
    site_exchange(session, dict(EMPTY, syslog=[raw]))
    (row,) = shown(client)
    assert (row["who"], row["ip"], row["source"], row["device"]) == ("dana", "10.66.0.2", uid, None)  # fmt: skip
    (seen,) = client.get("/vpn/clients/overview").json()["firewalls"]
    assert seen["logged"] and seen["connected"] == 1 and seen["device"] is None
    assert client.post(f"/firewalls/{uid}/remove").is_success
    assert shown(client) == [] and shown(client, "ended") == []


def test_search_filter_and_two_places(client):
    uid = firewall(client)
    two = enroll(client, "asa", "192.0.2.96", "edge-two")
    polled(uid, [user("CORP\\dana", "10.99.0.10", public_ip="198.51.100.24", computer="LT-114")])  # fmt: skip
    polled(two, [user("dana@corp.example", "10.77.0.1", public_ip="203.0.113.5"), user("a_b", "10.77.0.2")], "asa", "snmp")  # fmt: skip
    rows = {r["ip"]: r for r in shown(client)}
    assert rows["10.99.0.10"]["elsewhere"] == ["203.0.113.5"]
    assert rows["10.77.0.2"]["elsewhere"] == []
    assert len(shown(client, q="DANA")) == 2
    assert [r["ip"] for r in shown(client, q="lt-1")] == ["10.99.0.10"]
    assert [r["who"] for r in shown(client, q="_")] == ["a_b"]  # Not a wildcard.
    assert len(shown(client, firewall=two)) == 2
    assert len(shown(client, site="elsewhere")) == 0
    assert client.get("/vpn/clients?state=odd").status_code == 422
    page = client.get("/vpn/clients/overview").json()
    assert (page["connected"], page["users"]) == (3, 2)


def test_access_is_by_tenant_site_and_role(client):
    from fastapi import HTTPException

    uid = firewall(client)
    polled(uid, [user("dana", "10.99.0.10")])
    base = {"tenant": "default", "scope": "", "monitor_only": False}
    assert vc.listing(base)["total"] == 1
    assert vc.listing(base | {"tenant": "other"})["total"] == 0
    assert vc.overview(base | {"tenant": "other"})["firewalls"] == []
    assert vc.listing(base | {"scope": "elsewhere"})["total"] == 0
    with pytest.raises(HTTPException) as refused:
        vc.overview(base | {"scope": "elsewhere"}, SITE)
    assert refused.value.status_code == 403
    # Monitor-only: numbers, no names or addresses.
    with pytest.raises(HTTPException) as refused:
        vc.listing(base | {"monitor_only": True})
    assert refused.value.status_code == 403
    page = vc.overview(base | {"monitor_only": True})
    assert page["clients_hidden"] and page["connected"] == 1
    assert "dana" not in json.dumps(page) and "10.99.0.10" not in json.dumps(page)


def test_old_sessions_age_out_and_silent_ones_end(client):
    uid, t = firewall(client, "watchguard"), db.now()
    logged(uid, line("up", "dana", "10.66.0.2"), t=t - 2 * 86400)
    logged(uid, line("up", "lee", "10.66.0.3"), t=t - 200 * 86400)
    logged(uid, line("up", "kim", "10.66.0.4"), t=t - 60)
    assert [r["who"] for r in shown(client)] == ["kim"]  # Before the clean-up runs too.
    with db.engine.begin() as c:
        vc.prune(c, t)
    assert [r["who"] for r in shown(client)] == ["kim"]
    (dana,) = shown(client, "ended")
    assert (dana["who"], dana["ended"]) == ("dana", t - 2 * 86400)


def test_lookup_for_other_pages(client):
    uid, t = firewall(client), db.now()
    polled(uid, [user("CORP\\dana", "10.99.0.10", computer="LT-114")], t=t - 60)
    polled(uid, [], t=t)
    with db.engine.connect() as c:
        for ask in ({"ips": ["10.99.0.10"]}, {"who": "dana"}, {"computer": "lt-114"}):
            (row,) = vc.lookup(c, "default", SITE, **ask)
            assert row["ended"] == t and row["firewall"] == "edge-vpn"
        assert vc.lookup(c, "default") == [] and vc.lookup(c, "other", who="dana") == []


def test_removing_a_firewall_removes_its_users(client):
    uid = firewall(client)
    polled(uid, [user("dana", "10.99.0.10")])
    with db.engine.begin() as c:
        offboard.purge(c, uid)
    with db.engine.connect() as c:
        for table in ("vpn_sessions", "vpn_reads"):
            assert not db.run(c, f"SELECT COUNT(*) FROM {table}").scalar()


def test_palo_alto_takes_an_api_key(client):
    uid = firewall(client)
    edit = f"/devices/{uid}/edit"
    assert client.post(edit, json={"api_token": "not a key <key>"}).status_code == 422
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET until_at=0 WHERE id=:i", i=uid)
    made = client.post(edit, json={"api_token": KEY})
    assert made.is_success, made.text
    with db.engine.connect() as c:
        secret = db.run(c, "SELECT secret FROM devices WHERE id=:i", i=uid).scalar()
    assert json.loads(db.vault().decrypt(secret.encode()))[1] == PASSWORDS + "\n" + KEY
    assert KEY not in client.get("/audit").text


def test_the_worst_log_line_is_read_quickly():
    import time

    began = time.monotonic()
    for raw in (
        "<13>x VPN user " + "a " * 4000 + "logged in",
        "<13>" + "a-VPN " * 1300 + " logged ",
        "<13>%ASA-4-722051: " + "Group <a> User <b> IP <1.1.1.1> " * 200,
        "<13>%ASA-4-113019: " + "Group = a, Username = b, " * 300,
    ):
        assert not (fw.parse(raw) or {}).get("session")
    assert time.monotonic() - began < 1
