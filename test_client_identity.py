"""DHCP/DNS identities and the client drill-down (2026-12-19): fingerprints, DHCP
packet parsing, the server registry and its tokens, agent reports over HTTPS and
through the site connector, and what admins and viewers can read. Addresses are
documentation ranges only."""

import base64
import json

import pytest

import client_identity as ci
from test_app import login
from test_connectors import EMPTY, PAIR, SITE, prepare

WINDOWS_11 = [1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252]


@pytest.mark.parametrize(
    "args,os,category",
    [
        (
            {"vendor_class": "MSFT 5.0", "prl": WINDOWS_11},
            "Windows 10 or 11",
            "computer",
        ),
        ({"vendor_class": "android-dhcp-13"}, "Android 13", "phone"),
        ({"prl": "1,121,3,6,15,108,114,119,252"}, "iOS or iPadOS", "phone"),
        ({"prl": "1,121,3,6,15,108,114,119,252,95,44,46"}, "macOS", "computer"),
        (
            {"vendor_class": "Cisco Systems, Inc. IP Phone CP-8845"},
            "Cisco IP phone",
            "phone-voip",
        ),
        ({"hostname": "SEP0123456789AB"}, "Cisco IP phone", "phone-voip"),
        ({"hostname": "BRW0123456789AB"}, "Brother printer", "printer"),
        ({"vendor_class": "udhcp 1.36.1"}, "Embedded Linux (BusyBox)", "iot"),
        ({"mac": "da:a1:19:00:00:01"}, "Phone, tablet or laptop", "phone"),
    ],
)
def test_fingerprints(args, os, category):
    found = ci.fingerprint(**args)
    assert (found["os"], found["category"]) == (os, category)
    assert 0 < found["confidence"] <= 95 and found["evidence"]


def test_fingerprint_agreement_and_conflict():
    alone = ci.fingerprint(vendor_class="MSFT 5.0")
    both = ci.fingerprint(
        vendor_class="MSFT 5.0", prl=WINDOWS_11, hostname="DESKTOP-AB12CD3"
    )
    assert both["confidence"] > alone["confidence"] and both["os"] == "Windows 10 or 11"
    # A host name that says iPhone with a Windows request list lowers confidence.
    mixed = ci.fingerprint(prl=WINDOWS_11, hostname="iPhone")
    assert mixed["confidence"] < ci.fingerprint(prl=WINDOWS_11)["confidence"]
    assert ci.fingerprint() == {
        "os": None,
        "category": None,
        "confidence": 0,
        "evidence": [],
    }
    # A universal MAC with nothing else is unknown, not guessed.
    assert ci.fingerprint(mac="00:11:22:33:44:55")["os"] is None


def test_values():
    assert ci.mac_text("AA-BB-CC-DD-EE-01") == "aa:bb:cc:dd:ee:01"
    assert ci.mac_text("aabbccddee01") == "aa:bb:cc:dd:ee:01"
    for bad in (
        "",
        "ff:ff:ff:ff:ff:ff",
        "00:00:00:00:00:00",
        "aa:bb",
        "zz:bb:cc:dd:ee:ff",
    ):
        assert ci.mac_text(bad) is None
    assert ci.randomized("da:a1:19:00:00:01") and not ci.randomized("00:11:22:33:44:55")
    assert ci.ip_text("192.0.2.5") == "192.0.2.5"
    assert ci.ip_text("127.0.0.1") is None and ci.ip_text("2001:db8::1") is None
    assert (
        ci.host_text("Laptop-7.") == "laptop-7"
        or ci.host_text("Laptop-7.") == "Laptop-7"
    )
    assert ci.host_text("<script>") is None and ci.host_text("a..b") is None


def test_packets():
    data = ci.make_packet(
        "aa:bb:cc:dd:ee:10",
        kind=3,
        hostname="desk-10",
        prl=WINDOWS_11,
        vendor="MSFT 5.0",
        requested="192.0.2.50",
    )
    assert ci.packet(data) == {
        "mac": "aa:bb:cc:dd:ee:10",
        "ip": "192.0.2.50",
        "hostname": "desk-10",
        "vendor_class": "MSFT 5.0",
        "user_class": None,
        "prl": ",".join(map(str, WINDOWS_11)),
        "message": "request",
    }
    # Server replies (OFFER/ACK), truncated or malformed packets are ignored.
    assert ci.packet(ci.make_packet("aa:bb:cc:dd:ee:10", kind=2)) is None
    assert ci.packet(data[:200]) is None
    assert ci.packet(data[:-3] + bytes([12, 40, 65])) is None
    assert ci.packet(b"\x02" + data[1:]) is None


def site(client):
    login(client)
    assert client.post(
        "/organizations/current", json={"name": "Main", "networks": "192.0.2.0/24"}
    ).is_success
    assert client.post(
        "/sites", json={"name": SITE, "networks": "192.0.2.0/25"}
    ).is_success


def add_server(client, address="192.0.2.5"):
    answer = client.post(
        "/dhcp-servers", json={"site": SITE, "name": "dc01", "address": address}
    )
    assert answer.is_success, answer.text
    return answer.json()


def report(client, token, body, **headers):
    return client.post(
        "/dhcp/report",
        content=json.dumps(body),
        headers={
            "Authorization": "Bearer " + token,
            "Content-Type": "application/json",
            **headers,
        },
    )


LEASES = {
    "agent": "1.0.0",
    "scopes": ["192.0.2.0"],
    "leases": [
        {
            "ip": "192.0.2.50",
            "mac": "AA-BB-CC-DD-EE-10",
            "hostname": "DESKTOP-AB12CD3",
            "state": "Active",
            "expires": 4102444800,
            "scope": "192.0.2.0",
            "vendor_class": "MSFT 5.0",
        },
        {
            "ip": "192.0.2.51",
            "mac": "aabbccddee11",
            "hostname": "Pixel-7",
            "state": "Active",
            "vendor_class": "android-dhcp-14",
        },
        {"ip": "192.0.2.52", "mac": "not-a-mac", "hostname": "skipped"},
    ],
    "names": [
        {"name": "desktop-ab12cd3.corp.example.", "ip": "192.0.2.50"},
        {"name": "bad name", "ip": "192.0.2.50"},
    ],
}


def test_registry_and_tokens(client):
    site(client)
    for bad in (
        {"site": SITE, "name": "far", "address": "198.51.100.5"},  # outside the site
        {"site": SITE, "name": "<b>", "address": "192.0.2.6"},
        {"site": SITE, "name": "v6", "address": "2001:db8::1"},
    ):
        assert client.post("/dhcp-servers", json=bad).status_code == 422
    server = add_server(client)
    assert server["token"].startswith("sdhcp_")
    assert (
        client.post(
            "/dhcp-servers",
            json={"site": SITE, "name": "again", "address": "192.0.2.5"},
        ).status_code
        == 409
    )
    listing = client.get("/dhcp-servers").json()["servers"]
    assert [s["name"] for s in listing] == ["dc01"]
    assert listing[0]["token_hint"] == server["token"][-4:]
    assert "token_hash" not in listing[0] and server["token"] not in json.dumps(listing)
    # A wrong token, no token or the console header missing are refused.
    assert report(client, "sdhcp_wrong-token-1234567890", LEASES).status_code == 401
    assert client.post("/dhcp/report", json=LEASES).status_code == 401
    assert (
        report(client, server["token"], LEASES, **{"X-Stratum": ""}).status_code == 403
    )
    assert report(client, server["token"], LEASES).is_success
    # A new token replaces the old one at once.
    fresh = client.post(f"/dhcp-servers/{server['id']}/token").json()["token"]
    assert report(client, server["token"], LEASES).status_code == 401
    assert report(client, fresh, LEASES).is_success
    # Viewers cannot manage servers.
    login(client, "viewer")
    assert client.get("/dhcp-servers").status_code == 403
    assert client.post(f"/dhcp-servers/{server['id']}/remove").status_code == 403


def test_https_report_fills_clients_and_drill_down(client):
    site(client)
    server = add_server(client)
    answer = report(client, server["token"], LEASES)
    assert answer.json()["leases"] == 2 and answer.json()["names"] == 1
    # Malformed reports are refused with a plain reason, not stored.
    bad = report(client, server["token"], {"leases": "nope"})
    assert bad.status_code == 422 and "leases" in bad.json()["detail"]

    known = client.get("/clients/identities?site=" + SITE).json()
    assert known["servers"] == 1
    by_mac = {i["mac"]: i for i in known["identities"]}
    desk = by_mac["aa:bb:cc:dd:ee:10"]
    assert desk["ip"] == "192.0.2.50" and desk["hostname"] == "DESKTOP-AB12CD3"
    assert desk["dns"] == "desktop-ab12cd3.corp.example"
    assert desk["os"] == "Windows" and desk["category"] == "computer" and desk["active"]
    assert by_mac["aa:bb:cc:dd:ee:11"]["os"] == "Android 14"

    # A later report with a new IP keeps the vendor class and recomputes nothing away.
    moved = {
        "leases": [{"ip": "192.0.2.60", "mac": "aa:bb:cc:dd:ee:10", "state": "Active"}]
    }
    assert report(client, server["token"], moved).is_success
    detail = client.post(
        "/clients/detail", json={"site": SITE, "mac": "aa:bb:cc:dd:ee:10"}
    ).json()
    identity = detail["identity"]
    assert detail["ip"] == "192.0.2.60" and identity["vendor_class"] == "MSFT 5.0"
    assert identity["hostname"] == "DESKTOP-AB12CD3" and identity["server"] == "dc01"
    assert identity["evidence"] and identity["category_label"] == "Computer"
    assert detail["traffic"]["totals"] == [] and detail["suspicious"] == []

    # Firewall traffic and DNS lookups for the client's IP show up in its drill-down.
    import db

    with db.engine.begin() as c:
        for dst, port, action, hits, size in (
            ("198.51.100.7", 443, "allow", 5, 9000),
            ("198.51.100.9", 25, "block", 2, 0),
        ):
            db.run(
                c,
                """INSERT INTO firewall_flows(tenant,site,firewall,bucket,src,dst,dport,proto,action,hits,bytes)
                VALUES('default',:s,'fw',:b,'192.0.2.60',:d,:p,'tcp',:a,:h,:y)""",
                s=SITE,
                b=db.now() - db.now() % 600,
                d=dst,
                p=port,
                a=action,
                h=hits,
                y=size,
            )
        db.run(
            c,
            """INSERT INTO firewall_dns(tenant,site,firewall,bucket,client,name,qtype,blocked,hits)
            VALUES('default',:s,'fw',:b,'192.0.2.60','updates.example.com','A',0,4)""",
            s=SITE,
            b=db.now() - db.now() % 600,
        )
    detail = client.post(
        "/clients/detail", json={"site": SITE, "ip": "192.0.2.60"}
    ).json()
    totals = {t["action"]: t["hits"] for t in detail["traffic"]["totals"]}
    assert totals == {"allow": 5, "block": 2}
    assert detail["traffic"]["destinations"][0]["address"] == "198.51.100.7"
    assert detail["lookups"][0]["name"] == "updates.example.com"
    assert detail["identity"]["hostname"] == "DESKTOP-AB12CD3"

    # Viewers: shortened MACs, lookups by IP only, no MAC-addressed reads.
    login(client, "viewer")
    seen = client.get("/clients/identities?site=" + SITE).json()["identities"]
    assert all(i["mac"].startswith("••") for i in seen)
    view = client.post(
        "/clients/detail", json={"site": SITE, "mac": "aa:bb:cc:dd:ee:10"}
    )
    assert view.status_code == 422
    view = client.post(
        "/clients/detail", json={"site": SITE, "ip": "192.0.2.60"}
    ).json()
    assert (
        view["identity"]["mac"].startswith("••") and view["identity"]["os"] == "Windows"
    )

    # Removing the server removes what it reported.
    login(client)
    assert client.post(f"/dhcp-servers/{server['id']}/remove").is_success
    assert client.get("/clients/identities?site=" + SITE).json() == {
        "identities": [],
        "servers": 0,
    }


def test_reports_through_the_site_connector(client, monkeypatch, tmp_path):
    import connector_hub as hub
    import connector_pki
    import connectors
    from test_tunnel import site_folder

    monkeypatch.setenv("CONNECTOR_HOST", "hub.example.net")
    connector_pki.hub_folder()
    prepare(client)
    add_server(client)
    code = client.post("/connectors", json=dict(PAIR, name="branch-2")).json()["code"]
    _, fingerprint = site_folder(tmp_path, connector_pki)
    session = connectors.authenticate(fingerprint, code)

    def line(body, app="stratum-dhcp"):
        return f"<134>1 2026-12-19T18:00:00.000Z dc01 {app} - report - {body}"

    agent = json.dumps({"agent": "1.0.0", "leases": LEASES["leases"][:1]})
    names = json.dumps({"agent": "1.0.0", "names": LEASES["names"][:1]})
    spoofed = json.dumps({"leases": [{"ip": "192.0.2.99", "mac": "aa:bb:cc:dd:ee:99"}]})
    packet = base64.b64encode(
        ci.make_packet(
            "aa:bb:cc:dd:ee:10", kind=3, prl=WINDOWS_11, requested="192.0.2.50"
        )
    ).decode()
    records = [
        {"source": "192.0.2.5", "raw": line(agent), "transport": "tls"},
        {"source": "192.0.2.5", "raw": line(names), "transport": "tls"},
        # Leases from an address that is not a registered DHCP server are dropped.
        {"source": "192.0.2.20", "raw": line(spoofed), "transport": "tls"},
        # A relayed client request adds its parameter request list (option 55).
        {
            "source": "192.0.2.1",
            "raw": line(packet, "stratum-dhcp-packet"),
            "transport": "udp",
        },
        {
            "source": "192.0.2.20",
            "raw": "<187>%LINK-3-UPDOWN: Interface Gi1/0/1, changed state to down",
            "transport": "udp",
        },
    ]
    hub.exchange(session, dict(EMPTY, syslog=records))

    known = {
        i["mac"]: i for i in client.get("/clients/identities").json()["identities"]
    }
    assert set(known) == {"aa:bb:cc:dd:ee:10"}
    desk = known["aa:bb:cc:dd:ee:10"]
    assert desk["dns"] == "desktop-ab12cd3.corp.example"
    # Vendor class from the agent plus option 55 from the packet: Windows 10 or 11.
    assert desk["os"] == "Windows 10 or 11" and desk["confidence"] >= 85
    servers = client.get("/dhcp-servers").json()["servers"]
    assert servers[0]["via"] == "connector" and servers[0]["current"]
    # Agent lines never reach switch syslog; the switch's line does.
    messages = client.get("/syslog/messages?severity=7").json()["messages"]
    assert [m["source"] for m in messages] == ["192.0.2.20"]
