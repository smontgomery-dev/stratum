"""Firewall syslog (2026-12-19): parsers for common firewalls, the hub intake
that routes a registered firewall's lines away from switch syslog, and the
Monitor > Firewall API. Sample lines use documentation addresses only."""

import pytest

import firewall_logs as fw
from conftest import site_exchange
from test_connectors import EMPTY, PAIR, SITE, prepare

TRAFFIC = {
    # name: (line, action, proto, src, dst, dport, bytes)
    "pfsense": (
        "<134>Dec 19 05:00:00 fw filterlog[123]: 5,,,1000000103,igb1,match,block,in,4,0x0,,64,1234,0,DF,6,tcp,60,192.0.2.10,198.51.100.7,51515,443,0,S,1234567,,64240,,mss",
        "block",
        "tcp",
        "192.0.2.10",
        "198.51.100.7",
        443,
        0,
    ),
    "opnsense udp": (
        "<134>Dec 19 05:00:00 fw filterlog[123]: 77,,,1700000000,igb0,match,pass,out,4,0x0,,64,0,0,DF,17,udp,73,192.0.2.10,198.51.100.53,40000,53,53",
        "allow",
        "udp",
        "192.0.2.10",
        "198.51.100.53",
        53,
        0,
    ),
    "pfsense ipv6": (
        "<134>Dec 19 05:00:00 fw filterlog[1]: 9,,,1000,igb1,match,pass,out,6,0x00,0x00000,64,tcp,6,40,2001:db8::10,2001:db8:1::5,40000,443,0,S,1,,64800,,mss",
        "allow",
        "tcp",
        "2001:db8::10",
        "2001:db8:1::5",
        443,
        0,
    ),
    "unifi iptables": (
        "<4>Dec 19 05:00:00 gw kernel: [WAN_LOCAL-default-D]IN=eth8 OUT= MAC=aa SRC=203.0.113.9 DST=192.0.2.1 LEN=40 TOS=0x00 PREC=0x00 TTL=244 ID=1 PROTO=TCP SPT=4444 DPT=22 WINDOW=1024 RES=0x00 SYN URGP=0",
        "block",
        "tcp",
        "203.0.113.9",
        "192.0.2.1",
        22,
        0,
    ),
    "mikrotik": (
        "<134>firewall,info forward: in:bridge out:ether1, src-mac aa:bb:cc:dd:ee:ff, proto TCP (SYN), 192.0.2.10:51515->198.51.100.7:443, len 60",
        "allow",
        "tcp",
        "192.0.2.10",
        "198.51.100.7",
        443,
        0,
    ),
    "asa deny": (
        '<166>Dec 19 2026 05:00:00: %ASA-4-106023: Deny tcp src outside:203.0.113.9/4444 dst inside:192.0.2.10/3389 by access-group "outside_in" [0x0, 0x0]',
        "block",
        "tcp",
        "203.0.113.9",
        "192.0.2.10",
        3389,
        0,
    ),
    "asa built": (
        "<166>%ASA-6-302013: Built outbound TCP connection 123 for outside:198.51.100.7/443 (198.51.100.7/443) to inside:192.0.2.10/51515 (203.0.113.1/51515)",
        "allow",
        "tcp",
        "192.0.2.10",
        "198.51.100.7",
        443,
        0,
    ),
    "asa teardown": (
        "<166>%ASA-6-302014: Teardown TCP connection 123 for outside:198.51.100.7/443 to inside:192.0.2.10/51515 duration 0:00:30 bytes 12345 TCP FINs",
        "allow",
        "tcp",
        "192.0.2.10",
        "198.51.100.7",
        443,
        12345,
    ),
    "palo alto": (
        "<14>Dec 19 05:00:00 pa 1,2026/12/19 05:00:00,0123,TRAFFIC,end,2561,2026/12/19 05:00:00,192.0.2.10,198.51.100.7,203.0.113.1,198.51.100.7,allow-web,,,ssl,vsys1,trust,untrust,ethernet1/2,ethernet1/1,fwd,2026/12/19 05:00:00,1,1,51515,443,1,443,0x0,tcp,allow,5000,2000,3000,10,2026/12/19 04:59:00,30,any,0,1,0x0,10.0.0.0-10.255.255.255,United States,0,5,5,tcp-fin",
        "allow",
        "tcp",
        "192.0.2.10",
        "198.51.100.7",
        443,
        5000,
    ),
    "fortigate": (
        '<189>date=2026-12-19 time=05:00:00 devname="FGT" devid="FG100F" logid="0000000013" type="traffic" subtype="forward" level="notice" srcip=192.0.2.10 srcport=51515 dstip=198.51.100.7 dstport=443 proto=6 action="accept" policyid=1 sentbyte=1000 rcvdbyte=2000 service="HTTPS"',
        "allow",
        "tcp",
        "192.0.2.10",
        "198.51.100.7",
        443,
        3000,
    ),
    "fortigate deny": (
        '<189>devid="FG100F" logid="0000000013" type="traffic" subtype="forward" srcip=192.0.2.11 dstip=198.51.100.9 dstport=23 proto=6 action="deny"',
        "block",
        "tcp",
        "192.0.2.11",
        "198.51.100.9",
        23,
        0,
    ),
    "sonicwall": (
        '<134>id=firewall sn=0017C5 time="2026-12-19 05:00:00" fw=203.0.113.1 pri=6 c=1024 m=537 msg="Connection Closed" src=192.0.2.10:51515:X0 dst=198.51.100.7:443:X1 proto=tcp/https sent=1000 rcvd=2000',
        "allow",
        "tcp",
        "192.0.2.10",
        "198.51.100.7",
        443,
        3000,
    ),
    "sophos": (
        '<30>device="SFW" log_type="Firewall" log_component="Firewall Rule" status="Allow" src_ip="192.0.2.10" dst_ip="198.51.100.7" protocol="TCP" src_port=51515 dst_port=443 sent_bytes=100 recv_bytes=200',
        "allow",
        "tcp",
        "192.0.2.10",
        "198.51.100.7",
        443,
        300,
    ),
    "meraki": (
        "<134>1 1766120400.1 MX flows src=192.0.2.10 dst=198.51.100.7 mac=AA:BB:CC:DD:EE:01 protocol=tcp sport=51515 dport=443 pattern: allow all",
        "allow",
        "tcp",
        "192.0.2.10",
        "198.51.100.7",
        443,
        0,
    ),
}

LEASES = {
    "isc dhcpd": (
        "<30>Dec 19 05:00:00 fw dhcpd[1]: DHCPACK on 192.0.2.52 to aa:bb:cc:dd:ee:03 (printer) via igb1",
        "192.0.2.52",
        "aa:bb:cc:dd:ee:03",
        "printer",
    ),
    "dnsmasq": (
        "<30>Dec 19 05:00:00 gw dnsmasq-dhcp[1]: DHCPACK(br0) 192.0.2.53 aa:bb:cc:dd:ee:04 phone",
        "192.0.2.53",
        "aa:bb:cc:dd:ee:04",
        "phone",
    ),
    "fortigate": (
        '<189>devid="FG100F" logid="0100026001" type="event" subtype="system" msg="DHCP Ack log" dhcp_msg="Ack" mac="AA:BB:CC:DD:EE:01" ip=192.0.2.50 hostname="laptop-1" lease=86400',
        "192.0.2.50",
        "aa:bb:cc:dd:ee:01",
        "laptop-1",
    ),
    "meraki": (
        "<134>1 1766120400.1 MX events dhcp lease of ip 192.0.2.51 from server mac 00:11:22:33:44:55 for client mac AA:BB:CC:DD:EE:02 from router 192.0.2.1 on subnet 255.255.255.0 with dns 192.0.2.1",
        "192.0.2.51",
        "aa:bb:cc:dd:ee:02",
        None,
    ),
}

DNS = {
    "dnsmasq": (
        "<30>Dec 19 05:00:00 gw dnsmasq[1]: query[A] example.org from 192.0.2.10",
        "example.org",
        "192.0.2.10",
        False,
    ),
    "dnsmasq blocked": (
        "<30>Dec 19 05:00:00 gw dnsmasq[1]: config ads.example.net is 0.0.0.0",
        "ads.example.net",
        None,
        True,
    ),
    "unbound": (
        "<30>Dec 19 05:00:00 fw unbound[1]: [1:0] info: 192.0.2.10 example.com. A IN",
        "example.com",
        "192.0.2.10",
        False,
    ),
    "fortigate": (
        '<189>devid="FG100F" logid="1501054802" type="utm" subtype="dns" srcip=192.0.2.10 dstip=192.0.2.1 qname="example.com" qtype="A" action="pass"',
        "example.com",
        "192.0.2.10",
        False,
    ),
}


@pytest.mark.parametrize("name", TRAFFIC)
def test_traffic_lines(name):
    line, action, proto, src, dst, dport, size = TRAFFIC[name]
    record = fw.parse(line)
    assert record["kind"] == "traffic"
    assert (record["action"], record["proto"], record["src"], record["dst"]) == (
        action,
        proto,
        src,
        dst,
    )
    assert (record["dport"], record["bytes"]) == (dport, size)


@pytest.mark.parametrize("name", LEASES)
def test_dhcp_lines(name):
    line, ip, mac, host = LEASES[name]
    record = fw.parse(line)
    assert record["kind"] == "dhcp"
    assert (record["ip"], record["mac"], record["hostname"]) == (ip, mac, host)


@pytest.mark.parametrize("name", DNS)
def test_dns_lines(name):
    line, qname, client, blocked = DNS[name]
    record = fw.parse(line)
    assert record["kind"] == "dns"
    assert (record["name"], record["client"], record["blocked"]) == (
        qname,
        client,
        blocked,
    )


def test_events_noise_and_hostile_lines():
    auth = fw.parse(
        "<38>Dec 19 05:00:00 fw sshd[1]: Failed password for root from 203.0.113.9 port 4444 ssh2"
    )
    assert auth["kind"] == "event" and auth["category"] == "auth"
    assert fw.parse("<30>Dec 19 05:00:00 fw cron[1]: (root) CMD (run-parts)") is None
    # Malformed or hostile lines never raise: the exchange must survive anything.
    for line in (
        "",
        b"\xff\xfe\x00",
        "%ASA-6-302013: Built outbound TCP connection",
        "%ASA-6-302014: Teardown TCP connection 1 for a:b to c:d bytes x",
        "filterlog: " + "," * 5000,
        "1,2,3,TRAFFIC,end," + "x," * 100,
        'devid="x" type="traffic" srcip=999.1.1.1 dstip=1.2.3.4 dstport=99999',
        "SRC=1.2.3.4 DST=" + "9" * 9000,
        "DHCPACK on 192.0.2.300 to zz:zz",
        None,
        12345,
    ):
        fw.parse(line)


def site_with_firewall(client):
    prepare(client)
    added = client.post(
        "/firewalls",
        json={
            "site": SITE,
            "name": "Edge",
            "address": "192.0.2.1",
            "vendor": "pfsense",
        },
    )
    assert added.is_success, added.text
    return added.json()["id"]


def test_firewall_registry_rules(client):
    uid = site_with_firewall(client)
    # Inside the site, once per address, IPv4 only, a sane name.
    duplicate = {"site": SITE, "name": "Again", "address": "192.0.2.1"}
    assert client.post("/firewalls", json=duplicate).status_code == 409
    outside = {"site": SITE, "name": "Far", "address": "198.51.100.1"}
    assert client.post("/firewalls", json=outside).status_code == 422
    other_site = {"site": SITE, "name": "Other", "address": "192.0.2.200"}
    assert client.post("/firewalls", json=other_site).status_code == 422
    for bad in (
        {"site": SITE, "name": "<script>", "address": "192.0.2.2"},
        {"site": SITE, "name": "v6", "address": "2001:db8::1"},
        {"site": SITE, "name": "Odd", "address": "192.0.2.2", "vendor": "evil"},
    ):
        assert client.post("/firewalls", json=bad).status_code == 422
    assert client.post(
        "/firewalls", json=dict(duplicate, site="nowhere", address="192.0.2.3")
    ).status_code in (403, 404)
    listing = client.get("/firewalls").json()
    assert [f["id"] for f in listing["firewalls"]] == [uid]
    assert "pfsense" in listing["vendors"]
    with fw.db.engine.connect() as c:
        assert fw.addresses(c, "default", SITE) == ["192.0.2.1/32"]
    assert client.post(f"/firewalls/{uid}/remove").is_success
    assert client.get("/firewalls").json()["firewalls"] == []
    assert client.post(f"/firewalls/{uid}/remove").status_code == 404


def test_firewall_lines_flow_from_connector_to_dashboard(client, monkeypatch, tmp_path):
    import connector_pki
    import connectors
    from test_tunnel import site_folder

    monkeypatch.setenv("CONNECTOR_HOST", "hub.example.net")
    connector_pki.hub_folder()
    uid = site_with_firewall(client)
    code = client.post("/connectors", json=dict(PAIR, name="branch-2")).json()["code"]
    _, fingerprint = site_folder(tmp_path, connector_pki)
    session = connectors.authenticate(fingerprint, code)

    # The hub tells the connector which addresses are firewalls.
    reply = site_exchange(session, dict(EMPTY, config=None))
    assert reply["config"]["firewalls"] == ["192.0.2.1/32"]

    lines = [TRAFFIC[name][0] for name in ("pfsense", "opnsense udp")] * 3
    lines += [LEASES["isc dhcpd"][0], DNS["unbound"][0], DNS["dnsmasq blocked"][0]]
    lines += ["<38>sshd[1]: Failed password for root from 203.0.113.9 port 4444 ssh2"]
    forti = (
        '<189>devid="FG60F" type="traffic" subtype="forward" srcip=192.0.2.44 '
        'dstip=198.51.100.80 dstport=443 proto=6 action="close" sentbyte=4000 '
        'rcvdbyte=900000 service="HTTPS" {}'
    )
    lines += [
        forti.format('app="YouTube" appcat="Video/Audio" hostname="video.example.com"'),
        forti.format('dstinetsvc="Example-Web"'),
    ]
    records = [
        {"source": "192.0.2.1", "raw": line, "transport": "udp"} for line in lines
    ]
    # A switch line in the same batch still goes to switch syslog.
    records.append(
        {
            "source": "192.0.2.20",
            "raw": "<187>%LINK-3-UPDOWN: Interface Gi1/0/1, changed state to down",
            "transport": "udp",
        }
    )
    site_exchange(session, dict(EMPTY, syslog=records))

    summary = client.get("/firewalls/summary?hours=1").json()
    totals = {t["action"]: t["hits"] for t in summary["totals"]}
    assert totals == {"block": 3, "allow": 5}
    assert summary["clients"][0]["address"] == "192.0.2.10"
    # By volume: the client that moved the most bytes, where to, and with what.
    assert summary["talkers"][0] == {
        "address": "192.0.2.44",
        "hits": 2,
        "bytes": 1808000,
        "destinations": 1,
    }
    assert summary["top_destinations"][0]["address"] == "198.51.100.80"
    assert summary["destination_names"] == {"198.51.100.80": "Example-Web"}
    assert summary["applications"] == [
        {"name": "HTTPS", "source": "service", "hits": 1, "bytes": 904000},
        {"name": "YouTube", "source": "app", "hits": 1, "bytes": 904000},
    ]
    assert summary["ports"][0]["port"] == 53
    assert summary["blocked"][0]["port"] == 443
    assert {d["name"] for d in summary["domains"]} == {"example.com", "ads.example.net"}
    assert [d["name"] for d in summary["blocked_domains"]] == ["ads.example.net"]
    assert summary["leases"][0]["hostname"] == "printer"
    assert summary["events"][0]["category"] == "auth"
    listing = client.get("/firewalls").json()["firewalls"][0]
    assert listing["messages"] == len(lines) and listing["last_seen"]
    assert listing["connector"] is True
    # The firewall's lines never reach switch syslog; the switch's line does.
    messages = client.get("/syslog/messages?severity=7").json()["messages"]
    assert [m["source"] for m in messages] == ["192.0.2.20"]
    # Filtering by firewall and by a site the user cannot see.
    assert client.get(f"/firewalls/summary?firewall={uid}").json()["totals"]
    assert not client.get("/firewalls/summary?firewall=nope").json()["totals"]
    leases = client.get("/firewalls/leases").json()["leases"]
    assert leases[0]["mac"] == "aa:bb:cc:dd:ee:03"


def test_a_polled_firewall_also_accepts_its_logs(client):
    """Adding a firewall on Devices registers it for syslog as well."""
    site_with_firewall(client)
    body = {
        "name": "edge-fw-01",
        "address": "192.0.2.77",
        "site": SITE,
        "platform": "fortigate",
        "username": "stratum",
        "password": "authentication-pw\nprivacy-password",
    }
    assert client.post("/devices", json=body).status_code == 201
    found = [
        f
        for f in client.get("/firewalls").json()["firewalls"]
        if f["address"] == "192.0.2.77"
    ]
    assert [(f["name"], f["vendor"]) for f in found] == [("edge-fw-01", "fortigate")]


def test_edit_a_device_in_place(client):
    """Name, address and sign-in change without deleting the device."""
    import json

    import api
    import db

    site_with_firewall(client)
    body = {
        "name": "edge-fw-02",
        "address": "192.0.2.78",
        "site": SITE,
        "platform": "fortigate",
        "username": "stratum;port=1161",
        "password": "authentication-pw\nprivacy-password",
    }
    uid = client.post("/devices", json=body).json()["id"]

    def stored():
        with db.engine.connect() as c:
            row = db.run(
                c, "SELECT name,address,secret,due FROM devices WHERE id=:i", i=uid
            ).one()
        return row, json.loads(api.vault().decrypt(row.secret.encode()))

    assert client.post(f"/devices/{uid}/edit", json={}).json() == {"changed": []}
    # A new password alone keeps the user and its options.
    changed = client.post(
        f"/devices/{uid}/edit", json={"password": "new-auth-pw\nnew-priv-pw"}
    )
    assert changed.json() == {"changed": ["password"]}
    row, secret = stored()
    assert secret == ["stratum;port=1161", "new-auth-pw\nnew-priv-pw"] and row.due == 0
    # A new user keeps the stored options and password. The log registration is renamed with it.
    changed = client.post(
        f"/devices/{uid}/edit",
        json={"name": "edge-fw-main", "address": "192.0.2.79", "username": "monitor"},
    )
    assert changed.json() == {"changed": ["name", "address", "username"]}
    row, secret = stored()
    assert (row.name, row.address) == ("edge-fw-main", "192.0.2.79")
    assert secret == ["monitor;port=1161", "new-auth-pw\nnew-priv-pw"]
    logs = {
        f["address"]: f["name"] for f in client.get("/firewalls").json()["firewalls"]
    }
    # The log registration takes the new name and keeps the address the logs come from.
    assert logs.get("192.0.2.78") == "edge-fw-main" and "192.0.2.79" not in logs
    # Outside the site's networks, a taken address, a bad name and an unknown device are refused.
    assert (
        client.post(
            f"/devices/{uid}/edit", json={"address": "198.51.100.9"}
        ).status_code
        == 422
    )
    assert (
        client.post(f"/devices/{uid}/edit", json={"name": "bad name"}).status_code
        == 422
    )
    assert client.post("/devices/nope/edit", json={"name": "x"}).status_code == 404
    other = client.post(
        "/devices", json=dict(body, name="second", address="192.0.2.80")
    )
    assert other.status_code == 201
    assert (
        client.post(f"/devices/{uid}/edit", json={"name": "second"}).status_code == 409
    )
    # The response and the audit trail never carry the secret.
    assert "new-auth-pw" not in changed.text


# ------------------------------------------------ the tabs of the log page

FORTI = '<185>date=2026-12-23 time=20:10:11 devname="FG60F" devid="FGT60FTK00000000" '
EVENTS = {
    # name: (line, expected fields)
    "fortigate ips": (
        FORTI + 'logid="0419016384" type="utm" subtype="ips" eventtype="signature" '
        'level="alert" severity="high" srcip=203.0.113.9 dstip=192.0.2.44 srcport=4444 '
        'dstport=443 action="dropped" proto=6 service="HTTPS" policyid=7 '
        'attack="Apache.Log4j.Error.Log.Remote.Code.Execution" msg="web_app3: Apache.Log4j"',
        {
            "category": "threat",
            "type": "ips",
            "severity": "high",
            "src": "203.0.113.9",
            "dst": "192.0.2.44",
            "dport": 443,
            "action": "block",
            "rule": "Policy 7",
            "name": "Apache.Log4j.Error.Log.Remote.Code.Execution",
        },
    ),
    "fortigate ips detected only": (
        FORTI + 'type="utm" subtype="ips" severity="medium" srcip=203.0.113.9 '
        'dstip=192.0.2.44 action="detected" attack="Port.Scan"',
        {"type": "ips", "severity": "medium", "action": "allow"},
    ),
    "fortigate virus": (
        FORTI + 'type="utm" subtype="virus" eventtype="infected" level="warning" '
        'srcip=192.0.2.44 dstip=203.0.113.9 dstport=80 action="blocked" '
        'virus="EICAR_TEST_FILE" filename="eicar.com" policyname="LAN out"',
        {
            "type": "virus",
            "severity": "high",
            "action": "block",
            "name": "EICAR_TEST_FILE",
            "rule": "LAN out",
        },
    ),
    "fortigate web filter": (
        FORTI + 'type="utm" subtype="webfilter" eventtype="ftgd_blk" level="warning" '
        'srcip=192.0.2.44 dstip=203.0.113.9 dstport=443 action="blocked" '
        'hostname="bad.example.com" catdesc="Malicious Websites" user="dana" crlevel="high"',
        {
            "type": "webfilter",
            "severity": "high",
            "name": "Malicious Websites",
            "account": "dana",
        },
    ),
    "fortigate application": (
        FORTI + 'type="utm" subtype="app-ctrl" level="warning" srcip=192.0.2.44 '
        'dstip=203.0.113.9 action="block" app="BitTorrent" appcat="P2P" apprisk="elevated"',
        {
            "type": "app",
            "severity": "critical",
            "name": "BitTorrent",
            "action": "block",
        },
    ),
    "fortigate botnet": (
        FORTI + 'type="utm" subtype="dns" eventtype="dns-response" level="warning" '
        'srcip=192.0.2.44 qname="c2.example.net" botnetdomain="c2.example.net" action="redirect"',
        {"type": "botnet", "severity": "critical", "src": "192.0.2.44"},
    ),
    "fortigate vpn": (
        FORTI
        + 'type="event" subtype="vpn" level="error" logdesc="IPsec phase 1 error" '
        'msg="IPsec phase 1 error" action="negotiate" remip=203.0.113.9 user="N/A" '
        'vpntunnel="Branch" status="negotiate_error" reason="peer SA proposal not match"',
        {
            "category": "vpn",
            "type": "ipsec",
            "severity": "high",
            "rule": "Branch",
            "account": None,
        },
    ),
    "fortigate sign-in": (
        FORTI
        + 'type="event" subtype="system" level="alert" logdesc="Admin login failed" '
        'user="admin" ui="https(203.0.113.9)" action="login" status="failed" '
        'reason="passwd_invalid" msg="Administrator admin login failed from https(203.0.113.9)"',
        {
            "category": "auth",
            "type": "signin",
            "severity": "medium",
            "action": "failed",
            "src": "203.0.113.9",
            "account": "admin",
        },
    ),
    "fortigate change": (
        FORTI + 'type="event" subtype="system" level="information" '
        'logdesc="Object attribute configured" user="admin" ui="GUI(192.0.2.5)" action="Edit" '
        'cfgpath="system.dhcp.server" cfgobj="3" '
        'cfgattr="password[hunter2->hunter3]lease-time[1->2]" msg="Edit system.dhcp.server 3"',
        {
            "category": "admin",
            "type": "config",
            "text": "Edit system.dhcp.server 3: password, lease-time",
            "account": "admin",
            "src": "192.0.2.5",
        },
    ),
    "fortigate ha": (
        FORTI + 'type="event" subtype="ha" level="critical" '
        'logdesc="HA member state changed" msg="Virtual cluster member state moved"',
        {"category": "system", "type": "ha", "severity": "critical"},
    ),
    "palo alto threat": (
        (
            "<14>Dec 23 20:00:00 pa 1,2026/12/23 20:00:00,0001,THREAT,vulnerability,2305,"
            "2026/12/23 20:00:00,203.0.113.9,192.0.2.44,,,Inbound web,,,web-browsing,vsys1,"
            "untrust,trust,e1/1,e1/2,fwd,x,1,1,4444,443,0,0,0x0,tcp,reset-both,"
            '"example.com/a,b",Apache Log4j RCE(91991),any,critical,client-to-server'
        ),
        {
            "type": "ips",
            "severity": "critical",
            "name": "Apache Log4j RCE",
            "action": "block",
            "rule": "Inbound web",
            "dport": 443,
        },
    ),
    "palo alto change": (
        (
            "<14>Dec 23 20:00:00 pa 1,2026/12/23 20:00:00,0001,CONFIG,0,0,2026/12/23 20:00:00,"
            "192.0.2.5,,set,admin,Web,Succeeded, vsys vsys1 rulebase security rules Web,secret-before"
        ),
        {"category": "admin", "type": "config", "account": "admin", "src": "192.0.2.5"},
    ),
    "asa sign-in": (
        '<164>Dec 23 2026 20:00:00: %ASA-6-605004: Login denied from 203.0.113.9/4444 to outside:192.0.2.1/ssh for user "root"',
        {
            "category": "auth",
            "action": "failed",
            "account": "root",
            "src": "203.0.113.9",
        },
    ),
    "sophos ips": (
        (
            '<30>device="SFW" log_type="IDP" log_component="Signatures" log_subtype="Drop" '
            'severity="Critical" src_ip=203.0.113.9 dst_ip=192.0.2.44 dst_port=443 '
            'signature_msg="SERVER-WEBAPP attempt" fw_rule_id=5'
        ),
        {"type": "ips", "severity": "critical", "action": "block", "rule": "5"},
    ),
    "meraki ips": (
        (
            "<134>1 1766520000.0 MX security_event ids_alerted signature=1:28423:1 priority=1 "
            "timestamp=1766520000.0 direction=ingress protocol=tcp/ip src=203.0.113.9:80 "
            "dst=192.0.2.44:56391 message: EXPLOIT-KIT page detected"
        ),
        {"type": "ips", "severity": "high", "src": "203.0.113.9", "dst": "192.0.2.44"},
    ),
    "plain sign-in": (
        "<38>sshd[1]: Failed password for invalid user root from 203.0.113.9 port 4444 ssh2",
        {"type": "signin", "action": "failed", "account": "root", "src": "203.0.113.9"},
    ),
}


@pytest.mark.parametrize("name", EVENTS)
def test_event_lines(name):
    line, expected = EVENTS[name]
    record = fw.parse(line)
    assert record["kind"] == "event"
    assert {k: record[k] for k in expected} == expected
    assert "hunter" not in str(record) and "secret" not in str(record)


def test_quiet_lines_are_not_kept():
    # Allowed websites and applications are in the traffic log already.
    for line in (
        FORTI
        + 'type="utm" subtype="webfilter" action="passthrough" srcip=192.0.2.44 catdesc="Threat"',
        FORTI
        + 'type="utm" subtype="app-ctrl" action="pass" srcip=192.0.2.44 app="IPS"',
    ):
        assert fw.parse(line) is None
    stats = fw.parse(
        FORTI + 'type="event" subtype="system" action="perf-stats" cpu=3 msg="stats"'
    )
    assert stats["quiet"]


def filled(client):
    """A site with one firewall and a line of every kind."""
    uid = site_with_firewall(client)
    forti = FORTI + (
        'type="traffic" subtype="forward" srcip={} dstip=198.51.100.80 dstport={} proto=6 '
        'action="{}" sentbyte=10 rcvdbyte=20 service="HTTPS" policyname="{}"'
    )
    lines = [EVENTS[name][0] for name in EVENTS] + [EVENTS["fortigate ips"][0]] * 4
    lines += [forti.format("192.0.2.44", 443, "close", "LAN out")] * 2
    lines += [forti.format("192.0.2.45", 8443, "deny", "100%_deny")]
    lines += [LEASES["isc dhcpd"][0].replace("192.0.2.33", "192.0.2.44")]
    with fw.db.engine.begin() as c:
        fw.ingest(c, "default", SITE, uid, [{"raw": line} for line in lines])
    return uid


def test_traffic_log(client):
    uid = filled(client)

    def ask(**params):
        reply = client.get("/firewalls/traffic", params=params)
        assert reply.is_success, reply.text
        return reply.json()

    everything = ask()
    assert everything["total"] == 2 and everything["next"] is None
    assert everything["rows"][0]["hits"] == 2 and everything["rows"][0]["bytes"] == 60
    assert everything["rows"][0]["rule"] == "LAN out"
    assert [r["src"] for r in ask(action="block")["rows"]] == ["192.0.2.45"]
    assert [r["src"] for r in ask(q="lan OUT")["rows"]] == ["192.0.2.44"]
    assert [r["src"] for r in ask(q="8443")["rows"]] == ["192.0.2.45"]
    # A wildcard in the search is just a character.
    assert [r["src"] for r in ask(q="%_d")["rows"]] == ["192.0.2.45"]
    assert ask(q="nothing-like-it")["rows"] == []
    assert ask(firewall=uid)["total"] == 2 and ask(firewall="nope")["total"] == 0
    assert client.get("/firewalls/traffic?action=evil").status_code == 422
    summary = client.get("/firewalls/summary").json()
    assert summary["rules"][0] == {
        "name": "LAN out",
        "hits": 2,
        "bytes": 60,
        "blocked": 0,
    }
    assert {r["severity"] for r in summary["security"]} >= {"critical", "high"}


def test_event_logs(client):
    filled(client)

    def ask(group, **params):
        reply = client.get(f"/firewalls/events/{group}", params=params)
        assert reply.is_success, reply.text
        return reply.json()

    security = ask("security")
    assert {r["category"] for r in security["rows"]} == {"threat"}
    # The same threat between the same addresses is one row with a count.
    ips = [r for r in ask("security", q="log4j.error")["rows"]]
    assert len(ips) == 1 and ips[0]["hits"] == 5
    assert security["top"][0]["name"] == ips[0]["name"]
    assert security["top"][0]["blocked"] == 5
    assert security["sources"][0]["name"] == "203.0.113.9"
    assert {r["type"] for r in ask("security", type="virus")["rows"]} == {"virus"}
    assert all(
        r["severity"] == "critical"
        for r in ask("security", severity="critical")["rows"]
    )
    assert [r["action"] for r in ask("security", action="allow")["rows"]]
    assert {r["type"] for r in ask("vpn")["rows"]} == {"ipsec"}
    admin = ask("admin")
    assert {r["type"] for r in admin["types"] for r in [{"type": r["name"]}]} == {
        "signin",
        "config",
        "ha",
    }
    assert len(ask("admin", action="failed", q="admin")["rows"]) == 1
    assert client.get("/firewalls/events/other").status_code == 422


def test_log_pages_follow_on(client, monkeypatch):
    uid = site_with_firewall(client)
    monkeypatch.setattr(fw, "PAGE", 2)
    line = FORTI + (
        'type="utm" subtype="ips" severity="low" srcip=203.0.113.{} dstip=192.0.2.44 '
        'action="dropped" attack="Scan"'
    )
    with fw.db.engine.begin() as c:
        fw.ingest(
            c, "default", SITE, uid, [{"raw": line.format(i)} for i in range(1, 6)]
        )
    seen, offset, until = [], 0, 0
    while offset is not None:
        page = client.get(
            "/firewalls/events/security", params={"offset": offset, "until": until}
        ).json()
        assert page["total"] == 5
        seen += [r["src"] for r in page["rows"]]
        offset, until = page["next"], page["until"]
    assert sorted(seen) == [f"203.0.113.{i}" for i in range(1, 6)]


def test_events_from_before_the_tabs_still_show(client):
    uid = site_with_firewall(client)
    with fw.db.engine.begin() as c:
        fw.run(
            c,
            """INSERT INTO firewall_events(id,tenant,site,firewall,stamp,category,message)
            VALUES('old','default',:s,:f,:t,'auth','Failed password')""",
            s=SITE,
            f=uid,
            t=fw.now(),
        )
    row = client.get("/firewalls/events/admin?type=signin").json()["rows"][0]
    assert (row["type"], row["severity"], row["hits"]) == ("signin", "info", 1)


def test_who_may_read_the_logs(client):
    """Viewers get no user names, monitor-only access gets no client details and
    nobody reads another site."""
    from fastapi import HTTPException

    filled(client)
    viewer = {"tenant": "default", "scope": "", "role": "viewer", "name": "v"}
    rows = fw.events(viewer, "admin")["rows"]
    assert {r["account"] for r in rows if r["type"] == "signin"} == {"***"}
    assert not any("admin login" in r["message"] for r in rows)
    assert fw.events(viewer, "admin", q="root")["rows"] == []
    assert fw.events(viewer, "security", q="dana")["rows"] == []
    with pytest.raises(HTTPException):
        fw.events(dict(viewer, monitor_only=True), "security")
    with pytest.raises(HTTPException):
        fw.traffic(dict(viewer, monitor_only=True))
    with pytest.raises(HTTPException):
        fw.traffic(dict(viewer, scope="Elsewhere"), site=SITE)
    assert fw.traffic(dict(viewer, scope="Elsewhere"))["rows"] == []
    assert fw.traffic(dict(viewer, tenant="other"))["total"] == 0


# ------------------------------------------------ a FortiGate's security profiles


def forti_dns(name, action, xid, event="dns-response", **more):
    fields = {
        "type": "utm",
        "subtype": "dns",
        "eventtype": event,
        "level": "notice",
        "srcip": "192.0.2.44",
        "dstip": "192.0.2.1",
        "dstport": 53,
        "xid": xid,
        "qname": name,
        "qtype": "A",
        "action": action,
    } | more
    return FORTI + " ".join(f'{k}="{v}"' for k, v in fields.items() if v is not None)


def test_dangerous_things_a_profile_let_through_are_events():
    web = FORTI + (
        'type="utm" subtype="webfilter" eventtype="ftgd_allow" level="notice" action="passthrough" '
        'srcip=192.0.2.44 dstip=203.0.113.9 hostname="bad.example.com" catdesc="{}"'
    )
    for category in ("Malicious Websites", "Phishing", "Spam URLs"):
        record = fw.parse(web.format(category))
        assert (record["severity"], record["action"]) == ("high", "allow")
        assert (record["type"], record["name"]) == ("webfilter", category)
    assert fw.parse(web.format("Information Technology")) is None
    # A name the DNS filter only watches, and one it answered with its block page.
    watched = fw.parse(forti_dns("c.example", "pass", 1, catdesc="Phishing"))
    assert (watched["type"], watched["action"]) == ("dns", "allow")
    assert watched["lookup"]["blocked"] is False
    stopped = fw.parse(forti_dns("ads.example", "redirect", 1, catdesc="Advertising"))
    assert (stopped["severity"], stopped["action"]) == ("low", "block")
    assert stopped["lookup"]["blocked"] is True


def test_a_lookup_counts_once_and_a_redirect_is_blocked(client):
    uid = site_with_firewall(client)
    lines = [
        forti_dns("good.example", None, 1, "dns-query"),
        forti_dns("good.example", "pass", 1),
        forti_dns("bad.example", None, 2, "dns-query"),
        forti_dns("bad.example", "redirect", 2, catdesc="Malicious Websites"),
        forti_dns("silent.example", None, 3, "dns-query"),
    ]
    with fw.db.engine.begin() as c:
        fw.ingest(c, "default", SITE, uid, [{"raw": line} for line in lines])
        rows = fw.run(c, "SELECT name,blocked,hits FROM firewall_dns ORDER BY name")
        assert [tuple(r) for r in rows] == [
            ("bad.example", 1, 1),
            ("good.example", 0, 1),
            ("silent.example", 0, 1),
        ]
    events = client.get("/firewalls/events/security?action=block").json()["rows"]
    assert [(e["type"], e["name"]) for e in events] == [("dns", "Malicious Websites")]


def test_the_page_can_say_which_profiles_report(client):
    uid = site_with_firewall(client)

    def profiles():
        return client.get("/firewalls").json()["firewalls"][0]["profiles"]

    assert profiles() is None
    allowed = FORTI + 'type="utm" subtype="app-ctrl" action="pass" srcip=192.0.2.44'
    lines = [allowed, allowed, forti_dns("good.example", "pass", 1), "<14>hello"]
    for _ in range(2):
        with fw.db.engine.begin() as c:
            fw.ingest(c, "default", SITE, uid, [{"raw": line} for line in lines])
    found = profiles()
    assert {k: v[0] for k, v in found.items()} == {"app-ctrl": 4, "dns": 2, "unread": 2}
    assert fw.now() - found["dns"][1] < 60
