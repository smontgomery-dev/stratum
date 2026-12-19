"""Threat feeds (2026-12-19): parsing each open feed, the refresh worker with mocked
downloads, matching firewall traffic and DNS, and the Suspicious clients findings.
Listed addresses are arbitrary public ones; no real feed is contacted."""

import json

import httpx

import db
import firewall_logs as fw
import suspicious
import threat_feeds as tf
from test_connectors import SITE
from test_firewall_logs import site_with_firewall

C2 = "45.9.20.5"  # on the mocked Feodo list
DROP_NET = "100.43.64.0/19"  # on the mocked Spamhaus DROP list (100.43.70.9 inside)
COMPROMISED = "91.240.118.7"  # on the mocked Emerging Threats list
INBOUND = "91.240.118.8"
CLEAN = "8.8.4.4"

SPAMHAUS = "\n".join(
    [
        json.dumps({"cidr": DROP_NET, "sblid": "SBL1", "rir": "arin"}),
        json.dumps({"cidr": "10.0.0.0/8", "sblid": "SBLx"}),  # private: dropped
        json.dumps({"cidr": "0.0.0.0/1", "sblid": "SBLy"}),  # too wide: dropped
        json.dumps({"type": "metadata", "timestamp": 1, "size": 3}),
    ]
)
FEODO = json.dumps(
    [
        {"ip_address": C2, "port": 443, "malware": "QakBot"},
        {"ip_address": "192.168.1.1", "malware": "x"},
    ]
)
ET = f"# comment\n{COMPROMISED}\n{INBOUND}\nnot-an-ip\n"
URLHAUS = (
    "# URLhaus recent\n"
    '"1","2026-12-18 10:00:00","http://bad-downloads.example.com/a.exe","online","","malware_download","exe","https://urlhaus.abuse.ch/url/1/","x"\n'
    '"2","2026-12-18 10:00:00","https://github.com/someone/repo/raw/a.exe","online","","malware_download","exe","x","x"\n'
    '"3","2026-12-18 10:00:00","http://185.215.113.66/bin","online","","malware_download","elf","x","x"\n'
)
THREATFOX = json.dumps(
    {
        "query_status": "ok",
        "data": [
            {
                "ioc": "c2.badness.example.net",
                "ioc_type": "domain",
                "malware_printable": "Cobalt Strike",
                "confidence_level": 100,
            },
            {
                "ioc": "5.6.7.8:8080",
                "ioc_type": "ip:port",
                "malware_printable": "AsyncRAT",
                "confidence_level": 25,
            },
        ],
    }
)


def transport(calls, fail=()):
    def handler(request):
        calls.append(request)
        host = request.url.host
        if host in fail:
            return httpx.Response(503)
        if host == "www.spamhaus.org":
            return httpx.Response(
                200, text=SPAMHAUS if "v4" in request.url.path else ""
            )
        if host == "feodotracker.abuse.ch":
            return httpx.Response(200, text=FEODO)
        if host == "rules.emergingthreats.net":
            return httpx.Response(200, text=ET)
        if host == "urlhaus-api.abuse.ch":
            assert "/secret-key/" in request.url.path
            return httpx.Response(200, text=URLHAUS)
        if host == "threatfox-api.abuse.ch":
            assert request.headers["Auth-Key"] == "secret-key"
            assert json.loads(request.content) == {"query": "get_iocs", "days": 7}
            return httpx.Response(200, text=THREATFOX)
        if host == "www.virustotal.com":
            assert request.headers["x-apikey"] == "vt-key"
            malicious = 12 if request.url.path.endswith("/" + CLEAN) else 0
            return httpx.Response(
                200,
                json={
                    "data": {
                        "attributes": {
                            "last_analysis_stats": {
                                "malicious": malicious,
                                "harmless": 60,
                                "undetected": 20,
                            }
                        }
                    }
                },
            )
        return httpx.Response(404)

    return httpx.MockTransport(handler)


def test_parsers():
    assert tf.parse_spamhaus(SPAMHAUS) == [{"cidr": DROP_NET, "label": "SBL1"}]
    assert tf.parse_feodo(FEODO) == [{"ip": C2, "label": "QakBot"}]
    assert [i["ip"] for i in tf.parse_lines(ET)] == [COMPROMISED, INBOUND]
    urlhaus = tf.parse_urlhaus(URLHAUS)
    # Shared hosting (GitHub) never becomes a listed domain.
    assert urlhaus == [
        {"domain": "bad-downloads.example.com", "label": "malware_download"},
        {"ip": "185.215.113.66", "label": "malware_download"},
    ]
    fox = tf.parse_threatfox(THREATFOX)
    assert fox == [
        {"domain": "c2.badness.example.net", "label": "Cobalt Strike"}
    ]  # low confidence dropped


def test_index_matches_addresses_ranges_and_parent_domains():
    index = tf.Index(
        {
            "feodo": [{"ip": C2, "label": "QakBot"}],
            "spamhaus_drop": [
                {"cidr": DROP_NET, "label": "SBL1"},
                {"cidr": "2a0d:8480::/32", "label": "SBL2"},
            ],
            "threatfox": [{"domain": "badness.example.net", "label": "x"}],
        },
        {CLEAN: [12, 0, 94, 1]},
    )
    assert index.ip(C2) == [("feodo", "QakBot")]
    assert index.ip("100.43.70.9") == [("spamhaus_drop", "SBL1")]
    assert index.ip("100.43.96.1") == []
    assert index.ip("2a0d:8480::1") == [("spamhaus_drop", "SBL2")]
    assert index.ip("192.168.1.10") == []
    assert index.ip("not an ip") == []
    assert index.domain("c2.badness.example.net") == [("threatfox", "x")]
    assert index.domain("example.net") == []
    assert index.ip(CLEAN) == [("virustotal", "12 of 94 engines")]
    assert index.ip(CLEAN, vt=False) == []


def flows(client, uid):
    lines = [
        # Client 192.0.2.10 beacons to the C2 (allowed) and is blocked once.
        f"<134>Dec 19 05:00:00 fw filterlog[1]: 5,,,1000,igb1,match,pass,out,4,0x0,,64,1,0,DF,6,tcp,60,192.0.2.10,{C2},51515,443,0,S,1,,64240,,mss",
        f"<134>Dec 19 05:00:00 fw filterlog[1]: 5,,,1000,igb1,match,block,out,4,0x0,,64,1,0,DF,6,tcp,60,192.0.2.10,{C2},51516,443,0,S,1,,64240,,mss",
        # Client 192.0.2.11 is only ever blocked going to a Spamhaus DROP network: low.
        "<134>Dec 19 05:00:00 fw filterlog[1]: 5,,,1000,igb1,match,block,out,4,0x0,,64,1,0,DF,6,tcp,60,192.0.2.11,100.43.70.9,40000,80,0,S,1,,64240,,mss",
        # A listed host got in through a port forward to 192.0.2.20.
        f"<134>Dec 19 05:00:00 fw filterlog[1]: 5,,,1000,igb0,match,pass,in,4,0x0,,64,1,0,DF,6,tcp,60,{INBOUND},192.0.2.30,4444,3389,0,S,1,,64240,,mss",
        # Blocked inbound noise from a listed host is not a finding.
        f"<134>Dec 19 05:00:00 fw filterlog[1]: 5,,,1000,igb0,match,block,in,4,0x0,,64,1,0,DF,6,tcp,60,{COMPROMISED},192.0.2.21,4444,22,0,S,1,,64240,,mss",
        # The managed switch (device address 192.0.2.10 in test_app's device? no: .5) reaches the compromised host.
        f"<134>Dec 19 05:00:00 fw filterlog[1]: 5,,,1000,igb1,match,pass,out,4,0x0,,64,1,0,DF,17,udp,60,{MANAGED},{COMPROMISED},123,123,0",
        # Clean traffic.
        f"<134>Dec 19 05:00:00 fw filterlog[1]: 5,,,1000,igb1,match,pass,out,4,0x0,,64,1,0,DF,6,tcp,60,192.0.2.12,{CLEAN},51000,443,0,S,1,,64240,,mss",
        "<30>Dec 19 05:00:00 gw dnsmasq[1]: query[A] www.c2.badness.example.net from 192.0.2.12",
        "<30>Dec 19 05:00:00 gw dnsmasq[1]: query[A] example.org from 192.0.2.12",
        '<189>devid="FG100F" logid="0100026001" type="event" subtype="system" msg="DHCP Ack log" dhcp_msg="Ack" mac="AA:BB:CC:DD:EE:01" ip=192.0.2.10 hostname="laptop-1" lease=86400',
    ]
    with db.engine.begin() as c:
        fw.ingest(c, "default", SITE, uid, [{"raw": line} for line in lines])


MANAGED = "192.0.2.5"


def test_feeds_flag_firewall_traffic_as_suspicious_clients(client, monkeypatch):
    uid = site_with_firewall(client)
    switch = client.post(
        "/devices",
        json={
            "name": "core-1",
            "address": MANAGED,
            "site": SITE,
            "platform": "iosxe",
            "username": "u",
            "password": "p",
        },
    )
    assert switch.status_code == 201, switch.text
    flows(client, uid)

    # Nothing is listed until a refresh has run.
    data = client.get("/suspicious").json()
    assert not [
        f for f in data["findings"] if f["rule"].startswith(("threat", "device_threat"))
    ]
    status = client.get("/suspicious/feeds").json()
    assert {f["id"]: f["state"] for f in status["feeds"]}["urlhaus"] == "needs_key"

    # Keys are saved encrypted by a platform administrator; the save asks for a refresh.
    saved = client.post(
        "/suspicious/feeds/settings",
        json={"abuse_key": "secret-key", "vt_key": "vt-key", "vt": True},
    )
    assert saved.is_success, saved.text
    with db.engine.connect() as c:
        stored = db.run(
            c, "SELECT body FROM threat_intel WHERE name='_abuse_key'"
        ).scalar()
    assert "secret-key" not in stored
    assert (
        client.post(
            "/suspicious/feeds/settings", json={"disabled": ["nope"]}
        ).status_code
        == 422
    )

    calls = []
    monkeypatch.setattr(
        tf, "_client", lambda transport=None: httpx.Client(transport=transport_(calls))
    )
    s = tf.run_due(sleep=lambda _: None)
    assert s["counts"] == {
        "spamhaus_drop": 1,
        "feodo": 1,
        "et_compromised": 2,
        "urlhaus": 2,
        "threatfox": 1,
    }
    assert s["errors"] == {
        "spamhaus_drop6": "www.spamhaus.org: No networks in the download"
    }
    # VirusTotal saw public destinations and domains only, never client addresses.
    looked = [r.url.path for r in calls if r.url.host == "www.virustotal.com"]
    assert looked and all("192.0.2." not in p for p in looked)
    assert f"/api/v3/ip_addresses/{CLEAN}" in looked
    assert tf.run_due() is None  # not due again yet

    data = client.get("/suspicious").json()
    got = {(f["rule"], f["device_name"]): f for f in data["findings"]}
    beacon = got["threat_destination", "laptop-1"]
    assert beacon["severity"] == "high"
    assert beacon["ips"] == ["192.0.2.10"] and beacon["macs"] == ["aa:bb:cc:dd:ee:01"]
    assert beacon["indicators"][0]["value"] == C2
    assert beacon["indicators"][0]["lists"][0]["name"] == "abuse.ch Feodo Tracker"
    ev = {e["label"]: e["value"] for e in beacon["evidence"]}
    assert ev["In 7 days"] == "1 allowed, 1 blocked"
    blocked = got["threat_destination", "Unnamed client"]
    assert blocked["severity"] == "low" and blocked["ips"] == ["192.0.2.11"]
    inbound = got["threat_inbound", "Unnamed client"]
    assert inbound["ips"] == ["192.0.2.30"] and inbound["severity"] == "medium"
    assert not [f for f in data["findings"] if "192.0.2.21" in f["ips"]]
    device = got["device_threat", "core-1"]
    assert device["device"] == switch.json()["id"] and device["severity"] == "high"
    domain = next(f for f in data["findings"] if f["rule"] == "threat_domain")
    assert domain["indicators"][0]["value"] == "www.c2.badness.example.net"
    vt = next(
        f
        for f in data["findings"]
        if f["rule"] == "threat_destination" and "192.0.2.12" in f["ips"]
    )
    assert vt["indicators"][0]["lists"][0]["name"] == "VirusTotal"

    # Marking one as expected hides it from the counts.
    assert client.post(
        "/suspicious/expected", json={"finding": blocked["id"], "note": "Lab scanner"}
    ).is_success
    again = client.get("/suspicious").json()
    assert next(f for f in again["findings"] if f["id"] == blocked["id"])["expected"]

    # Turning a list off removes its matches at once.
    assert client.post(
        "/suspicious/feeds/settings", json={"disabled": ["feodo"]}
    ).is_success
    data = client.get("/suspicious").json()
    assert not [
        f
        for f in data["findings"]
        if f.get("indicators") and f["indicators"][0]["value"] == C2
    ]

    # Feed errors report only the host and status, never the key in the URL.
    calls.clear()
    monkeypatch.setattr(
        tf,
        "_client",
        lambda transport=None: httpx.Client(
            transport=transport_(calls, fail=("urlhaus-api.abuse.ch",))
        ),
    )
    client.post("/suspicious/feeds/refresh")
    s = tf.run_due(sleep=lambda _: None)
    assert s["errors"]["urlhaus"] == "urlhaus-api.abuse.ch: HTTP 503"
    assert "secret-key" not in json.dumps(client.get("/suspicious/feeds").json())


def transport_(calls, fail=()):
    return transport(calls, fail)


def test_feeds_off_means_no_outbound_calls(client, monkeypatch):
    monkeypatch.setenv("STRATUM_THREAT_FEEDS", "0")
    site_with_firewall(client)
    assert tf.run_due() is None
    assert client.post("/suspicious/feeds/refresh").status_code == 409
    assert client.get("/suspicious/feeds").json()["feeds"][0]["state"] == "off"
    assert suspicious.evaluate  # page still works
    assert client.get("/suspicious").is_success


def test_shared_refreshes_need_a_platform_administrator(client):
    from test_app import login
    from test_delegation import grant

    login(client)
    assert grant(client, "org-admin", "admin").is_success
    login(client, "org-admin")
    assert client.post("/suspicious/feeds/refresh").status_code == 403
    assert client.post("/cves/refresh").status_code == 403
    assert (
        client.post("/suspicious/feeds/settings", json={"vt": True}).status_code == 403
    )
    assert client.get("/suspicious/feeds").is_success
