"""Threat intelligence: parsing each list format, the store and its lookups, the
refresh worker with mocked downloads, matching firewall traffic, DNS and flow records,
the Suspicious clients findings and the Threat intelligence page's API.
Listed addresses are arbitrary public ones; no real feed is contacted."""

import json
import time
from pathlib import Path

import httpx

import db
import firewall_logs as fw
import suspicious
import threat_feeds as tf
import threat_sources as ts
from test_connectors import SITE
from test_firewall_logs import site_with_firewall

C2 = "45.9.20.5"  # on the mocked Feodo list
DROP_NET = "100.43.64.0/19"  # on the mocked Spamhaus DROP list (100.43.70.9 inside)
COMPROMISED = "91.240.118.7"  # on the mocked Emerging Threats list
INBOUND = "91.240.118.8"
HIJACKED = "100.43.70.10"  # inside DROP_NET: a list that is enough alone
CLEAN = "93.184.216.34"
SCANNER = "185.220.101.9"  # on the mocked blocklist.de list (low severity)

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
        if host == "lists.blocklist.de":
            return httpx.Response(200, text=f"{SCANNER}\n{COMPROMISED}\n")
        if host == "hole.cert.pl":
            return httpx.Response(
                200, text="login-bank.example.org\nco.uk\ngithub.io\n"
            )
        if host == "sslbl.abuse.ch":
            return httpx.Response(
                200, text=SSLBL.get(request.url.path.rsplit("/", 1)[1], "")
            )
        if host == "raw.githubusercontent.com" and "openphish" in request.url.path:
            return httpx.Response(200, text=OPENPHISH)
        if host == "raw.githubusercontent.com" and request.url.path.endswith(
            ".manifest.txt"
        ):
            if "domains" not in request.url.path:
                return httpx.Response(404)
            return httpx.Response(
                200, text="part1.txt\npart1.txt\npart2.txt\n../evil\n"
            )
        if host == "raw.githubusercontent.com" and request.url.path.endswith(
            ("part1.txt", "part2.txt")
        ):
            return httpx.Response(
                200, text=f"phish-{request.url.path[-5]}.example.com\n"
            )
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


SSLBL = {
    "sslipblacklist.csv": "# Firstseen,DstIP,DstPort\n2026-12-18 10:00:00,45.9.20.77,8443\n",
    "sslblacklist.csv": "# Listingdate,SHA1,Listingreason\n2026-12-18 10:00:00,"
    + "ab" * 20
    + ",AsyncRAT C&C\n",
    "ja3_fingerprints.csv": "# ja3_md5,Firstseen,Lastseen,Listingreason\n"
    + "cd" * 16
    + ",2026-01-01,2026-12-18,Tofsee\n",
}
OPENPHISH = "https://docs.google.com/forms/d/phish1\nhttp://secure-login.example.info/\nhttps://tenant-a.pages.dev/login\n"
BAZAAR = (
    "# MalwareBazaar recent\n"
    '"2026-12-18 10:00:00", "'
    + "ef" * 32
    + '", "'
    + "12" * 16
    + '", "'
    + "34" * 20
    + '", "anon", "a.exe", "exe", "application/x-dosexec", "AgentTesla"\n'
)


def items(parser, text, option=""):
    return list(ts.PARSERS[parser](text, option))


def test_parsers():
    assert items("spamhaus", SPAMHAUS) == [("cidr", DROP_NET, "SBL1")]
    assert items("feodo", FEODO) == [("ip", C2, "QakBot")]
    assert [i[1] for i in items("lines", ET)] == [COMPROMISED, INBOUND]
    # The site of a bad download is listed with it, but never a big provider's name.
    assert items("urlhaus", URLHAUS) == [
        ("url", "bad-downloads.example.com/a.exe", "malware_download"),
        ("domain", "bad-downloads.example.com", "malware_download"),
        ("url", "github.com/someone/repo/raw/a.exe", "malware_download"),
        ("url", "185.215.113.66/bin", "malware_download"),
        ("ip", "185.215.113.66", "malware_download"),
    ]
    assert items("threatfox", THREATFOX) == [
        ("domain", "c2.badness.example.net", "Cobalt Strike")
    ]  # low confidence dropped
    assert items("sslbl_ip", SSLBL["sslipblacklist.csv"]) == [
        ("ip", "45.9.20.77", "port 8443")
    ]
    assert items("sslbl_cert", SSLBL["sslblacklist.csv"]) == [
        ("cert", "ab" * 20, "AsyncRAT CC")
    ]
    assert items("sslbl_ja3", SSLBL["ja3_fingerprints.csv"]) == [
        ("ja3", "cd" * 16, "Tofsee")
    ]
    assert items("bazaar", BAZAAR) == [
        ("sha256", "ef" * 32, "AgentTesla"),
        ("md5", "12" * 16, "AgentTesla"),
        ("sha1", "34" * 20, "AgentTesla"),
    ]
    # IPsum: only addresses that three or more blocklists name.
    assert items("ipsum", f"# IPsum\n{C2}\t7\n{INBOUND}\t2\n10.0.0.1\t9\n") == [
        ("ip", C2, "On 7 blocklists")
    ]
    assert items("labelled", f"#ip,ioc\n{C2},Possible Cobaltstrike C2 IP\n") == [
        ("ip", C2, "Possible Cobaltstrike C2 IP")
    ]
    # Plain lists in every common shape: hosts files, filter lists, comments, networks.
    mixed = "\n".join(
        [
            "! filter list",
            "||ads-malware.example.com^",
            "0.0.0.0 hosts-file.example.net",
            f"{DROP_NET} ; SBL1",
            "67.21.36.37 # researchscanner37.example.edu",
            "*.wild.example.org",
            "hxxp://defanged.example.com/payload.bin",
            "ef" * 32,
            "8.8.8.8",  # a resolver half the Internet uses: never listed
            "192.168.1.1",
            "0.0.0.0/0",
            "localhost",
        ]
    )
    assert items("lines", mixed) == [
        ("domain", "ads-malware.example.com", ""),
        ("domain", "hosts-file.example.net", ""),
        ("cidr", DROP_NET, ""),
        ("ip", "67.21.36.37", "researchscanner37.example.edu"),
        ("domain", "wild.example.org", ""),
        ("url", "defanged.example.com/payload.bin", ""),
        ("domain", "defanged.example.com", ""),
        ("sha256", "ef" * 32, ""),
    ]
    # A list of pages does not list the sites they are on.
    assert items("lines", OPENPHISH, "url-only") == [
        ("url", "docs.google.com/forms/d/phish1", ""),
        ("url", "tenant-a.pages.dev/login", ""),
    ]
    assert items("lines", OPENPHISH) == [
        ("url", "docs.google.com/forms/d/phish1", ""),
        ("domain", "secure-login.example.info", ""),
        ("url", "tenant-a.pages.dev/login", ""),
        ("domain", "tenant-a.pages.dev", ""),  # one customer of a hosting service
    ]


def test_paged_and_tabbed_formats():
    page = json.dumps(
        {
            "next": None,
            "results": [
                {
                    "name": "Campaign <b>X</b>",
                    "indicators": [
                        {"indicator": C2, "type": "IPv4"},
                        {"indicator": "c2.example.net", "type": "hostname"},
                        {"indicator": "https://c2.example.net/gate.php", "type": "URL"},
                        {"indicator": "EF" * 32, "type": "FileHash-SHA256"},
                        {"indicator": "ab" * 20, "type": "SSLCertFingerprint"},
                        {
                            "indicator": "old.example.net",
                            "type": "domain",
                            "is_active": 0,
                        },
                        {"indicator": "CVE-2026-0001", "type": "CVE"},
                        {"indicator": "10.0.0.1", "type": "IPv4"},
                    ],
                }
            ],
        }
    )
    assert items("otx", page) == [
        ("ip", C2, "Campaign bX/b"),
        ("domain", "c2.example.net", "Campaign bX/b"),
        ("url", "c2.example.net/gate.php", "Campaign bX/b"),  # the page, not its site
        ("sha256", "ef" * 32, "Campaign bX/b"),
        ("cert", "ab" * 20, "Campaign bX/b"),
    ]
    block = "# DShield\nStart\tEnd\tNetmask\tAttacks\tName\n91.240.118.0\t91.240.118.255\t24\t4411\tEXAMPLE-NET\tNL\n"
    assert items("dshield", block) == [("cidr", "91.240.118.0/24", "EXAMPLE-NET")]
    fox = json.dumps(
        {
            "query_status": "ok",
            "data": [
                {
                    "ioc": "5.6.7.8:8080",
                    "ioc_type": "ip:port",
                    "malware_printable": "AsyncRAT",
                    "confidence_level": 75,
                }
            ],
        }
    )
    assert items("threatfox", fox) == [("ip", "5.6.7.8", "AsyncRAT port 8080")]


def test_names_too_wide_to_list_are_dropped():
    # The Public Suffix List decides what "too wide" means.
    assert len(ts.suffixes()[0]) > 8000
    for name in (
        "any.kawasaki.jp",
        "pvt.k12.ma.us",
        "s3.amazonaws.com",
        "blogspot.com",
        "herokuapp.com",
    ):
        assert ts.registry(name), name
    assert not ts.registry("city.kawasaki.jp")  # an exception in the list
    assert tf._parents("a.b.example.co.uk") == [
        "a.b.example.co.uk",
        "b.example.co.uk",
        "example.co.uk",
    ]
    for name in ("com", "co.uk", "com.au", "github.io", "pages.dev", "duckdns.org"):
        assert ts.domain(name) is None, name
    for name in ("google.com", "drive.google.com", "x.amazonaws.com"):
        assert ts.domain(name) is None, name
    for name in (
        "evil.github.io",
        "bad.duckdns.org",
        "shop.co.uk",
        "xn--80ak6aa92e.com",
    ):
        assert ts.domain(name) == name
    assert ts.public_net("10.0.0.0/8") is None and ts.public_net("0.0.0.0/1") is None
    assert ts.public_ip("::ffff:45.9.20.5") == "45.9.20.5"
    assert (
        ts.web_address("https://Example.COM:8443/a?b=1#frag")
        == "example.com:8443/a?b=1"
    )
    assert ts.web_address("https://example.com/") is None


def test_every_source_is_complete():
    for feed in ts.FEEDS.values():
        assert feed.parser in ts.PARSERS, feed.id
        assert feed.severity in tf.SEVERITY and feed.terms in ("free", "noncommercial")
        assert feed.licence and feed.info.startswith("https://") and feed.every >= 12
        assert all(u.startswith("https://") for u in (feed.url, *feed.more)), feed.id
        assert not feed.needs or feed.needs in ts.KEYS
    # Lists that are not for commercial use never start by themselves.
    s = {"disabled": [], "allowed": []}
    on = tf.active(s, {"abuse": "", "abuseipdb": ""})
    assert "spamhaus_drop" in on and "hagezi_tif" in on
    assert not on & {
        "openphish",
        "c2intel",
        "binarydefense",
        "greensnow",
        "phishing_army",
    }
    assert not on & {"urlhaus", "threatfox", "malwarebazaar", "abuseipdb"}
    assert "urlhaus" in tf.active(s, {"abuse": "k"})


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
    assert index.domain("C2.Badness.Example.NET.") == [("threatfox", "x")]
    assert index.domain("example.net") == []
    assert index.ip(CLEAN) == [("virustotal", "12 of 94 engines")]
    assert index.ip(CLEAN, vt=False) == []
    assert index.ips([C2, "100.43.70.9", CLEAN, "10.0.0.1"], vt=False) == {
        C2: [("feodo", "QakBot")],
        "100.43.70.9": [("spamhaus_drop", "SBL1")],
    }


def test_misp_events_are_read_and_well_known_sites_are_not_flagged(client, monkeypatch):
    site_with_firewall(client)
    new = "0a0a0a0a-1111-4222-8333-444444444444"
    old = "0b0b0b0b-1111-4222-8333-444444444444"
    today = time.strftime("%Y-%m-%d", time.gmtime(db.now()))
    manifest = {
        new: {"date": today, "timestamp": 2, "info": "Actor one"},
        old: {"date": "2019-01-01", "timestamp": 1, "info": "Long ago"},
        "../../elsewhere": {"date": today, "timestamp": 3},
    }
    event = {
        "Event": {
            "info": "Actor <b>one</b>",
            "Attribute": [
                {"type": "domain", "value": "actor-one.example.net", "to_ids": True},
                {"type": "domain", "value": "popular.example.com", "to_ids": True},
                {"type": "domain", "value": "context.example.net", "to_ids": False},
                {"type": "ip-dst|port", "value": "45.9.20.9|443", "to_ids": True},
                {
                    "type": "url",
                    "value": "https://another.example.org/bad.php",
                    "to_ids": True,
                },
                {
                    "type": "filename|sha256",
                    "value": "a.exe|" + "EF" * 32,
                    "to_ids": True,
                },
                {"type": "comment", "value": "see the report", "to_ids": True},
            ],
            "Object": [
                {
                    "Attribute": [
                        {
                            "type": "hostname",
                            "value": "cdn.popular.example.com",
                            "to_ids": True,
                        }
                    ]
                }
            ],
        }
    }
    asked = []

    def handler(request):
        path = request.url.path
        if request.url.host != "raw.githubusercontent.com":
            return httpx.Response(404)
        asked.append(path)
        if path.endswith("/indicators/misp/manifest.json"):
            return httpx.Response(200, json=manifest)
        if path.endswith(f"/indicators/misp/{new}.json"):
            return httpx.Response(200, json=event)
        if path.endswith("/majestic_million/list.json"):
            return httpx.Response(
                200, json={"list": ["popular.example.com", "not a name"]}
            )
        return httpx.Response(404)

    monkeypatch.setattr(
        tf,
        "_client",
        lambda transport_=None: httpx.Client(transport=httpx.MockTransport(handler)),
    )
    tf.run_due()
    events = [p for p in asked if "/indicators/misp/" in p]
    assert len(events) == 2 and events[1].endswith(f"{new}.json")  # only the recent one
    rows = sources()
    assert rows["infoblox"]["items"] == 6 and not rows["infoblox"]["error"]
    assert json.loads(rows["majestic"]["kinds"]) == {"good": 1}
    with db.engine.connect() as c:
        hit = [("infoblox", "Actor bone/b")]
        # The whole well-known site is not flagged, a name the event gives under it is.
        assert tf.match_domains(
            c,
            [
                "actor-one.example.net",
                "popular.example.com",
                "www.popular.example.com",
                "cdn.popular.example.com",
                "context.example.net",
                "another.example.org",
            ],
        ) == {"actor-one.example.net": hit, "cdn.popular.example.com": hit}
        assert tf.match_ips(c, ["45.9.20.9"]) == {"45.9.20.9": hit}
        # A web address stays a web address: its site is not flagged with it.
        page = "https://another.example.org/bad.php"
        assert tf.match_urls(c, [page]) == {page: hit}
        assert tf.match_hashes(c, "sha256", ["ef" * 32]) == {"ef" * 32: hit}
    body = client.get("/threat-intel").json()
    assert body["indicators"] == 6 and "good" not in body["kinds"]
    assert next(f for f in body["feeds"] if f["id"] == "majestic")["guard"]

    # A day later the index names nothing new, so no event is downloaded again.
    asked.clear()
    with db.engine.begin() as c:
        db.run(
            c,
            "UPDATE threat_sources SET fetched=fetched-:s,tried=tried-:s",
            s=25 * 3600,
        )
    tf.run_due()
    assert [p for p in asked if "/indicators/misp/" in p] == [events[0]]
    assert sources()["infoblox"]["items"] == 6
    # A changed event is read again.
    asked.clear()
    manifest[new]["timestamp"] = 5
    event["Event"]["Attribute"].pop(0)
    with db.engine.begin() as c:
        db.run(
            c,
            "UPDATE threat_sources SET fetched=fetched-:s,tried=tried-:s",
            s=25 * 3600,
        )
    tf.run_due()
    assert sources()["infoblox"]["items"] == 5


def fill(feed, entries):
    """Store one list as the worker would."""
    with db.engine.begin() as c:
        out = tf.store(c, feed, entries)
        tf._note(
            c, feed, db.now(), fetched=db.now(), items=out[0], kinds=json.dumps(out[1])
        )
        tf._bump(c)
    return out


def test_store_keeps_millions_out_of_memory_and_writes_only_changes(client):
    from test_app import login

    login(client)
    big = [("domain", f"host{i}.bad.example", "x") for i in range(12000)]
    assert fill("hagezi_tif", big)[2:] == (12000, 0)
    # The next download differs by a few entries: only those are written.
    again = big[10:] + [
        ("domain", "new.bad.example", "x"),
        ("domain", "new.bad.example", "dup"),
    ]
    count, kinds, added, removed = fill("hagezi_tif", again)
    assert (count, kinds, added, removed) == (11991, {"domain": 11991}, 1, 10)
    fill(
        "certpl",
        [
            ("domain", "bad.example", "phish"),
            ("url", "site.example.org/login.php", ""),
            ("sha256", "ef" * 32, "AgentTesla"),
            ("cert", "ab" * 20, "AsyncRAT"),
            ("cidr", DROP_NET, "SBL1"),
            ("ip", C2, "QakBot"),
        ],
    )
    with db.engine.connect() as c:
        first = tf.revision(c)
        # A name matches its own lists and those of its parent domains, as given.
        assert tf.match_domains(
            c, ["Host11.bad.example.", "host5.bad.example", "example", "ok.example.com"]
        ) == {
            "Host11.bad.example.": [("hagezi_tif", "x"), ("certpl", "phish")],
            "host5.bad.example": [("certpl", "phish")],
        }
        assert tf.match_ips(c, [C2, "100.43.70.9", "10.1.1.1", "bogus", CLEAN]) == {
            C2: [("certpl", "QakBot")],
            "100.43.70.9": [("certpl", "SBL1")],
        }
        assert tf.match_urls(
            c, ["https://site.example.org/login.php", "http://site.example.org/other"]
        ) == {"https://site.example.org/login.php": [("certpl", "")]}
        assert tf.match_urls(c, ["http://www.bad.example/x"]) == {
            "http://www.bad.example/x": [("certpl", "phish")]
        }
        assert tf.match_hashes(c, "sha256", ["EF" * 32, "00" * 32]) == {
            "EF" * 32: [("certpl", "AgentTesla")]
        }
        assert tf.match_hashes(c, "cert", [":".join(["AB"] * 20)])
        index = tf.load(c)
        assert index.domain("deep.host11.bad.example")[0] == ("hagezi_tif", "x")
        assert index.ip(C2) == [("certpl", "QakBot")] and index.size == 11997
        assert tf.describe(index.domain("bad.example"))[0]["category"] == "Phishing"
    # The allowlist takes effect at once and moves the revision.
    assert client.post(
        "/threat-intel/settings",
        json={
            "allow_domains": ["*.Host11.bad.example"],
            "allow_ips": ["100.43.64.0/19"],
        },
    ).is_success
    with db.engine.connect() as c:
        assert tf.revision(c) > first
        assert tf.match_domains(c, ["a.host11.bad.example"]) == {}
        assert tf.match_domains(c, ["host12.bad.example"])
        assert tf.match_ips(c, ["100.43.70.9", C2]) == {C2: [("certpl", "QakBot")]}
    for bad in (
        {"allow_domains": ["co.uk"]},
        {"allow_ips": ["0.0.0.0/0"]},
        {"allow_domains": ["not a name"]},
    ):
        assert client.post("/threat-intel/settings", json=bad).status_code == 422
    # A list that is switched off stops matching, and its entries go at the next refresh.
    assert client.post(
        "/threat-intel/settings", json={"use": {"hagezi_tif": False}}
    ).is_success
    with db.engine.connect() as c:
        assert tf.match_domains(c, ["host12.bad.example"]) == {
            "host12.bad.example": [("certpl", "phish")]
        }
        todo, gone = tf._plan(c, db.now())
        assert "hagezi_tif" in gone and "hagezi_tif" not in todo


def flows(client, uid):
    lines = [
        # Client 192.0.2.10 beacons to the C2 (allowed) and is blocked once.
        f"<134>Dec 19 05:00:00 fw filterlog[1]: 5,,,1000,igb1,match,pass,out,4,0x0,,64,1,0,DF,6,tcp,60,192.0.2.10,{C2},51515,443,0,S,1,,64240,,mss",
        f"<134>Dec 19 05:00:00 fw filterlog[1]: 5,,,1000,igb1,match,block,out,4,0x0,,64,1,0,DF,6,tcp,60,192.0.2.10,{C2},51516,443,0,S,1,,64240,,mss",
        # Client 192.0.2.11 is only ever blocked going to a Spamhaus DROP network: low.
        "<134>Dec 19 05:00:00 fw filterlog[1]: 5,,,1000,igb1,match,block,out,4,0x0,,64,1,0,DF,6,tcp,60,192.0.2.11,100.43.70.9,40000,80,0,S,1,,64240,,mss",
        # A host of a hijacked network got in through a port forward to 192.0.2.30.
        f"<134>Dec 19 05:00:00 fw filterlog[1]: 5,,,1000,igb0,match,pass,in,4,0x0,,64,1,0,DF,6,tcp,60,{HIJACKED},192.0.2.30,4444,3389,0,S,1,,64240,,mss",
        # So did a known attacker, to 192.0.2.31: every open port sees those. Noted only.
        f"<134>Dec 19 05:00:00 fw filterlog[1]: 5,,,1000,igb0,match,pass,in,4,0x0,,64,1,0,DF,6,tcp,60,{INBOUND},192.0.2.31,4444,3389,0,S,1,,64240,,mss",
        # Blocked inbound noise from a listed host is not a finding.
        f"<134>Dec 19 05:00:00 fw filterlog[1]: 5,,,1000,igb0,match,block,in,4,0x0,,64,1,0,DF,6,tcp,60,{COMPROMISED},192.0.2.21,4444,22,0,S,1,,64240,,mss",
        # The managed switch asks a compromised host for the time: a list of attackers
        # says nothing about that. It also reaches the C2, which is a finding.
        f"<134>Dec 19 05:00:00 fw filterlog[1]: 5,,,1000,igb1,match,pass,out,4,0x0,,64,1,0,DF,17,udp,60,{MANAGED},{COMPROMISED},123,123,0",
        f"<134>Dec 19 05:00:00 fw filterlog[1]: 5,,,1000,igb1,match,pass,out,4,0x0,,64,1,0,DF,6,tcp,60,{MANAGED},{C2},51517,443,0,S,1,,64240,,mss",
        # 192.0.2.13 reaches an address that is only on a list of brute force sources.
        f"<134>Dec 19 05:00:00 fw filterlog[1]: 5,,,1000,igb1,match,pass,out,4,0x0,,64,1,0,DF,6,tcp,60,192.0.2.13,{SCANNER},51000,443,0,S,1,,64240,,mss",
        # Clean traffic.
        f"<134>Dec 19 05:00:00 fw filterlog[1]: 5,,,1000,igb1,match,pass,out,4,0x0,,64,1,0,DF,6,tcp,60,192.0.2.12,{CLEAN},51000,443,0,S,1,,64240,,mss",
        "<30>Dec 19 05:00:00 gw dnsmasq[1]: query[A] www.c2.badness.example.net from 192.0.2.12",
        "<30>Dec 19 05:00:00 gw dnsmasq[1]: query[A] example.org from 192.0.2.12",
        '<189>devid="FG100F" logid="0100026001" type="event" subtype="system" msg="DHCP Ack log" dhcp_msg="Ack" mac="AA:BB:CC:DD:EE:01" ip=192.0.2.10 hostname="laptop-1" lease=86400',
    ]
    with db.engine.begin() as c:
        fw.ingest(c, "default", SITE, uid, [{"raw": line} for line in lines])


MANAGED = "192.0.2.5"


def mocked(monkeypatch, calls, fail=()):
    monkeypatch.setattr(
        tf,
        "_client",
        lambda transport_=None: httpx.Client(transport=transport(calls, fail)),
    )


def sources():
    with db.engine.connect() as c:
        return tf.sources(c)


def test_answers_are_kept_until_a_list_changes(client, monkeypatch):
    fill("certpl", [("ip", C2, "QakBot"), ("domain", "bad.example", "phish")])
    asked = []
    exact = tf.Store._exact
    monkeypatch.setattr(
        tf.Store,
        "_exact",
        lambda self, kind, values: asked.append(kind) or exact(self, kind, values),
    )
    names = ["www.bad.example", "ok.example.com"]
    with db.engine.connect() as c:
        for _ in range(3):
            assert tf.match_ips(c, [C2, CLEAN, "10.1.1.1"]) == {
                C2: [("certpl", "QakBot")]
            }
            assert tf.match_domains(c, names) == {
                "www.bad.example": [("certpl", "phish")]
            }
        assert asked.count("ip") == 1 and asked.count("domain") == 1
        # What a caller does with an answer is not remembered.
        tf.match_ips(c, [C2])[C2].clear()
        assert tf.match_ips(c, [C2])
    fill("certpl", [("ip", CLEAN, "new"), ("domain", "ok.example.com", "new")])
    # More than fits is still answered in full.
    monkeypatch.setattr(tf, "REMEMBER", 1)
    with db.engine.connect() as c:
        for _ in range(2):
            assert list(tf.match_ips(c, [C2, CLEAN, "10.1.1.1"])) == [CLEAN]
            assert list(tf.match_domains(c, names)) == ["ok.example.com"]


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
    states = {f["id"]: f["state"] for f in status["feeds"]}
    assert states["urlhaus"] == "needs_key" and states["spamhaus_drop"] == "pending"
    assert states["openphish"] == "consent"  # not for commercial use: off until chosen

    # Keys are saved encrypted by a platform administrator.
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
    for bad in ({"disabled": ["nope"]}, {"use": {"nope": True}}):
        assert client.post("/suspicious/feeds/settings", json=bad).status_code == 422

    calls = []
    mocked(monkeypatch, calls)
    s = tf.run_due(sleep=lambda _: None)
    rows = sources()
    counts = {k: v["items"] for k, v in rows.items() if v["items"]}
    assert counts == {
        "spamhaus_drop": 1,
        "feodo": 1,
        "et_compromised": 2,
        "et_block": 2,
        "urlhaus": 5,
        "threatfox": 1,
        "blocklist_de": 2,
        "certpl": 1,
        "sslbl_ip": 1,
        "sslbl_cert": 1,
        "sslbl_ja3": 1,
        "phishing_db": 2,  # both files its index names, each once
    }
    assert json.loads(rows["urlhaus"]["kinds"]) == {"domain": 1, "ip": 1, "url": 3}
    # An empty answer is an empty list; a missing one is an error with host and status.
    assert rows["spamhaus_drop6"]["items"] == 0 and not rows["spamhaus_drop6"]["error"]
    assert s["errors"]["hagezi_tif"] == "raw.githubusercontent.com: HTTP 404"
    assert rows["hagezi_tif"]["error"] == "raw.githubusercontent.com: HTTP 404"
    # Lists that need consent or a key that is not there were never asked for.
    hosts = {r.url.host for r in calls}
    assert "www.binarydefense.com" not in hosts and "api.abuseipdb.com" not in hosts
    assert not [r for r in calls if "openphish" in r.url.path]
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
    assert inbound["ips"] == ["192.0.2.30"] and inbound["severity"] == "high"
    assert inbound["indicators"][0]["lists"][0]["proof"] == "alone"
    assert not [f for f in data["findings"] if "192.0.2.21" in f["ips"]]
    # Lists of attackers are context: an attacker that got in is no finding, and
    # neither is a device that reached a compromised host.
    assert not [f for f in data["findings"] if "192.0.2.31" in f["ips"]]
    device = got["device_threat", "core-1"]
    assert device["device"] == switch.json()["id"] and device["severity"] == "high"
    assert [i["value"] for i in device["indicators"]] == [C2]
    named = {i["value"] for f in data["findings"] for i in f.get("indicators") or []}
    assert not named & {COMPROMISED, INBOUND}
    domain = next(f for f in data["findings"] if f["rule"] == "threat_domain")
    assert domain["indicators"][0]["value"] == "www.c2.badness.example.net"
    vt = next(
        f
        for f in data["findings"]
        if f["rule"] == "threat_destination" and "192.0.2.12" in f["ips"]
    )
    assert vt["indicators"][0]["lists"][0]["name"] == "VirusTotal"
    # A list of scanners and brute force sources gives context but no finding alone.
    assert not [f for f in data["findings"] if "192.0.2.13" in f["ips"]]

    # Marking one as expected hides it from the counts.
    assert client.post(
        "/suspicious/expected", json={"finding": blocked["id"], "note": "Lab scanner"}
    ).is_success
    again = client.get("/suspicious").json()
    assert next(f for f in again["findings"] if f["id"] == blocked["id"])["expected"]

    # The page lists everything that touched a list, weak ones too, strongest first.
    seen = client.get("/threat-intel/seen").json()
    rows_ = {(m["kind"], m["who"], m["indicator"]): m for m in seen["matches"]}
    assert rows_["outbound", "192.0.2.10", C2]["blocked"] == 1
    assert rows_["outbound", "192.0.2.10", C2]["hits"] == 2
    assert rows_["outbound", "192.0.2.13", SCANNER]["severity"] == "low"
    assert (
        rows_["lookup", "192.0.2.12", "www.c2.badness.example.net"]["category"]
        == "Malware infrastructure"
    )
    assert rows_["inbound", "192.0.2.30", HIJACKED]["port"] == "tcp/3389"
    # What is not enough for a finding is still there, marked as noted only.
    assert rows_["inbound", "192.0.2.30", HIJACKED]["finding"]
    assert not rows_["inbound", "192.0.2.31", INBOUND]["finding"]
    weak = rows_["outbound", MANAGED, COMPROMISED]
    assert not weak["finding"] and weak["severity"] == "medium"
    assert {h["proof"] for h in weak["lists"]} == {"context"}
    assert not rows_["outbound", "192.0.2.13", SCANNER]["finding"]
    assert seen["strong"] == sum(1 for m in seen["matches"] if m["finding"])
    assert seen["matches"][0]["severity"] == "high" and seen["strong"] < seen["total"]
    assert (
        client.get("/threat-intel/seen", params={"site": "nowhere"}).json()["matches"]
        == []
    )
    # Incidents asks for the findings of an interval: strong ones only, one per
    # client and address or name, with the first and the last sighting.
    with db.engine.connect() as c:
        events = tf.incident_events(c, "default", 0, db.now() + 60)
        assert tf.incident_events(c, "default", db.now() + 30, db.now() + 60) == []
        assert tf.incident_events(c, "another tenant", 0, db.now() + 60) == []
    by_key = {e["key"]: e for e in events}
    assert len(by_key) == len(events)
    beacon = next(e for e in events if e["ip"] == "192.0.2.10" and C2 in e["key"])
    assert beacon["title"] == "Connected to a known bad address"  # allowed once
    assert beacon["severity"] == "high" and C2 in beacon["text"]
    assert beacon["at"] <= beacon["last"] and beacon["page"] == "threatintel"
    assert {e["severity"] for e in events} <= {"high", "medium"}
    assert not [e for e in events if SCANNER in e["key"]]  # context only
    assert [e["title"] for e in events if HIJACKED in e["key"]] == [
        "A known bad address connected in"
    ]
    assert not [e for e in events if INBOUND in e["key"] or COMPROMISED in e["key"]]
    assert [e["title"] for e in events if "www.c2.badness.example.net" in e["key"]] == [
        "Looked up a known bad name"
    ]
    brief = client.get("/threat-intel/summary").json()
    assert (
        brief["enabled"]
        and brief["sources_ready"] == 12
        and brief["sources_failing"] >= 5
    )
    assert brief["indicators"] == 20 and brief["matches_24h"] == 6 and brief["finished"]
    assert len(brief["alerts"]) == 6 and all(a["severity"] in ("high", "medium") for a in brief["alerts"])  # fmt: skip

    # Looking one thing up.
    def find(q):
        return client.get("/threat-intel/lookup", params={"q": q}).json()

    assert find(C2)["lists"][0]["name"] == "abuse.ch Feodo Tracker"
    assert find("100.43.70.9")["lists"][0]["category"] == "Hijacked or criminal network"
    assert find("www.login-bank.example.org")["listed"]
    assert find("hxxp://bad-downloads[.]example[.]com/a.exe")["listed"]
    assert find("https://github.com/someone/repo/raw/a.exe")["listed"]  # this page only
    assert not find("https://github.com/someone/else")["listed"]
    assert find("AB" * 20)["lists"][0]["category"] == "Malware TLS certificate"
    assert find("cd" * 16)["lists"][0]["feed"] == "sslbl_ja3"
    assert not find("example.org")["listed"] and not find("192.168.1.1")["listed"]
    # The answer says whether a client that goes there gets a finding.
    assert find("100.43.70.9")["finding"] is True
    assert find(COMPROMISED)["listed"] and find(COMPROMISED)["finding"] is False
    assert find("AB" * 20)["finding"] is None  # nothing reports a certificate yet
    assert "private" in find("192.168.1.1")["note"]
    assert "large provider" in find("drive.google.com")["note"]
    assert (
        client.get("/threat-intel/lookup", params={"q": "not a thing!"}).status_code
        == 422
    )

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
    assert tf.run_due(sleep=lambda _: None) is not None  # its entries are removed
    assert "feodo" not in sources()
    with db.engine.connect() as c:
        assert not db.run(
            c, "SELECT 1 FROM threat_indicators WHERE feed='feodo'"
        ).first()

    # Feed errors report only the host and status, never the key in the URL.
    calls.clear()
    mocked(monkeypatch, calls, fail=("urlhaus-api.abuse.ch",))
    assert client.post("/threat-intel/refresh").status_code == 202
    assert tf.run_due() is not None
    # "Refresh now" retries what failed and leaves alone what was read within the hour.
    asked = {r.url.host for r in calls}
    assert "www.botvrij.eu" in asked and not asked & {
        "rules.emergingthreats.net",
        "www.spamhaus.org",
    }
    with db.engine.begin() as c:
        db.run(c, "UPDATE threat_sources SET fetched=fetched-7200,tried=tried-7200")
    client.post("/threat-intel/refresh")
    s = tf.run_due(sleep=lambda _: None)
    assert s["errors"]["urlhaus"] == "urlhaus-api.abuse.ch: HTTP 503"
    page = client.get("/threat-intel").json()
    assert "secret-key" not in json.dumps(page)
    urlhaus = next(f for f in page["feeds"] if f["id"] == "urlhaus")
    # The last good copy keeps matching while the download fails.
    assert urlhaus["state"] == "stale" and urlhaus["count"] == 5
    assert find("bad-downloads.example.com")["listed"]
    assert page["kinds"]["ip"] >= 5 and page["keys"]["abuse"]["saved"]


def test_each_list_keeps_its_own_schedule(client, monkeypatch):
    site_with_firewall(client)
    calls = []
    mocked(monkeypatch, calls)
    tf.run_due()
    first = sources()
    with db.engine.connect() as c:
        rev = tf.revision(c)
    assert first["et_compromised"]["changed"]

    def asked():
        return sorted({r.url.host for r in calls})

    # Twelve hours later the 12-hour lists are read again, the daily ones are not,
    # and failed downloads are retried.
    calls.clear()
    with db.engine.begin() as c:
        db.run(
            c,
            "UPDATE threat_sources SET fetched=fetched-:s,tried=tried-:s WHERE fetched>0",
            s=13 * 3600,
        )
        db.run(
            c, "UPDATE threat_sources SET tried=tried-:s WHERE fetched=0", s=13 * 3600
        )
        db.run(c, "UPDATE threat_sources SET changed=1")
    assert tf.run_due() is not None
    assert "rules.emergingthreats.net" in asked() and "www.spamhaus.org" not in asked()
    again = sources()
    # The same download writes nothing: no entry changed and the revision stays.
    assert again["et_compromised"]["changed"] == 1
    assert (
        again["et_compromised"]["fetched"]
        > first["et_compromised"]["fetched"] - 13 * 3600
    )
    with db.engine.connect() as c:
        assert tf.revision(c) == rev

    # A list that suddenly comes back empty keeps its last good copy.
    global ET
    keep, ET = ET, "# maintenance\n"
    try:
        with db.engine.begin() as c:
            db.run(
                c,
                "UPDATE threat_sources SET fetched=fetched-:s,tried=tried-:s",
                s=13 * 3600,
            )
        tf.run_due()
        row = sources()["et_compromised"]
        assert row["items"] == 2 and "came back empty" in row["error"]
        with db.engine.connect() as c:
            assert tf.match_ips(c, [COMPROMISED])
        # After a month without a good download the old entries are not trusted any more.
        with db.engine.begin() as c:
            db.run(
                c,
                "UPDATE threat_sources SET fetched=fetched-:s,tried=tried-:s",
                s=31 * 86400,
            )
        tf.run_due()
        assert sources()["et_compromised"]["items"] == 0
        with db.engine.connect() as c:
            assert COMPROMISED not in tf.match_ips(c, [COMPROMISED]) or all(
                f != "et_compromised"
                for f, _ in tf.match_ips(c, [COMPROMISED])[COMPROMISED]
            )
    finally:
        ET = keep


def test_a_list_that_shrinks_overnight_is_not_believed(client, monkeypatch):
    site_with_firewall(client)
    fill(
        "et_compromised",
        [("ip", f"45.9.{i // 250}.{i % 250 + 1}", "") for i in range(1500)],
    )
    calls = []
    mocked(monkeypatch, calls)
    assert tf.refresh_feed(
        httpx.Client(transport=transport(calls)), ts.FEEDS["et_compromised"]
    ) == (
        "The list shrank from 1500 to 2 entries. The last good copy is kept for 7 days."
    )
    row = sources()["et_compromised"]
    assert row["items"] == 1500 and "shrank" in row["error"]
    with db.engine.connect() as c:
        assert tf.match_ips(c, ["45.9.1.1"]) and not tf.match_ips(c, [COMPROMISED])
    # After a week the publisher is believed.
    with db.engine.begin() as c:
        db.run(c, "UPDATE threat_sources SET fetched=fetched-:s", s=8 * 86400)
    assert (
        tf.refresh_feed(
            httpx.Client(transport=transport(calls)), ts.FEEDS["et_compromised"]
        )
        is None
    )
    assert sources()["et_compromised"]["items"] == 2


def test_a_paged_source_stays_on_its_host(client, monkeypatch):
    site_with_firewall(client)
    assert client.post(
        "/threat-intel/settings", json={"otx_key": "otx-secret"}
    ).is_success
    asked = []

    def handler(request):
        asked.append(request)
        if request.url.host != "otx.alienvault.com":
            return httpx.Response(404)
        assert request.headers["X-OTX-API-KEY"] == "otx-secret"
        page = request.url.params.get("page", "1")
        following = {
            "1": "https://otx.alienvault.com/api/v1/pulses/subscribed?page=2",
            "2": "https://elsewhere.example.com/api/v1/pulses/subscribed?page=3",
        }.get(page)
        return httpx.Response(
            200,
            json={
                "next": following,
                "results": [
                    {
                        "name": f"Report {page}",
                        "indicators": [
                            {"indicator": f"45.9.20.{page}", "type": "IPv4"}
                        ],
                    }
                ],
            },
        )

    monkeypatch.setattr(
        tf,
        "_client",
        lambda transport_=None: httpx.Client(transport=httpx.MockTransport(handler)),
    )
    tf.run_due()
    otx = [r for r in asked if r.url.host == "otx.alienvault.com"]
    assert len(otx) == 2 and "modified_since=" in str(otx[0].url)
    assert not [r for r in asked if r.url.host == "elsewhere.example.com"]
    assert sources()["otx"]["items"] == 2
    with db.engine.connect() as c:
        assert tf.match_ips(c, ["45.9.20.2"]) == {"45.9.20.2": [("otx", "Report 2")]}
    assert "otx-secret" not in json.dumps(client.get("/threat-intel").json())


def test_directory_shows_every_known_source_and_why(client, monkeypatch):
    site_with_firewall(client)
    fill("spamhaus_drop", [("cidr", DROP_NET, "SBL1")])
    d = client.get("/threat-intel/directory").json()
    assert len(d["sources"]) == 163 and len(d["misp"]) == 111
    by = {e["id"]: e for e in d["sources"]}
    assert by["spamhaus-drop-v4"]["state"] == "in_use"
    assert (
        by["threatfox"]["state"] == "needs_key"
        and by["openphish"]["state"] == "consent"
    )
    assert "Personal use" in by["openphish"]["note"]
    assert (
        by["recorded-future"]["state"] == "paid" and by["cisa-kev"]["state"] == "cves"
    )
    assert (
        by["greynoise"]["state"] == "lookup"
        and by["shadowserver"]["state"] == "members"
    )
    # Every entry has a state with a name, a reason and a safe link; none is left blank.
    for e in d["sources"] + d["misp"]:
        assert (
            e["state"] in d["states"] and e["note"] and e["link"].startswith("http")
        ), e
    # Every list named in the directory exists, and every list is in the directory.
    raw = json.loads(Path("threat_directory.json").read_text(encoding="utf-8"))
    named = {f for e in raw["sources"] + raw["misp"] for f in e.get("feeds", ())}
    assert named <= set(ts.FEEDS)
    assert set(ts.FEEDS) - named <= {"binarydefense", "greensnow"} | {f for f in named}
    assert sum(d["counts"].values()) == 163 and "CC BY-SA" in d["misp_attribution"]


def test_lists_not_for_commercial_use_need_a_decision(client, monkeypatch):
    site_with_firewall(client)
    calls = []
    mocked(monkeypatch, calls)
    tf.run_due()
    assert not [r for r in calls if "openphish" in r.url.path]
    page = client.get("/threat-intel").json()
    openphish = next(f for f in page["feeds"] if f["id"] == "openphish")
    assert openphish["terms"] == "noncommercial" and openphish["state"] == "consent"
    assert client.post(
        "/threat-intel/settings", json={"use": {"openphish": True}}
    ).is_success
    tf.run_due()
    assert [r for r in calls if "openphish" in r.url.path]
    row = sources()["openphish"]
    assert json.loads(row["kinds"]) == {"domain": 2, "url": 2}
    log = client.get("/audit").json()
    text = json.dumps(log)
    assert "OpenPhish community feed turned on (terms: Personal use" in text
    # And off again: gone at the next pass.
    assert client.post(
        "/threat-intel/settings", json={"use": {"openphish": False}}
    ).is_success
    tf.run_due()
    assert "openphish" not in sources()


def test_flow_records_are_matched_too(client, monkeypatch):
    site_with_firewall(client)
    fill("feodo", [("ip", C2, "QakBot")])
    fill("blocklist_de", [("ip", SCANNER, "")])
    hour = db.now() // 3600 * 3600
    with db.engine.begin() as c:
        db.run(
            c,
            """INSERT INTO flow_exporters(id,tenant,site,address,kind,via,first_seen,last_seen)
            VALUES('ex','default',:s,'192.0.2.2','netflow','central',:t,:t)""",
            s=SITE,
            t=hour,
        )

        def flow(client_, server, up, port=443, flows_=3):
            db.run(
                c,
                """INSERT INTO flow_usage(exporter,step,bucket,client,server,proto,port,app,up,in_if,out_if,echo,bytes,packets,flows)
                VALUES('ex',3600,:b,:cl,:s,6,:p,'',:u,1,2,0,9000,30,:f)""",
                b=hour,
                cl=client_,
                s=server,
                p=port,
                u=up,
                f=flows_,
            )

        # Answered in both directions: the connection worked.
        flow("192.0.2.40", C2, 1)
        flow("192.0.2.40", C2, 0)
        # Only ever went out: nothing answered.
        flow("192.0.2.41", C2, 1)
        # A scanner knocking without an answer is the Internet's background.
        flow(SCANNER, "192.0.2.42", 1, 22)
        flow("192.0.2.43", CLEAN, 1)
    user = {"tenant": "default", "scope": ""}
    with db.engine.connect() as c:
        found = tf.scan(c, user)["flows"]
        wide = tf.scan(c, user, context=True)["flows"]
    got = {f["internal"]: f for f in found}
    assert set(got) == {"192.0.2.40", "192.0.2.41"}
    assert got["192.0.2.40"]["action"] == "allow" and got["192.0.2.40"]["hits"] == 6
    assert (
        got["192.0.2.40"]["direction"] == "out" and got["192.0.2.40"]["proto"] == "tcp"
    )
    assert (
        got["192.0.2.41"]["action"] == "block"
        and got["192.0.2.41"]["source"] == "netflow"
    )
    assert {f["internal"] for f in wide} == set(got)
    findings = client.get("/suspicious").json()["findings"]
    levels = {
        f["ips"][0]: f["severity"]
        for f in findings
        if f["rule"] == "threat_destination"
    }
    assert levels == {"192.0.2.40": "high", "192.0.2.41": "medium"}


def test_vpn_sign_ins_and_a_sites_own_address(client, monkeypatch):
    uid = site_with_firewall(client)
    fill("tor_exits", [("ip", SCANNER, "")])
    fill("spamhaus_drop", [("cidr", DROP_NET, "SBL1")])
    t = db.now()
    with db.engine.begin() as c:
        db.run(
            c,
            """INSERT INTO vpn_sessions(id,tenant,site,source,username,who,ip,public_ip,started,seen)
            VALUES('v1','default',:s,:f,'j.doe','j.doe','10.9.0.2',:p,:t,:t),
                  ('v2','default',:s,:f,'a.ok','a.ok','10.9.0.3',:p2,:t,:t)""",
            s=SITE,
            f=uid,
            p=SCANNER,
            p2=CLEAN,
            t=t,
        )
    seen = client.get("/threat-intel/seen").json()["matches"]
    assert [(m["kind"], m["who"], m["indicator"], m["category"]) for m in seen] == [
        ("vpn", "j.doe", SCANNER, "Tor exit")
    ]


def test_dns_agent_lookups_join_the_scan(client, monkeypatch):
    """dns_lookups.py (another module) hands over the lookups it flagged."""
    import sys
    import types

    site_with_firewall(client)
    fill("certpl", [("domain", "login-bank.example.org", "")])
    module = types.ModuleType("dns_lookups")
    module.flagged = lambda c, user, site, window: [
        {
            "site": SITE,
            "client": "192.0.2.50",
            "mac": "aa:bb:cc:00:00:50",
            "name": "login-bank.example.org",
            "hits": 4,
            "blocked": 0,
            "last": db.now(),
            "hits_list": [["certpl", ""]],
        }
    ]
    monkeypatch.setitem(sys.modules, "dns_lookups", module)
    with db.engine.connect() as c:
        dns = tf.scan(c, {"tenant": "default", "scope": ""})["dns"]
    assert dns[0]["internal"] == "192.0.2.50" and dns[0]["hits_list"] == [
        ("certpl", "")
    ]
    finding = next(
        f
        for f in client.get("/suspicious").json()["findings"]
        if f["rule"] == "threat_domain"
    )
    assert finding["ips"] == ["192.0.2.50"] and finding["severity"] == "high"
    # A broken hand-over never breaks the page.
    module.flagged = lambda *a: 1 / 0
    assert client.get("/suspicious").is_success


def test_feeds_off_means_no_outbound_calls(client, monkeypatch):
    monkeypatch.setenv("STRATUM_THREAT_FEEDS", "0")
    site_with_firewall(client)
    fill("feodo", [("ip", C2, "QakBot")])
    assert tf.run_due() is None
    assert client.post("/suspicious/feeds/refresh").status_code == 409
    assert client.get("/suspicious/feeds").json()["feeds"][0]["state"] == "off"
    assert client.get("/threat-intel/lookup", params={"q": C2}).status_code == 409
    assert client.get("/threat-intel/seen").json() == {
        "enabled": False,
        "matches": [],
        "window": tf.WINDOW,
    }
    assert client.get("/threat-intel/summary").json()["sources_total"] == 0
    with db.engine.connect() as c:
        assert tf.match_ips(c, [C2]) == {}
    assert suspicious.evaluate  # page still works
    assert client.get("/suspicious").is_success


def test_shared_refreshes_need_a_platform_administrator(client):
    from test_app import login
    from test_delegation import grant

    login(client)
    assert grant(client, "org-admin", "admin").is_success
    login(client, "org-admin")
    assert client.post("/suspicious/feeds/refresh").status_code == 403
    assert client.post("/threat-intel/refresh").status_code == 403
    assert client.post("/cves/refresh").status_code == 403
    for body in (
        {"vt": True},
        {"use": {"openphish": True}},
        {"allow_domains": ["x.example.com"]},
    ):
        assert client.post("/suspicious/feeds/settings", json=body).status_code == 403
        assert client.post("/threat-intel/settings", json=body).status_code == 403
    assert client.get("/suspicious/feeds").is_success
    assert client.get("/threat-intel").is_success
    assert client.get("/threat-intel/lookup", params={"q": "example.org"}).is_success


# ---- How much a match proves ---------------------------------------------------

CHECKED = (
    "spamhaus_drop",
    "spamhaus_drop6",
    "feodo",
    "sslbl_ip",
    "sslbl_cert",
    "certpl",
    "urlhaus",
    "threatfox",
    "malwarebazaar",
    "c2intel",
    "openphish",
)
WIDE = ("hagezi_tif", "phishing_db", "infoblox", "digitalside", "threatview")
ATTACKERS = ("et_compromised", "et_block", "hagezi_tif_ips", "ipsum", "blocklist_de")


def test_a_checked_list_alerts_alone_and_a_wide_one_needs_a_second():
    # One match on a list whose entries somebody checked is a finding, in or out.
    for fid in CHECKED:
        assert tf.alerting([(fid, "")]), fid
        assert tf.alerting([(fid, "")], inbound=True), fid
        assert tf.describe([(fid, "")])[0]["proof"] == "alone"
    assert tf.alerting([("virustotal", "12 of 90 engines")])
    assert tf.alerting([("flare", "")], inbound=True)  # Stratum Flare, as before
    # Nothing that means malware or is of high weight was made weaker by mistake.
    assert {
        f.id
        for f in ts.FEEDS.values()
        if (f.category in ts.BEACON or f.severity == "high") and ts.proof(f) != ts.ALONE
    } == set()
    # A wide collection alone is not, whatever its weight says.
    for fid in WIDE:
        assert ts.FEEDS[fid].severity == "medium"
        assert not tf.alerting([(fid, "")]), fid
        assert tf.describe([(fid, "")])[0]["proof"] == "second"
    # Two of them are, unless both are one publisher's.
    assert tf.alerting([("hagezi_tif", ""), ("phishing_db", "")])
    assert tf.alerting([("infoblox", ""), ("digitalside", "")])
    assert not tf.alerting([("phishing_db", ""), ("phishing_db_links", "")])
    # A checked list next to anything still is, in any order.
    assert tf.alerting([("hagezi_tif", ""), ("blocklist_de", ""), ("feodo", "Emotet")])
    # Lists of attackers never are: not alone, not together, not as the second voice.
    for fid in ATTACKERS:
        assert not tf.alerting([(fid, "")]), fid
        assert not tf.alerting([(fid, ""), ("hagezi_tif", "")]), fid
    assert not tf.alerting([(f, "") for f in ATTACKERS])
    # From outside in, only a checked list counts: every open port meets the rest.
    assert not tf.alerting([("hagezi_tif", ""), ("phishing_db", "")], inbound=True)
    # Every list has its place, and firewalls go by weight, which did not change.
    assert {ts.proof(f) for f in ts.FEEDS.values()} == {"alone", "second", "context"}
    assert {
        f: ts.FEEDS[f].severity
        for f in ("et_compromised", "et_block", "hagezi_tif_ips")
    } == {"et_compromised": "medium", "et_block": "medium", "hagezi_tif_ips": "medium"}


def test_one_wide_list_is_noted_until_a_second_agrees_or_the_switch_is_on(client):
    import dns_lookups

    uid = site_with_firewall(client)
    fill("hagezi_tif", [("domain", "shop.scam.example", ""), ("domain", "both.example", "")])  # fmt: skip
    fill("phishing_db", [("domain", "both.example", "")])
    fill("certpl", [("domain", "login-bank.example.org", "phish")])
    fill("hagezi_tif_ips", [("ip", COMPROMISED, "")])
    fill("digitalside", [("ip", INBOUND, "")])
    fill("feodo", [("ip", C2, "QakBot")])
    lines = [
        "<30>Dec 19 05:00:00 gw dnsmasq[1]: query[A] shop.scam.example from 192.0.2.50",
        "<30>Dec 19 05:00:00 gw dnsmasq[1]: query[A] www.both.example from 192.0.2.51",
        "<30>Dec 19 05:00:00 gw dnsmasq[1]: query[A] login-bank.example.org from 192.0.2.52",
        f"<134>Dec 19 05:00:00 fw filterlog[1]: 5,,,1000,igb1,match,pass,out,4,0x0,,64,1,0,DF,6,tcp,60,192.0.2.53,{COMPROMISED},51000,443,0,S,1,,64240,,mss",
        f"<134>Dec 19 05:00:00 fw filterlog[1]: 5,,,1000,igb1,match,pass,out,4,0x0,,64,1,0,DF,6,tcp,60,192.0.2.54,{INBOUND},51000,443,0,S,1,,64240,,mss",
        f"<134>Dec 19 05:00:00 fw filterlog[1]: 5,,,1000,igb1,match,pass,out,4,0x0,,64,1,0,DF,6,tcp,60,192.0.2.55,{C2},51000,443,0,S,1,,64240,,mss",
    ]
    with db.engine.begin() as c:
        fw.ingest(c, "default", SITE, uid, [{"raw": line} for line in lines])

    def flagged():
        data = client.get("/suspicious").json()
        return {
            ip
            for f in data["findings"]
            if f["rule"].startswith("threat")
            for ip in f["ips"]
        }

    # The real hits still alert: the phishing name CERT Polska checked, the botnet
    # server, and the name two collections agree on.
    assert flagged() == {"192.0.2.51", "192.0.2.52", "192.0.2.55"}
    user = {"tenant": "default", "scope": ""}
    with db.engine.connect() as c:
        events = {e["ip"] for e in tf.incident_events(c, "default", 0, db.now() + 60)}
        # The DHCP/DNS agent's findings follow the same rule: low raises no alert.
        assert dns_lookups._severity([("hagezi_tif", "")]) == "low"
        assert dns_lookups._severity([("hagezi_tif_ips", "")]) == "low"
        assert dns_lookups._severity([("certpl", "phish")]) == "high"
        assert dns_lookups._severity([("hagezi_tif", ""), ("phishing_db", "")]) == "medium"  # fmt: skip
        everything = tf.scan(c, user, context=True)
    assert events == {"192.0.2.51", "192.0.2.52", "192.0.2.55"}
    assert client.get("/threat-intel/summary").json()["matches_24h"] == 3
    # Nothing is hidden: the other three are on the page, marked as noted only.
    assert len(everything["flows"]) + len(everything["dns"]) == 6
    seen = client.get("/threat-intel/seen").json()
    noted = {m["who"] for m in seen["matches"] if not m["finding"]}
    assert noted == {"192.0.2.50", "192.0.2.53", "192.0.2.54"} and seen["strong"] == 3
    assert [m["finding"] for m in seen["matches"]] == [True] * 3 + [False] * 3
    status = client.get("/threat-intel").json()
    proofs = {f["id"]: f["proof"] for f in status["feeds"]}
    assert proofs["hagezi_tif"] == "second" and proofs["feodo"] == "alone"
    assert proofs["et_compromised"] == "context" and status["single"] is False

    # A platform administrator can have the old rule back for the wide collections.
    try:
        saved = client.post("/threat-intel/settings", json={"single": True})
        assert saved.is_success and saved.json()["single"] is True
        assert flagged() == {
            "192.0.2.50",
            "192.0.2.51",
            "192.0.2.52",
            "192.0.2.54",
            "192.0.2.55",
        }  # 192.0.2.53 met a list of attack sources: still context
        assert "needs a second list" not in json.dumps(client.get("/audit").json())
        assert "raises a finding again" in json.dumps(client.get("/audit").json())
        assert client.post("/threat-intel/settings", json={"single": False}).is_success
        assert flagged() == {"192.0.2.51", "192.0.2.52", "192.0.2.55"}
    finally:
        tf._single["on"] = False
