"""DNS lookups per client: the agent's reader (dns_watch.py), its way through the site
connector, and Security › DNS lookups (dns_lookups.py)."""

import struct
import time

import pytest

import dhcp_role
import dns_lookups
import dns_watch
import threat_feeds
from test_app import login
from test_client_identity import Site
from test_connectors import SITE

NOW = 1_790_000_000


def wide(text):
    return text.encode("utf-16-le") + b"\0\0"


def message(name, *answers):
    """A DNS answer as it is on the wire."""
    asked = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    out = struct.pack(">6H", 7, 0x8180, 1, len(answers), 0, 0) + asked + b"\0\1\0\1"
    for kind, data in answers:
        out += b"\xc0\x0c" + struct.pack(">HHIH", kind, 1, 60, len(data)) + data
    return out


def success(client, name, kind=1, zone="..Cache", aa=0, packet=b""):
    """Event 257 RESPONSE_SUCCESS with the fields its manifest lists."""
    return (
        b"\0" + b"192.0.2.2\0" + client.encode() + b"\0" + bytes([aa, 0])
        + name.encode() + b"\0" + struct.pack("<IIBIII", kind, 7, 0, 0, 53000, 0x8180)
        + wide("Default") + wide(zone) + wide("NULL")
        + struct.pack("<I", len(packet)) + packet + wide("later versions add more")
    )  # fmt: skip


def failure(client, name, code=3, kind=1, zone="..Cache"):
    return (
        b"\0" + b"192.0.2.2\0" + wide("Resolver signaled error") + client.encode() + b"\0"
        + name.encode() + b"\0" + struct.pack("<IIIII", kind, 7, code, 53000, 0x8183)
        + wide(zone) + wide("NULL") + struct.pack("<I", 0)
    )  # fmt: skip


# ------------------------------------------------------------------ the agent


def test_events_of_the_dns_server():
    packet = message(
        "www.example.com",
        (5, b"\3cdn\xc0\x10"),
        (1, bytes([8, 8, 4, 4])),
        (1, bytes([192, 168, 1, 1])),
        (28, bytes.fromhex("20014860486000000000000000008888")),
    )
    found = dns_watch.event(
        257, success("192.0.2.50", "www.Example.com.", packet=packet)
    )
    assert found["client"] == "192.0.2.50" and found["name"] == "www.Example.com."
    assert (found["type"], found["code"], found["own"]) == (1, 0, False)
    # Private addresses say nothing about a threat list.
    assert dns_watch.addresses(found["packet"]) == ["8.8.4.4", "2001:4860:4860::8888"]
    assert dns_watch.event(
        257, success("192.0.2.50", "dc01.corp.example.", zone="corp.example")
    )["own"]
    bad = dns_watch.event(258, failure("fe80::1%4", "gone.example.net."))
    assert (bad["client"], bad["name"], bad["code"]) == (
        "fe80::1%4",
        "gone.example.net.",
        3,
    )
    # Another event, or one that is cut off, is left out.
    assert dns_watch.event(256, success("192.0.2.50", "x.")) is None
    whole = failure("192.0.2.50", "gone.example.net.")
    assert all(dns_watch.event(258, whole[:n]) is None for n in range(40))
    for n in range(len(packet)):
        dns_watch.addresses(packet[:n])
    assert dns_watch.addresses(b"\0" * 12 + b"\xff" * 40) == []


def tally(clock=None):
    return dns_watch.Tally(clock or (lambda: NOW))


def asked(t, client, name, kind=1, code=0, own=False, packet=b"", at=NOW):
    t.add(
        {"client": client, "name": name, "type": kind, "code": code, "own": own, "packet": packet},
        at,
    )  # fmt: skip


def test_lookups_are_added_up_and_sent_again_until_they_arrive():
    t = tally()
    asked(
        t,
        "192.0.2.50",
        "WWW.example.com.",
        packet=message("www.example.com", (1, bytes([8, 8, 8, 8]))),
    )
    asked(t, "192.0.2.50", "www.example.com.", kind=28, at=NOW + 5)
    asked(t, "::1", "own.example.com.", code=3)
    asked(t, "192.0.2.50", "bad name.example.com.")
    rows, answers, dropped = t.take()
    hour = NOW - NOW % 3600
    assert rows == [
        [hour, "192.0.2.50", "www.example.com", 2, 0, "A,AAAA", 0, NOW, NOW + 5],
        [hour, "self", "own.example.com", 1, 1, "A", 0, NOW, NOW],
    ]
    assert answers == {"www.example.com": ["8.8.8.8"]} and dropped == 0
    # The report did not arrive: the next one has both.
    asked(t, "192.0.2.50", "www.example.com.", at=NOW + 9)
    rows, answers, _ = t.take()
    assert rows[0][3:] in ([3, 0, "A,AAAA", 0, NOW, NOW + 9],) and len(rows) == 2
    assert answers == {"www.example.com": ["8.8.8.8"]}
    t.done()
    assert t.take() == ([], {}, 0)


def test_a_client_that_makes_up_names_does_not_push_out_others(monkeypatch):
    monkeypatch.setattr(dns_watch, "NAMES_PER_CLIENT", 5)
    monkeypatch.setattr(dns_watch, "KEYS", 8)
    t = tally()
    for i in range(50):
        asked(t, "192.0.2.66", f"x{i}.data.tunnel.example.")
    asked(t, "192.0.2.50", "www.example.com.")
    rows = {(r[1], r[2]): r[3] for r in t.take()[0]}
    assert rows[("192.0.2.66", "*.tunnel.example")] == 45
    assert rows[("192.0.2.50", "www.example.com")] == 1 and len(rows) == 7
    assert dns_watch.parent("a.b.example.co.uk") == "example.co.uk"
    assert dns_watch.parent("a.b.example.com") == "example.com"
    t.done()
    for i in range(20):
        asked(t, f"192.0.2.{i + 1}", "www.example.com.")
    assert t.take()[2] == 12


class Reading:
    """Stands in for the Windows session."""

    def __init__(self, problem=None):
        self.problem, self.running, self.closed = problem, False, 0

    def start(self):
        self.running = not self.problem
        return self.problem

    def lost(self):
        return 0

    def close(self):
        self.running, self.closed = False, self.closed + 1


def agent(path, dns=True):
    a = dhcp_role.Collector(
        path,
        run=lambda script: {"role": dns, "dns": dns} if "DnsServer" in script else {"role": False},
        classes=lambda *_: {},
    )  # fmt: skip
    a.session = Reading()
    return a


def test_the_agent_reads_lookups_only_when_stratum_asks_and_there_is_dns(tmp_path):
    a = agent(tmp_path / "a")
    assert a.reports()[0]["watch"] == {"state": "off", "lost": 0}
    a.follow_lookups(True)  # whether there is DNS is known after the first report
    assert not a.session.running
    a.commit()
    a.follow_lookups(True)
    asked(a.tally, "192.0.2.50", "www.example.com.", at=time.time())
    head, lookups = a.reports()
    assert head["watch"]["state"] == "on" and "lookups" not in head
    assert lookups["lookups"][0][2] == "www.example.com" and lookups["batch"]
    a.commit()
    assert len(a.reports()) == 1
    a.session.running = False  # somebody ended the session
    assert a.reports()[0]["watch"]["state"] == "failed"
    a.follow_lookups(False)
    assert a.watch == {"state": "off"} and a.session.closed
    a.session = Reading("Windows did not let the agent read DNS lookups (denied).")
    a.follow_lookups(True)
    assert "denied" in a.reports()[0]["watch"]["text"]
    none = agent(tmp_path / "b", dns=False)
    none.reports()
    none.commit()
    none.follow_lookups(True)
    assert not none.session.running
    # Not on Windows: a sentence, not a crash.
    if dns_watch.sys.platform != "win32":
        assert "Windows" in dns_watch.Session(tally()).start()


def test_an_agent_installed_before_this_goes_on_without_it(tmp_path, monkeypatch):
    monkeypatch.setattr(dhcp_role, "dns_watch", None)
    a = dhcp_role.Collector(
        tmp_path, run=lambda _: {"role": False}, classes=lambda *_: {}
    )
    a.follow_lookups(True)
    assert "watch" not in a.reports()[0]
    a.commit()


# ------------------------------------------------------------------ Stratum

LISTED = {"evil.example": ("urlhaus", "Mozi")}


@pytest.fixture
def lists(monkeypatch):
    """Threat lists with the two calls the lookups use."""
    held = {"domains": dict(LISTED), "ips": {}, "revision": 1}

    def domains(c, names):
        found = {}
        for name in names:
            parts = name.split(".")
            hits = [
                held["domains"][p]
                for i in range(len(parts))
                if (p := ".".join(parts[i:])) in held["domains"]
            ]
            if hits:
                found[name] = hits
        return found

    monkeypatch.setattr(threat_feeds, "match_domains", domains, raising=False)
    monkeypatch.setattr(
        threat_feeds,
        "match_ips",
        lambda c, ips: {i: [held["ips"][i]] for i in ips if i in held["ips"]},
        raising=False,
    )
    monkeypatch.setattr(
        threat_feeds, "revision", lambda c: held["revision"], raising=False
    )
    return held


class Lab:
    def __init__(self, client, monkeypatch, tmp_path):
        self.client, self.site, self.batch = (
            client,
            Site(client, monkeypatch, tmp_path),
            0,
        )
        added = client.post("/dhcp-servers", json={"site": SITE, "name": "dc01"}).json()
        pair = {
            "nonce": "n",
            "code": added["code"],
            "host": "DC01",
            "address": "192.0.2.5",
            "agent": "2.3.0",
        }
        jobs = self.site.exchange({"dhcp": {"pair": [pair]}})["dhcp"]
        self.uid, self.link = added["id"], jobs["agents"]["link"]
        self.report(
            roles={"dhcp": True, "dns": True},
            watch={"state": "on", "lost": 0},
            leases=[
                {"ip": "192.0.2.50", "mac": "aabbccddee10", "hostname": "LAPTOP-7"}
            ],
        )

    def report(self, **fields):
        item = {"id": self.uid, "address": "192.0.2.5", "agent": "2.3.0", **fields}
        return self.site.exchange({"dhcp": {"reports": [item]}})

    def lookups(self, *rows, answers=None, batch=None):
        self.batch += 1
        t = int(time.time())
        full = [
            [t - t % 3600, c, n, hits, failed, "A", own, t - 5, t]
            for c, n, hits, failed, own in rows
        ]
        return self.report(
            lookups=full, answers=answers or {}, batch=batch or f"b{self.batch}"
        )

    def page(self, hours=24):
        return self.client.get(f"/dns-lookups?hours={hours}").json()

    def log(self, **ask):
        return self.client.post("/dns-lookups/log", json={"site": SITE, **ask}).json()


@pytest.fixture
def lab(client, monkeypatch, tmp_path, lists):
    return Lab(client, monkeypatch, tmp_path)


def test_who_asked_for_what(client, lab):
    assert lab.link["q"] == [lab.uid]  # the agent is asked to read lookups
    rows = (
        ("192.0.2.50", "www.example.com", 3, 0, 0),
        ("192.0.2.51", "www.example.com", 1, 1, 0),
        ("self", "time.example.net", 2, 0, 0),
        ("192.0.2.50", "dc01.corp.example", 9, 0, 1),
    )
    lab.lookups(*rows, batch="same")
    lab.lookups(*rows, batch="same")  # the answer to the connector was lost
    lab.lookups(("192.0.2.50", "www.example.com", 2, 0, 0))
    page = lab.page()
    assert page["servers"][0]["state"] == "reading"
    assert page["total"] == {"hits": 17, "failed": 1, "names": 3, "clients": 3}
    assert page["names"][0] == {
        "name": "www.example.com",
        "hits": 6,
        "failed": 1,
        "clients": 2,
    }
    top = page["clients"][0]
    assert (top["client"], top["called"], top["mac"]) == (
        "192.0.2.50",
        "LAPTOP-7",
        "aa:bb:cc:dd:ee:10",
    )
    assert any(c["client"] == "192.0.2.5" and c["relay"] for c in page["clients"])
    assert sum(p["hits"] for p in page["timeline"]) == 17
    # The log, by name, by what people call the client, and with the own domains.
    assert {r["client"] for r in lab.log(words="EXAMPLE.com")["rows"]} == {
        "192.0.2.50",
        "192.0.2.51",
    }
    assert {r["name"] for r in lab.log(words="laptop")["rows"]} == {"www.example.com"}
    assert lab.log(client="192.0.2.50", own=True)["total"] == 2
    assert [r["client"] for r in lab.log(failed=True)["rows"]] == ["192.0.2.51"]
    assert lab.log(words="100%_")["rows"] == []
    summary = client.get("/dns-lookups/summary").json()
    assert (
        summary["servers"],
        summary["reporting"],
        summary["lookups"],
        summary["malicious"],
    ) == (1, 1, 17, 0)
    # The client's own profile shows them too.
    seen = client.post(
        "/clients/detail", json={"site": SITE, "ip": "192.0.2.50"}
    ).json()["dns_lookups"]
    assert [(n["name"], n["hits"]) for n in seen["names"]] == [("www.example.com", 5)]


def test_rows_an_agent_should_not_send_are_left_out(lab):
    t = int(time.time())
    hour = t - t % 3600
    good = [hour, "192.0.2.50", "ok.example.com", 1, 0, "A", 0, t, t]
    bad = [
        [], ["x"] * 9, [hour, "nobody", "a.example.com", 1, 0, "A", 0, t, t],
        [hour, "192.0.2.50", "<b>.example.com", 1, 0, "A", 0, t, t],
        [hour, "192.0.2.50", "a.example.com", 0, 0, "A", 0, t, t],
        [hour, "192.0.2.50", "a.example.com", True, 0, "A", 0, t, t],
        [hour, "192.0.2.50", "a.example.com", 1, 0, "<A>", 0, t, t],
        [hour - 5 * 86400, "192.0.2.50", "a.example.com", 1, 0, "A", 0, t - 5 * 86400, t - 5 * 86400],
    ]  # fmt: skip
    ahead = [
        hour + 7200,
        "192.0.2.50",
        "ahead.example.com",
        1,
        5,
        "A",
        0,
        t + 7200,
        t + 7200,
    ]
    lab.report(lookups=[*bad, good, ahead], batch="z")
    rows = {r["name"]: r for r in lab.log()["rows"]}
    assert set(rows) == {"ok.example.com", "ahead.example.com"}
    assert rows["ahead.example.com"]["last_seen"] <= t + 5
    assert rows["ahead.example.com"]["failed"] == 1


def test_a_listed_name_is_a_finding(client, lab, lists):
    import db

    lists["ips"]["203.0.113.9"] = ("feodo", "Emotet")
    lab.lookups(
        ("192.0.2.50", "cdn.evil.example", 2, 0, 0),
        ("192.0.2.5", "evil.example", 1, 0, 0),
        ("192.0.2.51", "*.evil.example", 40, 40, 0),
        ("192.0.2.51", "hosted.example.org", 1, 0, 0),
        ("192.0.2.51", "evil.example", 1, 0, 1),
        answers={"hosted.example.org": ["203.0.113.9"], "other": ["203.0.113.9"]},
    )
    threats = {(x["client"], x["name"]): x for x in lab.page()["threats"]}
    assert set(threats) == {
        ("192.0.2.50", "cdn.evil.example"), ("192.0.2.5", "evil.example"),
        ("192.0.2.51", "*.evil.example"), ("192.0.2.51", "hosted.example.org"),
    }  # fmt: skip
    first = threats[("192.0.2.50", "cdn.evil.example")]
    assert first["severity"] == "high" and first["lists"][0]["name"]
    # What a name points to says less than the name itself.
    behind = threats[("192.0.2.51", "hosted.example.org")]
    assert behind["address"] == "203.0.113.9" and behind["severity"] == "medium"
    assert client.get("/dns-lookups/summary").json()["malicious_clients"] == 3
    assert {a["severity"] for a in client.get("/dns-lookups/summary").json()["alerts"]} <= {"high", "medium", "low"}  # fmt: skip
    assert lab.log(words="cdn.evil")["rows"][0]["listed"]
    # Suspicious clients and quarantine: not the DNS server, which asks for others.
    user = {"tenant": "default", "scope": None, "role": "admin"}
    with db.engine.connect() as c:
        tenant = db.run(c, "SELECT tenant FROM dns_threats LIMIT 1").scalar()
        user["tenant"] = tenant
        found = {(x["client"], x["name"]): x for x in dns_lookups.flagged(c, user)}
        told = list(dns_lookups.alerts(c, tenant, SITE))
        t = db.now()
        events = list(dns_lookups.incident_events(c, tenant, t - 86400, t + 60))
        assert not list(dns_lookups.incident_events(c, tenant, 0, t - 7 * 86400))
    assert {e["ip"] for e in events} == {"192.0.2.50", "192.0.2.51"}
    assert len({e["key"] for e in events}) == len(events) == 3
    assert any("points to 203.0.113.9" in e["text"] for e in events)
    assert set(found) == {
        ("192.0.2.50", "cdn.evil.example"),
        ("192.0.2.51", "*.evil.example"),
    }
    assert found[("192.0.2.50", "cdn.evil.example")]["hits_list"] == [
        ("urlhaus", "Mozi")
    ]
    assert found[("192.0.2.51", "*.evil.example")]["blocked"] == 1
    assert {k for k, *_ in told} == {"192.0.2.50", "192.0.2.51"}
    assert all(down for _, _, down, _ in told) and "LAPTOP-7" in told[0][1] + told[1][1]
    # An administrator says that it is fine.
    path = f"/dns-lookups/threats/{first['id']}"
    assert client.post(path, json={"expected": True, "note": "lab"}).is_success
    lab.lookups(("192.0.2.50", "cdn.evil.example", 1, 0, 0))
    with db.engine.connect() as c:
        assert {x["client"] for x in dns_lookups.flagged(c, user)} == {"192.0.2.51"}
        over = {
            k: down
            for k, _, down, _ in dns_lookups.alerts(
                c, tenant, SITE, {"192.0.2.50": True}
            )
        }
    assert over["192.0.2.50"] is False
    again = next(x for x in lab.page()["threats"] if x["id"] == first["id"])
    assert again["expected"] and again["note"] == "lab" and again["hits"] == 3
    assert client.post(path, json={"expected": False}).is_success


def test_new_lists_are_compared_with_earlier_lookups(lab, lists):
    lab.lookups(
        ("192.0.2.50", "later.example.org", 4, 0, 0),
        ("192.0.2.50", "evil.example", 1, 0, 0),
    )
    dns_lookups.refresh()
    assert [x["name"] for x in lab.page()["threats"]] == ["evil.example"]
    # One name is listed later, the other is taken off the list.
    lists["domains"] = {"later.example.org": ("threatfox", "Cobalt Strike")}
    dns_lookups.refresh()
    assert [x["name"] for x in lab.page()["threats"]] == [
        "evil.example"
    ]  # nothing said to look
    lists["revision"] = 2
    dns_lookups.refresh()
    threat = lab.page()["threats"]
    assert [(x["name"], x["hits"], x["mac"]) for x in threat] == [
        ("later.example.org", 4, "aa:bb:cc:dd:ee:10")
    ]


def test_names_and_addresses_are_compared_with_the_stored_lists(client):
    """The real tables of threat_feeds, without a stand-in."""
    import db

    def look(c):
        names = dns_lookups.match_domains(c, ["a.evil-lab.com", "good-lab.com"])
        return names, dns_lookups.match_ips(c, ["8.8.8.8"]), dns_lookups.revision(c)

    with db.engine.begin() as c:
        names, addresses, before = look(c)
        assert names == addresses == {}
        threat_feeds.store(c, "certpl", [("domain", "evil-lab.com", "Phishing")])
        threat_feeds._bump(c)
    with db.engine.begin() as c:
        names, addresses, after = look(c)
    assert set(names) == {"a.evil-lab.com"} and addresses == {}
    assert after != before


def test_a_listed_name_becomes_an_incident(client, lab):
    """The connection to incidents.py, which asks this module for its findings."""
    import incidents

    lab.lookups(("192.0.2.50", "evil.example", 2, 0, 0))
    incidents.work()
    (case,) = client.get(f"/incidents?site={SITE}").json()["incidents"]
    (event,) = client.get(f"/incidents/{case['id']}").json()["entries"]
    assert event["source"] == "dns_lookups" and event["ip"] == "192.0.2.50"
    assert "evil.example" in event["text"] and event["page"] == "dnslookups"
    assert client.get(f"/incidents/summary?site={SITE}").is_success


def test_only_administrators_and_only_while_it_is_on(client, lab):
    lab.lookups(("192.0.2.50", "www.example.com", 1, 0, 0))
    path = f"/dns-lookups/servers/{lab.uid}"
    assert client.post(path, json={"enabled": False}).is_success
    jobs = lab.lookups(("192.0.2.50", "www.example.com", 1, 0, 0))
    assert jobs["dhcp"]["agents"]["link"]["q"] == []
    page = lab.page()
    assert page["servers"][0]["state"] == "off" and page["total"]["hits"] == 1
    login(client, "viewer")
    assert client.get("/dns-lookups").status_code == 403
    assert client.get("/dns-lookups/summary").status_code == 403
    assert client.post("/dns-lookups/log", json={}).status_code == 403
    assert client.post(path, json={"enabled": True}).status_code == 403
    seen = client.post(
        "/clients/detail", json={"site": SITE, "ip": "192.0.2.50"}
    ).json()
    assert "dns_lookups" not in seen
    login(client)
    assert client.post(path + "/clear").is_success
    assert lab.page()["total"]["hits"] == 0


def test_old_lookups_and_those_of_a_removed_agent_go(client, lab):
    lab.lookups(("192.0.2.50", "evil.example", 1, 0, 0))
    assert dns_lookups.prune() == 0
    assert dns_lookups.prune(time.time() + 500 * 86400) == 2
    lab.lookups(("192.0.2.50", "evil.example", 1, 0, 0))
    assert client.post(f"/dhcp-servers/{lab.uid}/remove").is_success
    page = lab.page()
    assert not page["threats"] and not page["total"]["hits"] and not page["servers"]
