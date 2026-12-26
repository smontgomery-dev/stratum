"""Once-a-second pings, the outages in them, and the provider behind an address."""

import base64
import gzip
import json
import socket
import struct
import time

import httpx
import pytest

import connector
import connector_hub as hub
import db
import isp
import provider_logo
import site_probe
import wan_quality
from test_app import login

START = 1_800_000_000


def ticks(plan, targets=("1.1.1.1", "8.8.8.8"), every=1):
    """One character per ping: '.' both answer, 'a' only the first, 'x' none."""
    out = {}
    for i, mark in enumerate(plan):
        first = 0.010 + (i % 2) * 0.002 if mark in ".a" else None
        second = 0.020 if mark == "." else None
        out[START + i * every] = dict(zip(targets, (first, second), strict=True))
    return out


def prober(plan, gateway=None, every=1, now=None):
    p = site_probe.Prober(clock=lambda: p.time)
    p.time = START
    p.config = {
        "every": every,
        "targets": ["1.1.1.1", "8.8.8.8"],
        "gateway": gateway,
        "address": False,
    }
    for tick, answers in ticks(plan, every=every).items():
        for address, took in answers.items():
            p.note(tick, address, took)
    p.time = now or START + len(plan) * every + 60
    return p


def test_three_silent_seconds_are_an_outage_and_two_are_not():
    targets = ["1.1.1.1", "8.8.8.8"]
    assert site_probe.runs(ticks("..xx..x.a"), targets, 1) == []
    assert site_probe.runs(ticks(".xxx.aaaa.xxxx"), targets, 1) == [
        (START + 1, START + 4),
        (START + 10, START + 14),
    ]
    # Seconds nobody pinged do not join two short silences into an outage.
    split = ticks("xx") | {t + 60: v for t, v in ticks("xx").items()}
    assert site_probe.runs(split, targets, 1) == []


def test_blocks_carry_exact_down_seconds_across_their_edge():
    p = prober("." * 8 + "x" * 7 + "." * 5)
    first, second = p.message()["blocks"]
    assert (first["at"], first["seconds"], first["down"]) == (START, 10, [[8, 10]])
    assert (second["at"], second["down"]) == (START + 10, [[0, 5]])
    address, kind, _, sent, lost, average, low, high, jitter = first["targets"][0]
    assert (address, kind, sent, lost) == ("1.1.1.1", "internet", 10, 2)
    assert (average, low, high, jitter) == (110, 100, 120, 20)


def test_nothing_counts_before_the_first_answer_and_blocks_wait_for_delivery():
    assert prober("x" * 40).message() is None
    p = prober("x" * 13 + "." * 17)
    message = p.message()
    # Silence before the first answer may be a network that drops pings.
    assert [(b["at"], b["seconds"], b["down"]) for b in message["blocks"]] == [
        (START + 10, 7, []),
        (START + 20, 10, []),
    ]
    assert p.message()["blocks"] == message["blocks"]  # not acknowledged: again
    p.delivered(message)
    assert p.message() is None


def test_an_open_block_is_held_until_an_outage_can_show():
    assert prober("." * 10, now=START + 12).message() is None
    assert len(prober("." * 10, now=START + 16).message()["blocks"]) == 1


def test_settings_from_the_hub_are_checked():
    good = {"every": 1, "targets": ["1.1.1.1"], "gateway": "10.0.0.1", "address": True}
    assert site_probe.settings(good)["gateway"] == "10.0.0.1"
    assert site_probe.settings(None) is None
    for bad in (
        {"every": 0},
        {"targets": []},
        {"targets": ["127.0.0.1"]},
        {"targets": ["224.0.0.1"]},
        {"targets": ["example.com"]},
        {"targets": ["1.1.1.1"] * 5},
        {"gateway": "169.254.0.1"},
    ):
        with pytest.raises(ValueError):
            site_probe.settings(good | bad)


def test_pinger_falls_back_to_tcp_and_keeps_what_answers(monkeypatch):
    class Way:
        def __init__(self, answer):
            self.answer, self.asked = answer, 0

        def echo(self, timeout):
            self.asked += 1
            return self.answer

        def close(self):
            pass

    ways = {"icmp": Way(None), "tcp": Way(0.02)}
    p = site_probe.Pinger("1.1.1.1")
    monkeypatch.setattr(p, "way", ways.__getitem__)
    assert [p.echo(1) for _ in range(5)] == [None, None, None, 0.02, 0.02]
    assert p.method == "tcp" and ways["icmp"].asked == 3
    # A provider's gateway has no web server: pings only.
    p = site_probe.Pinger("10.0.0.1", fallback=False)
    monkeypatch.setattr(p, "way", ways.__getitem__)
    assert [p.echo(1) for _ in range(8)] == [None] * 8


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="Linux ping sockets")
def test_real_ping_of_this_machine():
    try:
        way = site_probe.Icmp("127.0.0.1")
    except PermissionError:
        pytest.skip("Ping sockets are not allowed here")
    try:
        assert 0 < way.echo(1) < 1
        assert 0 < way.echo(1) < 1
    finally:
        way.close()


def test_public_address_from_dns_answer():
    question = site_probe.dns_question("whoami.cloudflare", 3)
    text = b"203.0.114.9"
    record = struct.pack("!HHHIHB", 0xC00C, 16, 3, 0, len(text) + 1, len(text)) + text
    answer = question[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + question[12:]
    assert site_probe.dns_text(question, answer + record) == "203.0.114.9"
    assert site_probe.dns_text(question, b"\0\0" + answer[2:] + record) is None
    assert site_probe.dns_text(question, answer) is None


# ------------------------------------------------------------------ hub and server


def block(at, down=(), latency=120, lost=0, gateway=None):
    figures = [latency, 100, 300, 15] if lost < 10 else [None] * 4
    rows = [
        ["1.1.1.1", "internet", "icmp", 10, lost, *figures],
        ["8.8.8.8", "internet", "icmp", 10, min(10, lost + 3), *figures],
    ]
    if gateway is not None:
        heard = [20, 10, 30, 2] if gateway < 10 else [None] * 4
        rows.append(["10.0.0.1", "gateway", "icmp", 10, gateway, *heard])
    return {"at": at, "seconds": 10, "down": [list(d) for d in down], "targets": rows}


def site(client, name="HQ"):
    login(client)
    made = client.post("/sites", json={"name": name, "networks": "192.0.2.0/25"})
    assert made.is_success, made.text


def remote(name="HQ"):
    return {"id": "remote-1", "tenant": "default", "site": name}


def send(blocks, clock=None, address=None, name="HQ"):
    with db.engine.begin() as c:
        wan_quality.accept_from_site(
            c,
            remote(name),
            {"clock": clock or db.now(), "blocks": blocks, "address": address},
        )


def test_measurements_become_uptime_latency_and_exact_outages(client):
    site(client)
    base = db.now() // 10 * 10 - 300
    blocks = [block(base + i * 10) for i in range(20)]
    blocks[5] = block(base + 50, [(4, 10)], lost=6, gateway=0)
    blocks[6] = block(base + 60, [(0, 10)], lost=10, gateway=1)
    blocks[7] = block(base + 70, [(0, 3)], lost=3, gateway=0)
    send(blocks)
    send(blocks)  # a lost acknowledgement repeats them: they count once
    page = client.get("/internet?site=HQ&minutes=60").json()
    (outage,) = page["outages"]
    assert (outage["started"], outage["ended"]) == (base + 54, base + 73)
    # The provider's gateway answered while the internet did not.
    assert outage["gateway"] == "answered" and not outage["ongoing"]
    s = page["summary"]
    assert (s["measured_seconds"], s["down_seconds"], s["availability"]) == (
        200,
        19,
        90.5,
    )
    assert (s["latency_ms"], s["low_ms"], s["high_ms"], s["jitter_ms"]) == (
        12,
        10,
        30,
        1.5,
    )
    # Loss follows the better target; the other one always loses three more.
    assert s["loss_pct"] == 9.5
    assert page["live"]["source"] == "connector" and not page["live"]["down"]
    assert [t["kind"] for t in page["targets"]] == ["internet", "internet", "gateway"]
    week = client.get("/internet?site=HQ&minutes=10080").json()
    assert week["summary"]["down_seconds"] == 19 and week["summary"]["latency_ms"] == 12
    assert sum(p["seconds"] for p in week["points"]) == 200
    assert client.get("/internet?site=Nowhere").status_code == 404
    assert client.get("/internet?site=HQ&minutes=1").status_code == 422


def test_blocks_kept_during_an_outage_use_the_hubs_clock(client):
    site(client)
    now = db.now()
    theirs = (now - 7000) // 10 * 10  # the site's clock is almost two hours slow
    send([block(theirs - 40), block(theirs - 30)], clock=now - 7000)
    points = client.get("/internet?site=HQ&minutes=15").json()["points"]
    assert len(points) == 2 and all(now - 70 <= p["at"] <= now for p in points)


def test_malformed_and_out_of_range_blocks_are_left_out(client):
    site(client)
    base = db.now() // 10 * 10 - 60
    good = block(base)
    bad = [
        None,
        [],
        {},
        good | {"at": base + 3},
        good | {"seconds": 99},
        good | {"down": [[8, 2]]},
        good | {"targets": [["1.1.1.1", "internet", "icmp", 10, 11, 1, 1, 1, 1]]},
        good | {"targets": [["<b>", "internet", "icmp", 10, 0, 1, 1, 1, 1]]},
        block(base + 86400 * 3),
        block(base - 86400 * 3),
    ]
    send(bad)
    assert client.get("/internet?site=HQ").json()["summary"] is None
    with db.engine.begin() as c:
        for junk in (
            None,
            5,
            {"blocks": 1},
            {"blocks": [], "clock": "x", "address": 5},
        ):
            wan_quality.accept_from_site(c, remote(), junk)
    send([*bad, good])
    assert client.get("/internet?site=HQ").json()["summary"]["measured_seconds"] == 10


def test_settings_reach_the_connector_and_are_guarded(client):
    site(client)
    fresh = {
        "every": 1,
        "targets": ["1.1.1.1", "8.8.8.8"],
        "gateway": None,
        "address": True,
    }
    with db.engine.connect() as c:
        assert wan_quality.config(c, "default", "HQ") == fresh
        first = hub.site_config(c, remote() | {"networks": "192.0.2.0/25"})
    assert site_probe.settings(first["probe"]) == fresh
    body = {"enabled": True, "every": 5, "targets": ["9.9.9.9"], "here": False}
    assert client.post("/sites/HQ/internet", json=body).json() == body
    with db.engine.connect() as c:
        changed = hub.site_config(c, remote() | {"networks": "192.0.2.0/25"})
    assert changed["probe"]["every"] == 5 and changed["digest"] != first["digest"]
    for wrong in (
        {"targets": ["example.com"]},
        {"targets": []},
        {"targets": ["127.0.0.1"]},
        {"every": 3},
    ):
        assert client.post("/sites/HQ/internet", json=body | wrong).status_code == 422
    assert client.post("/sites/None/internet", json=body).status_code == 404
    client.post("/sites/HQ/internet", json=body | {"enabled": False})
    with db.engine.connect() as c:
        assert wan_quality.config(c, "default", "HQ") is None


def test_connector_applies_ping_settings_and_survives_bad_ones(monkeypatch):
    seen = []

    class Fake:
        def configure(self, config):
            seen.append(config)

    monkeypatch.setattr(connector, "PROBER", Fake())
    monkeypatch.setitem(connector.CONFIG, "digest", None)
    monkeypatch.setitem(connector.STATE, "path", None)
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    wanted = {"every": 2, "targets": ["1.1.1.1"], "gateway": None, "address": False}
    base = {"digest": "a" * 64, "networks": "192.0.2.0/25", "firewalls": []}
    assert connector.apply_config(base | {"probe": wanted}, save=False)
    assert connector.apply_config(base | {"probe": {"every": "often"}}, save=False)
    assert connector.apply_config(base, save=False)  # a hub from before this feature
    assert seen == [wanted, None, None]


def firewall(client):
    body = {
        "name": "edge",
        "address": "192.0.2.90",
        "site": "HQ",
        "platform": "fortigate",
        "username": "stratum",
        "password": "authentication-pw\nprivacy-password",
    }
    return client.post("/devices", json=body).json()["id"]


def test_server_measures_sites_without_a_connector(client):
    site(client)
    uid = firewall(client)

    class Fake:
        def __init__(self):
            self.config = None

        def configure(self, config):
            self.config = config

        def message(self):
            return {"blocks": [block(db.now() // 10 * 10 - 30)], "address": None}

        def delivered(self, message):
            pass

        def close(self):
            self.config = None

    server = wan_quality.Server(Fake)
    server.sync()
    assert not server.running  # no address known: nothing to measure
    import wan

    link = {"name": "wan1", "status": "up", "ip": "8.8.4.10", "main": True}
    with db.engine.begin() as c:
        wan.record(c, uid, {"status": "online", "wan": [link]}, db.now())
    server.sync()
    assert server.running["default", "HQ"].config["targets"] == ["8.8.4.10"]
    server.collect()
    assert client.get("/internet?site=HQ").json()["live"]["source"] == "outside"
    settings = {"enabled": True, "every": 1, "targets": ["1.1.1.1"], "here": True}
    client.post("/sites/HQ/internet", json=settings)
    server.sync()
    assert server.running["default", "HQ"].config["targets"] == ["1.1.1.1"]
    client.post("/sites/HQ/internet", json=settings | {"enabled": False})
    server.sync()
    assert not server.running


def test_quality_score():
    assert wan_quality.quality(20, 1, 0) >= 4.3
    assert wan_quality.quality(300, 30, 15) < 3
    assert wan_quality.quality(None, None, 100) is None
    assert wan_quality._availability(1, 10_000_000) < 100


# ------------------------------------------------------------------ provider

TABLE = (
    "1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET\n"
    "8.8.4.0\t8.8.7.255\t64500\tUS\tLAKE-FIBER\n"
    "8.8.8.0\t8.8.8.255\t0\tNone\tNot routed\n"
    "9.9.9.0\t9.9.9.9\t64501\tDE\tPRAIRIE\n"
)


def test_table_lookup_finds_edges_and_skips_unrouted():
    wanted = ["8.8.4.0", "8.8.7.255", "8.8.8.8", "9.9.9.9", "9.9.9.10"]
    found = isp.lookup(TABLE.splitlines(True), wanted)
    assert {a: v[0] for a, v in found.items()} == {
        "8.8.4.0": 64500,
        "8.8.7.255": 64500,
        "9.9.9.9": 64501,
    }


def test_provider_is_resolved_here_without_sending_the_address(client):
    site(client)
    client.post("/sites", json={"name": "Lake"})
    send([], address="8.8.4.10")
    send([], address="8.8.5.20", name="Lake")
    send([], address="10.1.1.1", name="Lake")  # private: not a public address
    asked = []

    def answer(request):
        asked.append(str(request.url))
        if "iptoasn" in str(request.url):
            return httpx.Response(200, content=gzip.compress(TABLE.encode()))
        row = {
            "name": "Lake Fiber",
            "website": "https://lake.example",
            "status_dashboard": "javascript:alert(1)",
            "info_type": "Cable/DSL/ISP",
            "org_id": 7,
        }
        return httpx.Response(200, json={"data": [row]})

    with httpx.Client(transport=httpx.MockTransport(answer)) as web:
        isp.refresh(web)
        isp.refresh(web)
    # The table, the provider's record, its organization's logo and its website.
    assert "iptoasn" in asked[0] and "/api/net?asn=64500" in asked[1]
    assert "/api/org/7" in asked[2] and not any("8.8." in url for url in asked)
    page = client.get("/internet?site=HQ").json()["isp"]
    (link,) = page["connections"]
    assert (link["asn"], link["name"], link["range"]) == (
        64500,
        "Lake Fiber",
        "8.8.4.0/22",
    )
    assert link["address"] == "8.8.4.10"
    assert link["network"]["website"] == "https://lake.example"
    assert link["network"]["status_page"] is None  # only web links are offered
    assert [p["site"] for p in page["same_provider"]] == ["HQ", "Lake"]


PNG = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR" + (180).to_bytes(4) * 2 + b"rest"
PAGE = b"""<html><head><link rel="icon" sizes="16x16" href="/small.png">
<link rel="apple-touch-icon" href="/touch.png"></head>"""


@pytest.fixture
def names(monkeypatch):
    known = {"lake.example": "8.8.4.4", "inside.example": "10.0.0.5"}

    def look(host, *_, **__):
        if host not in known:
            raise OSError("unknown name")
        return [(2, 1, 6, "", (known[host], 443))]

    monkeypatch.setattr(provider_logo.socket, "getaddrinfo", look)
    monkeypatch.setattr(provider_logo, "getproxies", dict)
    return known


def web(pages, asked):
    def answer(request):
        asked.append((request.url.host, request.headers["host"], request.url.path))
        found = pages.get(request.url.path)
        if isinstance(found, str):
            return httpx.Response(302, headers={"location": found})
        return httpx.Response(200 if found else 404, content=found or b"")

    return httpx.Client(transport=httpx.MockTransport(answer))


def test_logo_comes_from_the_providers_own_website(names):
    asked = []
    with web({"/peering": PAGE, "/touch.png": PNG}, asked) as client:
        found = provider_logo.find(client, [], ["http://lake.example/peering"])
    assert found["type"] == "image/png"
    # It connects to the address it checked, not to whatever the name says later.
    assert asked == [("8.8.4.4", "lake.example", p) for p in ("/peering", "/touch.png")]


def test_the_best_picture_of_a_page_comes_first():
    page = b"""<link rel="icon" sizes="16x16" href="/16.png">
    <link rel="apple-touch-icon" sizes="180x180" href="icons/touch.png">
    <script type="application/ld+json">{"@graph":[{"@type":"Organization",
    "logo":{"@type":"ImageObject","url":"https://cdn.lake.example/lake.png"}}]}</script>
    <img src="/img/aws-logo.svg" alt="AWS"><img src="/img/logo-white.svg" alt="Lake">
    <img src="/img/logo.svg" alt="Lake Fiber">"""
    assert provider_logo.candidates(page, "https://www.lake.example/home/") == [
        "https://www.lake.example/home/icons/touch.png",
        "https://cdn.lake.example/lake.png",
        "https://www.lake.example/img/logo.svg",
        "https://www.lake.example/apple-touch-icon.png",
        "https://www.lake.example/16.png",
        "https://www.lake.example/favicon.ico",
    ]


def test_logo_fetch_never_reaches_inside(names):
    asked = []
    inside = "https://inside.example/a.png"
    with web({"/go": inside, "/big": b"x" * 400_000, "/html": PAGE}, asked) as client:
        for url in (
            inside,
            "https://127.0.0.1/a.png",
            "https://169.254.169.254/latest",
            "https://[::ffff:10.0.0.1]/a.png",
            "https://lake.example:8443/a.png",
            "https://unknown.example/a.png",
            "file:///etc/passwd",
        ):
            assert provider_logo._take(client, url) is None
        assert not asked
        for path in ("/go", "/big", "/html"):
            assert provider_logo._take(client, "https://lake.example" + path) is None
    assert {host for host, _, _ in asked} == {"8.8.4.4"}


def test_only_real_pictures_count():
    assert provider_logo.picture(PNG) == ("image/png", 180)
    svg = b"<?xml version='1.0'?><!-- made by hand --><svg xmlns='http://www.w3.org/2000/svg'>%s</svg>"
    assert provider_logo.picture(svg % b"<path d='M0 0'/>") == ("image/svg+xml", None)
    for active in (
        b"<script>alert(1)</script>",
        b"<path onload='alert(1)'/>",
        b"<foreignObject/>",
        b"<image href='https://other.example/a.png'/>",
        b"<style>@import 'x'</style>",
    ):
        assert provider_logo.picture(svg % active) is None
    assert provider_logo.picture(b"<!doctype html><html><svg></svg></html>") is None
    tiny = b"\x00\x00\x01\x00\x01\x00\x10\x10" + b"\0" * 40
    assert provider_logo.picture(tiny) == ("image/x-icon", 16)


def test_logo_is_served_for_the_callers_own_providers_only(client, monkeypatch):
    site(client)
    send([], address="8.8.4.10")
    t = db.now()
    with db.engine.begin() as c:
        db.run(c, "UPDATE site_isp SET asn=64500,name='LAKE',resolved=:t", t=t)
        isp.threat_intel._put(
            c, "isp:net:64500", {"name": "Lake Fiber", "logos": []}, t
        )
    answers = [{"type": "image/png", "data": base64.b64encode(PNG).decode()}, None]
    monkeypatch.setattr(provider_logo, "find", lambda *_: answers.pop(0))
    isp.logos(None, t)
    isp.logos(None, t)  # not due again
    (line,) = client.get("/internet?site=HQ").json()["isp"]["connections"]
    assert line["logo"] == t and "logos" not in line["network"]
    picture = client.get("/providers/64500/logo")
    assert picture.content == PNG and picture.headers["content-type"] == "image/png"
    assert "sandbox" in picture.headers["content-security-policy"]
    assert "max-age" in picture.headers["cache-control"]
    assert "x-stratum-picture" not in picture.headers
    assert client.get("/providers/64501/logo").status_code == 404
    later = t + provider_logo.FRESH + 1
    with db.engine.begin() as c:
        db.run(c, "UPDATE site_isp SET last_seen=:t", t=later)
    isp.logos(None, later)  # nothing found this time
    assert not answers and client.get("/providers/64500/logo").content == PNG
    with db.engine.begin() as c:
        db.run(c, "DELETE FROM site_isp")
    assert client.get("/providers/64500/logo").status_code == 404
    client.post("/logout")
    assert client.get("/providers/64500/logo").status_code == 401


def table_only(asked, table=TABLE, v6=""):
    def answer(request):
        asked.append(str(request.url))
        if "iptoasn" in str(request.url):
            lines = v6 if "v6" in str(request.url) else table
            return httpx.Response(200, content=gzip.compress(lines.encode()))
        return httpx.Response(404)

    return httpx.Client(transport=httpx.MockTransport(answer))


def test_a_changed_address_keeps_its_provider_and_logo(client, monkeypatch):
    site(client)
    asked, clock = [], [db.now()]
    monkeypatch.setattr(isp, "now", lambda: clock[0])
    monkeypatch.setattr(
        provider_logo, "find", lambda *_: {"type": "image/png", "data": "eA=="}
    )

    def seen(address):
        with db.engine.begin() as c:
            isp.observe(c, "default", "HQ", address, clock[0])
        with table_only(asked) as web:
            isp.refresh(web)
        lines = client.get("/internet?site=HQ").json()["isp"]["connections"]
        return next(x for x in lines if x["address"] == address)

    assert seen("8.8.4.10")["logo"]
    downloads = len([u for u in asked if "iptoasn" in u])
    clock[0] += 60
    line = seen("8.8.4.99")  # another address of the same block
    assert line["asn"] == 64500 and line["logo"] and line["range"] == "8.8.4.0/22"
    assert len([u for u in asked if "iptoasn" in u]) == downloads
    clock[0] += 60
    assert seen("9.9.9.9")["asn"] is None  # another provider, a minute after a download
    clock[0] += isp.SOON
    assert seen("9.9.9.9")["asn"] == 64501


def test_an_ipv6_address_is_looked_up_and_stops_nothing(client):
    site(client)
    t = db.now()
    with db.engine.begin() as c:
        for address in ("8.8.4.10", "2600:1700::5"):
            isp.observe(c, "default", "HQ", address, t)
    six = "2600:1700::\t2600:1700:ffff:ffff:ffff:ffff:ffff:ffff\t64502\tUS\tSIX\n"
    with table_only([], v6=six) as web:
        isp.refresh(web)
    lines = client.get("/internet?site=HQ").json()["isp"]["connections"]
    assert {x["address"]: (x["asn"], x["range"]) for x in lines} == {
        "8.8.4.10": (64500, "8.8.4.0/22"),
        "2600:1700::5": (64502, "2600:1700::/32"),
    }


def test_a_known_provider_survives_a_table_without_it(client):
    site(client)
    send([], address="8.8.4.10")
    with table_only([]) as web:
        isp.refresh(web)
    with db.engine.begin() as c:
        db.run(c, "UPDATE site_isp SET resolved=1")
        db.run(c, "UPDATE threat_intel SET fetched=1 WHERE name=:n", n=isp.STATE)
    with table_only([], table="") as web:
        isp.refresh(web)
    (line,) = client.get("/internet?site=HQ").json()["isp"]["connections"]
    assert line["asn"] == 64500


def test_regional_networks_use_the_logo_of_their_brand(client, monkeypatch):
    assert provider_logo.websites(
        33651, "", "CMCS - Comcast Cable Communications, LLC"
    ) == ["https://corporate.comcast.com/"]
    assert provider_logo.websites(
        64500, "https://lake.example", "TWC-11426 - Charter Communications Inc"
    ) == ["https://lake.example", "https://www.spectrum.com/"]
    assert not provider_logo.websites(
        13490, None, "BUCKEYECABLEVISION - Buckeye Cablevision, Inc."
    )
    assert provider_logo.websites(701, None, "UUNET - Verizon Business") == [
        "https://www.verizon.com/"
    ]
    # Letters stored before the brand was known are tried again at once.
    site(client)
    send([], address="8.8.4.10")
    t = db.now()
    with db.engine.begin() as c:
        db.run(
            c, "UPDATE site_isp SET asn=33491,name='X - Comcast Cable',resolved=:t", t=t
        )
        isp.threat_intel._put(c, "isp:net:33491", {"name": "Comcast", "logos": []}, t)
        isp.threat_intel._put(c, "isp:logo:33491", {"tried": t - 60}, 0)
    asked = []
    monkeypatch.setattr(
        provider_logo, "find", lambda _c, _u, sites: asked.append(sites)
    )
    isp.logos(None, t)
    isp.logos(None, t + 60)  # nothing found: not again for a while
    assert asked == [["https://corporate.comcast.com/"]]


def test_a_firewall_behind_a_router_shows_the_provider_the_connector_sees(client):
    import wan

    site(client)
    uid = firewall(client)
    send([], address="8.8.4.10")
    links = [{"name": "wan1", "status": "up", "ip": "192.168.1.2", "main": True}]

    def lines():
        with db.engine.begin() as c:
            wan.record(c, uid, {"status": "online", "wan": links}, db.now())
            db.run(c, "UPDATE site_isp SET asn=64500,name='LAKE',resolved=1")
        found = client.get("/internet?site=HQ").json()["isp"]["connections"]
        return [(x["link"], x["asn"], x["address"]) for x in found]

    assert lines() == [("wan1", 64500, "8.8.4.10")]
    # With two lines nobody can tell which one it is.
    links.append({"name": "wan2", "status": "up", "ip": "192.168.2.2", "main": False})
    assert (None, 64500, "8.8.4.10") in lines() and ("wan1", None, None) in lines()


def test_registry_names_are_shortened():
    assert isp.plain("LEVEL3 - Level 3 Parent, LLC") == "Level 3 Parent, LLC"
    assert isp.plain("LAKE-FIBER") == "LAKE-FIBER" and isp.plain(None) is None


def test_primary_line_names_the_provider_until_it_fails(client):
    import wan

    site(client)
    uid = firewall(client)

    def poll(primary):
        links = [
            {"name": "wan1", "status": primary, "ip": "8.8.4.10", "main": True},
            {"name": "wan2", "status": "up", "ip": "9.9.9.4", "main": False},
        ]
        with db.engine.begin() as c:
            wan.record(c, uid, {"status": "online", "wan": links}, db.now())
            isp.gather(c, db.now())
            return isp.current(c, "default")["HQ"]["address"]

    assert poll("up") == "8.8.4.10"
    send([], address="8.8.4.10")
    with db.engine.begin() as c:
        db.run(c, "UPDATE site_isp SET last_seen=last_seen-60 WHERE address='8.8.4.10'")
        assert isp.current(c, "default")["HQ"]["address"] == "8.8.4.10"
    send([], address="9.9.9.4")  # traffic now leaves by the backup line
    with db.engine.begin() as c:
        db.run(c, "UPDATE site_isp SET last_seen=last_seen-60 WHERE address='8.8.4.10'")
    assert poll("down") == "9.9.9.4"


def test_monitor_accounts_see_quality_without_addresses(client):
    site(client)
    send([block(db.now() // 10 * 10 - 60, gateway=0)], address="8.8.4.10")
    body = {"username": "watcher", "password": "only-for-testing", "access": "none"}
    grant = {"sites": [{"site": "HQ", "privilege": "monitor"}]}
    assert client.post("/members", json=body | grant).is_success
    client.post("/logout")
    login(client, "watcher")
    answer = client.get("/internet?site=HQ")
    assert answer.json()["summary"]["latency_ms"] == 12
    assert "8.8.4.10" not in answer.text and "10.0.0.1" not in answer.text
    settings = {"enabled": False, "every": 1, "targets": ["1.1.1.1"]}
    assert client.post("/sites/HQ/internet", json=settings).status_code == 403


def test_threads_ping_on_time_and_stop():
    class Quick:
        method = "icmp"

        def __init__(self, address, fallback):
            pass

        def echo(self, timeout):
            return 0.01

        def close(self):
            closed.append(1)

    closed = []
    p = site_probe.Prober(pinger=Quick, address=lambda: "8.8.4.10")
    p.configure({"every": 1, "targets": ["1.1.1.1"], "gateway": None, "address": True})
    time.sleep(2.3)
    assert len(p.ticks) in (2, 3) and p.address == "8.8.4.10"
    p.close()
    deadline = time.time() + 3
    while not closed and time.time() < deadline:
        time.sleep(0.05)
    assert closed and json.dumps(p.message()) == "null"
