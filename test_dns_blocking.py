"""DNS blocking on the server: settings, what a connector is told and tells, alerts, and
the whole way from a list to a blocked question. Names are arbitrary; no real list is
read. test_dns_block.py has the service at the site."""

import asyncio
import gzip
import json
import time

import pytest
from fastapi import HTTPException

import db
import dns_block
import dns_blocking as dns
import dns_lookups
import firewall_feeds as ff
import test_dns_block as site_side
from conftest import site_exchange
from test_app import login
from test_connector_link_faults import connector_running, tunnel_hub
from test_connectors import EMPTY, SITE
from test_firewall_feeds import FEEDS, listed
from test_receiver_ports import paired

ON = {"site": SITE, "enabled": True}
MESSAGE = EMPTY | {"config": None}
PC = "192.168.7.50"


def turn_on(client, **more):
    return client.post("/dns-blocking/settings", json=ON | more)


def page(client, **query):
    return client.get("/dns-blocking", params=query).json()


def here(client, site=SITE):
    return next(s for s in page(client)["sites"] if s["site"] == site)


def hit(name="aa.example.com", client=PC, count=3, ago=60, listed="", via=""):
    t = db.now()
    return {
        "client": client, "name": name, "listed": listed or name, "via": via,
        "count": count, "first": t - ago, "last": t - ago,
    }  # fmt: skip


def report(*hits, batch=None, **more):
    said = {
        "now": db.now(), "state": "ready", "listening": ["192.0.2.5"], "failed": None,
        "list": {"sha256": "a" * 64, "items": 4, "at": db.now()},
        "servers": {"9.9.9.9": "ready"}, "clients": 12, "outside": 0, "trouble": None,
        "batch": {
            "id": batch, "counts": {"queries": 100, "blocked": 3}, "hits": list(hits),
        } if batch else None,
    }  # fmt: skip
    return said | more


def send(identity, said):
    return site_exchange(identity, EMPTY | {"dns": said})


def test_settings_reach_the_connector_with_the_list(client):
    _, identity = paired(client)
    assert turn_on(client, site="local").status_code == 409  # no connector there
    # Off is said, not left out: silence keeps a site's DNS as it is.
    assert site_exchange(identity, MESSAGE)["config"]["dns"] is None
    assert here(client)["state"] == "off"
    zones = {" *.Corp.Example. ": ["192.0.2.10"]}
    assert turn_on(client, forward=["9.9.9.9", "1.1.1.2"], zones=zones).is_success
    config = site_exchange(identity, MESSAGE)["config"]["dns"]
    assert config["forward"] == ["9.9.9.9", "1.1.1.2"]
    assert config["zones"] == {"corp.example": ["192.0.2.10"]}
    assert config["list"] is None
    listed(FEEDS)
    assert ff.run_due() == ["domains"]
    config = site_exchange(identity, MESSAGE)["config"]["dns"]
    data = ff.file(config["list"]["sha256"])
    assert len(data) == config["list"]["size"]
    assert b"aa.example.com\n" in gzip.decompress(data)
    # What the server says is what the site takes, and it has the names.
    said = dns_block.settings(config)
    names = dns_block.unpack(data, said["list"]["sha256"], said["list"]["size"])
    assert len(names) == config["list"]["items"]
    # Only the switch: the rest stays.
    assert client.post("/dns-blocking/settings", json=ON | {"enabled": False}).is_success  # fmt: skip
    assert site_exchange(identity, MESSAGE)["config"]["dns"] is None
    assert turn_on(client).is_success
    assert here(client)["zones"] == {"corp.example": ["192.0.2.10"]}
    # The list goes when no site needs it.
    client.post("/dns-blocking/settings", json=ON | {"enabled": False})
    ff.run_due()
    assert ff.file(config["list"]["sha256"]) is None


def test_settings_that_break_names_are_refused(client):
    paired(client)
    for bad in (
        {"forward": []},
        {"forward": ["dns.example"]},
        {"forward": ["127.0.0.1"]},
        {"forward": ["2620:fe::fe"]},
        {"zones": {"com": ["192.0.2.10"]}},
        {"zones": {"co.uk": ["192.0.2.10"]}},
        {"zones": {"corp example": ["192.0.2.10"]}},
        {"zones": {"corp.example": []}},
        {"extra": 1},
    ):
        assert turn_on(client, **bad).status_code == 422, bad
    with db.engine.begin() as c:
        db.run(c, "UPDATE site_connectors SET lan_address='192.0.2.5'")
    answer = turn_on(client, forward=["192.0.2.5"])
    assert answer.status_code == 422 and "itself" in answer.json()["detail"]
    assert not here(client)["enabled"]


def test_what_was_blocked_is_kept_once(client):
    _, identity = paired(client)
    listed(FEEDS)
    send(identity, report(hit(), batch="1" * 16))  # not turned on: nothing is kept
    assert page(client)["rows"] == []
    turn_on(client)
    said = report(
        hit(), hit("x.zz-bank.example.org", listed="zz-bank.example.org", via=""),
        hit("shop.example.org", listed="aa.example.com", via="aa.example.com"),
        hit(client="8.8.8.8"),  # not of the site
        batch="1" * 16,
    )  # fmt: skip
    send(identity, said)
    send(identity, said)  # the answer got lost, so it came again
    shown = page(client)
    assert shown["total"] == 3
    rows = {r["name"]: r for r in shown["rows"]}
    assert rows["aa.example.com"]["hits"] == 3
    assert rows["aa.example.com"]["lists"] and not rows["aa.example.com"]["test"]
    assert rows["shop.example.org"]["via"] == "aa.example.com"
    assert here(client)["queries"] == 100 and here(client)["blocked"] == 3
    send(identity, report(hit(count=2), batch="2" * 16))
    assert {r["name"]: r["hits"] for r in page(client)["rows"]}["aa.example.com"] == 5
    # A site whose clock is wrong.
    wrong = report(hit("late.example.org", ago=60), batch="3" * 16)
    wrong["now"] += 7200
    for h in wrong["batch"]["hits"]:
        h["first"], h["last"] = h["first"] + 7200, h["last"] + 7200
    send(identity, wrong)
    late = next(r for r in page(client)["rows"] if r["name"] == "late.example.org")
    assert abs(late["last_seen"] - (db.now() - 60)) < 5
    # Rubbish from a site changes nothing and stops nothing.
    for bad in ([], {"now": 1}, report(state="x"), report(hit("<b>"), batch="4" * 16)):
        send(identity, bad)
    assert page(client)["total"] == 4
    # Old rows go with the history of DNS lookups.
    assert dns_lookups.prune(time.time() + 500 * 86400) >= 5
    assert page(client)["total"] == 0


def test_the_page_says_how_each_sensor_does(client):
    _, identity = paired(client)
    turn_on(client, zones={"corp.example": ["192.0.2.10"]})
    assert here(client)["state"] == "unsupported"  # a Windows computer
    with db.engine.begin() as c:
        db.run(c, "UPDATE site_connectors SET runtime_kind='docker'")
    assert here(client)["state"] == "waiting"

    def shown(**more):
        send(identity, report(**more))
        site = here(client)
        return site["state"], " ".join(site["boxes"][0]["text"]), site["command"]

    state, text, command = shown(state="absent", listening=None)
    assert state == "command" and "STRATUM_DNS=1" in command
    state, text, _ = shown(listening=[], failed="in-use")
    assert state == "failed" and "Another program" in text
    state, text, _ = shown(list=None)
    assert state == "unarmed" and "blocks nothing yet" in text
    state, text, _ = shown(servers={"192.0.2.10": "silent"})
    assert state == "partial" and "192.0.2.10 (corp.example) does not answer" in text
    state, text, command = shown()
    assert state == "running" and "192.0.2.5" in text and not command


def test_own_domains_are_suggested(client):
    paired(client)
    with db.engine.begin() as c:
        db.run(
            c,
            """INSERT INTO dhcp_servers(id,tenant,site,name,address,paired,dns_role,created,actor,
            token_hash,token_hint) SELECT 'd1',tenant,site,'dc1','192.0.2.10',1,1,1,'x','h','h'
            FROM site_connectors""",
        )
        for i, name in enumerate(
            ("pc1.corp.example", "pc2.corp.example", "a.lab.corp.example", "pc3.com")
        ):
            db.run(
                c,
                "INSERT INTO client_dns_names(tenant,site,server,last_seen,ip,name) SELECT tenant,site,'d1',1,:i,:n FROM site_connectors",
                i=f"192.0.2.{i + 50}",
                n=name,
            )
    assert here(client)["suggested"] == {"corp.example": ["192.0.2.10"]}
    turn_on(client, zones={"corp.example": ["192.0.2.10"]})
    assert here(client)["suggested"] == {} and here(client)["agents"]


def rule(old=None):
    with db.engine.connect() as c:
        tenant = db.run(c, "SELECT tenant FROM site_connectors").scalar()
        return {k: (down, words[0]) for k, _, down, words in dns.alerts(c, tenant, SITE, old)}  # fmt: skip


def test_alerts_and_incidents(client):
    import incidents

    _, identity = paired(client)
    listed(FEEDS)
    turn_on(client)
    assert rule() == {}  # it never answered, so nobody depends on it
    send(identity, report(hit(), hit(dns_block.TEST, client="192.168.7.51"), batch="1" * 16))  # fmt: skip
    # A name that only one wide collection lists was blocked: nothing to tell anybody.
    assert set(rule()) == {"blocking"}
    send(identity, report(hit("zz-bank.example.org"), batch="3" * 16))
    found = rule()
    assert not found["blocking"][0]
    assert found["blocked/" + PC][0]
    assert "zz-bank.example.org" in found["blocked/" + PC][1]
    assert "aa.example.com" not in found["blocked/" + PC][1]
    assert "blocked/192.168.7.51" not in found  # a test, not a finding
    assert all(dns.ours(k) for k in found) and not dns.ours("192.168.7.50")
    # The service is gone for longer than an update takes.
    with db.engine.begin() as c:
        db.run(c, "UPDATE dns_status SET worked=worked-3600")
        db.run(c, "UPDATE dns_sites SET changed=changed-7200")
    send(identity, report(state="absent", listening=None))
    assert rule()["blocking"][0]
    bad = hit("zz-bank.example.org")
    send(identity, report(bad, batch="2" * 16))
    incidents.work()
    (case,) = client.get(f"/incidents?site={SITE}").json()["incidents"]
    events = client.get(f"/incidents/{case['id']}").json()["entries"]
    assert any("zz-bank.example.org" in e["text"] for e in events)
    assert {(e["source"], e["ip"]) for e in events} == {("dns_blocking", PC)}
    # Off: both are over.
    client.post("/dns-blocking/settings", json=ON | {"enabled": False})
    assert rule({"blocking": True}) == {
        "blocking": (False, ""),
        **{k: v for k, v in rule().items() if k != "blocking"},
    }


def test_the_alert_rule_keeps_both_sources_apart(client):
    """An alert of dns_lookups is not closed by this module, nor the other way round."""
    import alerts

    _, identity = paired(client)
    listed(FEEDS)
    turn_on(client)
    send(identity, report(hit("zz-bank.example.org"), batch="1" * 16))
    with db.engine.begin() as c:
        db.run(
            c,
            """INSERT INTO alert_rules(tenant,site,kind,channels,snapshot,due)
            SELECT tenant,site,'dns','["x"]',:s,0 FROM site_connectors""",
            s=json.dumps({"192.0.2.77": True, "blocked/192.168.7.99": True}),
        )
    alerts.evaluate()
    with db.engine.connect() as c:
        now = json.loads(db.run(c, "SELECT snapshot FROM alert_rules").scalar())
    assert now["blocked/" + PC] and not now["blocking"]
    assert not now.get("blocked/192.168.7.99") and not now.get("192.0.2.77")


def test_allow_a_name(client):
    _, identity = paired(client)
    listed(FEEDS)
    turn_on(client)
    ff.run_due()
    before = site_exchange(identity, MESSAGE)["config"]["dns"]["list"]
    assert client.post("/dns-blocking/allow", json={"name": "aa.example.com"}).is_success  # fmt: skip
    ff.run_due()
    after = site_exchange(identity, MESSAGE)["config"]["dns"]["list"]
    assert before["sha256"] != after["sha256"]
    assert b"aa.example.com" not in gzip.decompress(ff.file(after["sha256"]))


def test_only_administrators_of_this_organization(client):
    _, identity = paired(client)
    listed(FEEDS)
    turn_on(client)
    send(identity, report(hit(), batch="1" * 16))
    other = {"tenant": "other", "role": "admin", "scope": "", "name": "x", "id": 0}
    assert dns.listing(other)["sites"] == [] and dns.listing(other)["rows"] == []
    with pytest.raises(HTTPException):
        dns.save(other, dns.Setup(site=SITE, enabled=False))
    with pytest.raises(HTTPException):
        dns.listing(other | {"scope": "Elsewhere"}, SITE)
    login(client, "viewer")
    assert client.get("/dns-blocking").status_code == 403
    assert turn_on(client).status_code == 403
    assert client.post("/dns-blocking/allow", json={"name": "a.example"}).status_code == 403  # fmt: skip


# ------------------------------------------------------------------ the whole way


def test_from_the_lists_to_a_blocked_question(client, monkeypatch, tmp_path):
    """A real connector on a real link, the DNS service beside it, and a client that asks
    over UDP: turned on in the console, blocked, shown, allowed, and still answering
    while the connector is gone."""
    import connector
    import connector_runtime

    monkeypatch.setattr(dns_block, "PRIVATE", (*dns_block.PRIVATE, dns_block.ipaddress.IPv4Network("127.0.0.0/8")))  # fmt: skip
    monkeypatch.setattr(dns_block, "_servers", list)
    dns_block.private.cache_clear()
    port, upstream = site_side.free(), site_side.free()
    control = str(tmp_path / "dns.sock")
    monkeypatch.setenv("CONNECTOR_UPDATES", "0")
    monkeypatch.setenv("CONNECTOR_INTAKE", "off")
    monkeypatch.setenv("CONNECTOR_STATE", str(tmp_path / "state"))
    monkeypatch.setattr(connector, "DNS", dns_block.Link(control))
    monkeypatch.setitem(connector.LISTS, "after", 0.0)
    listed(FEEDS)
    seen = {}

    async def until(check, seconds=40):
        async with asyncio.timeout(seconds):
            while not (value := await check()):
                await asyncio.sleep(0.1)
            return value

    async def code(name):
        try:
            raw = await site_side.ask(site_side.asking(name), port=port, wait=2)
        except (TimeoutError, OSError):
            return None
        return site_side.told(raw)[0]

    async def work(lab):
        address = site_side.socket.inet_aton("198.51.100.1")
        good = {n: [site_side.record(n, 1, address)] for n in ("www.example.org", "aa.example.com")}  # fmt: skip
        await site_side.Upstream(good).start(site_side.OUT, upstream)
        service = dns_block.Server(
            control, tmp_path / "dns", port, find=lambda _: [site_side.HERE],
            ask_port=upstream,
        )  # fmt: skip
        await service.start()
        runtime = connector_runtime.Runtime(tmp_path / "state")
        with db.engine.connect() as c:
            site = db.run(c, "SELECT site FROM site_connectors").scalar()

        def post(path, body):
            return asyncio.to_thread(client.post, path, json=body)

        async with connector_running(lab, runtime):
            await lab.exchanging(30)
            assert await code("www.example.org") is None  # the port is closed
            on = {"site": site, "enabled": True, "forward": [site_side.OUT]}
            assert (await post("/dns-blocking/settings", on)).is_success
            await asyncio.to_thread(ff.run_due)

            async def blocks():
                return await code("aa.example.com") == 3

            await until(blocks)
            assert await code("www.example.org") == 0

            async def shown():
                rows = (await asyncio.to_thread(page, client))["rows"]
                return rows or None

            seen["rows"] = await until(shown)
            seen["site"] = await asyncio.to_thread(here, client, site)
            await post("/dns-blocking/allow", {"name": "aa.example.com"})
            await asyncio.to_thread(ff.run_due)
            monkeypatch.setitem(connector.LISTS, "after", 0.0)

            async def allowed():
                return await code("aa.example.com") == 0

            await until(allowed, 90)
        # The connector stopped. Names still resolve, and bad ones do not.
        assert await code("www.example.org") == 0
        assert await code("zz-bank.example.org") == 3

    try:
        with tunnel_hub(client, monkeypatch, tmp_path) as lab:
            lab.run(work)
    finally:
        dns_block.private.cache_clear()
    assert seen["rows"][0]["client"] == site_side.PC
    assert seen["site"]["state"] in ("running", "partial")
    saved = json.loads((tmp_path / "state" / "site-config.json").read_text())
    assert saved["dns"]["forward"] == [site_side.OUT]
