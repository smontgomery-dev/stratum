"""Threat lists for a site's firewalls: what goes into the files, the connector's web
server on a real TLS socket, and the whole way from the lists to a firewall's request.
Listed addresses and names are arbitrary; no real list is read."""

import asyncio
import gzip
import hashlib
import json
import socket
import ssl

import pytest

import db
import dhcp_role
import feed_serve
import firewall_feeds as ff
import threat_feeds as tf
import threat_sources as ts
from conftest import site_exchange
from test_connector_link_faults import connector_running, tunnel_hub
from test_connectors import EMPTY, SITE, prepare
from test_receiver_ports import paired

DAY = 86400


def listed(feeds, tried=None):
    """Lists as the worker leaves them, every list in use read at least once."""
    with db.engine.begin() as c:
        s, _ = tf.state(c)
        for fid in tf.active(s, tf.keys(c)):
            items = feeds.get(fid, [])
            count, kinds, *_ = tf.store(c, fid, items)
            tf._note(c, fid, db.now(), fetched=db.now(), items=count, kinds=json.dumps(kinds))  # fmt: skip
        tf._bump(c)


FEEDS = {
    "majestic": [("good", "popular.example", "")],
    "spamhaus_drop": [("cidr", "100.43.64.0/19", "SBL1")],
    "feodo": [("ip", "45.9.20.5", "QakBot")],
    "et_compromised": [
        ("ip", "91.240.118.7", ""),
        ("ip", "100.43.70.9", ""),  # inside the network above
        ("ip", "45.9.20.5", ""),
        ("ip", "93.184.216.34", ""),
    ],
    "threatview": [
        ("ip", "91.240.118.7", ""),
        ("url", "files.example.net/a/b.exe?x=1", ""),
        ("url", "files.example.net/wild/*", ""),
        ("url", "github.com/someone/repo/bad.exe", ""),
        ("sha256", "a" * 64, ""),
        ("md5", "b" * 32, ""),
    ],
    "certpl": [
        ("domain", "zz-bank.example.org", ""),
        ("domain", "popular.example", ""),
    ],
    "hagezi_tif": [
        ("domain", "aa.example.com", ""),
        ("domain", "partner.example.net", ""),
        ("domain", "example.net", ""),
    ],
    "blocklist_de": [("ip", "185.220.101.9", "")],  # low weight
    "phishing_db_ips": [("ip", "151.101.1.1", "")],  # low weight, no scanner
}


def lines(name, room=100):
    with db.engine.connect() as c:
        return ff.make(c, name, room)


def test_what_goes_into_a_list(client):
    listed(FEEDS)
    # Networks first and once, then what is on a list of high weight or on more lists.
    assert lines("ips") == (
        ["100.43.64.0/19", "45.9.20.5", "91.240.118.7", "93.184.216.34"],
        4,
    )
    # Weak lists block nothing by themselves. Scanners have a list of their own.
    assert lines("scanners") == (["185.220.101.9"], 1)
    # High weight first; a whole well-known site is never blocked.
    assert lines("domains") == (
        ["zz-bank.example.org", "aa.example.com", "example.net", "partner.example.net"],
        4,
    )
    assert lines("domains", 2) == (["zz-bank.example.org", "aa.example.com"], 4)
    # One page on a big provider can be blocked, the provider cannot. A * would be read
    # as a wildcard by the firewall.
    assert lines("urls") == (
        ["files.example.net/a/b.exe?x=1", "github.com/someone/repo/bad.exe"],
        2,
    )
    assert lines("hashes") == (["a" * 64, "b" * 32], 2)


def test_allowed_and_own_addresses_stay_reachable(client, monkeypatch):
    prepare(client)
    monkeypatch.setattr(
        ff.security, "public_url", lambda: "https://stratum.example.com"
    )
    listed(FEEDS | {"certpl": [("domain", "example.com", "")]})
    monkeypatch.setattr(
        ff, "_own", lambda c: {ts.ipaddress.ip_network("93.184.216.34/32")}
    )
    allowed = {
        "allow_domains": ["partner.example.net"],
        "allow_ips": ["100.43.70.0/24"],
    }
    assert client.post("/threat-intel/settings", json=allowed).is_success
    found, _ = lines("ips")
    assert "93.184.216.34" not in found and "100.43.64.0/19" not in found
    networks = [ts.ipaddress.ip_network(n) for n in found]
    assert not any(ts.ipaddress.ip_address("100.43.70.9") in n for n in networks)
    assert any(ts.ipaddress.ip_address("100.43.71.1") in n for n in networks)
    # example.net would take the allowed name under it along, example.com this server's.
    names, _ = lines("domains")
    assert not {"example.net", "partner.example.net", "example.com"} & set(names)


def test_a_sites_own_internet_address_is_found(client):
    prepare(client)
    with db.engine.begin() as c:
        device = db.run(c, "SELECT MIN(id) FROM devices").scalar()
        for name, ip, public in (
            ("wan1", "93.184.216.34/29", None),
            ("wan2", "192.168.7.2", "45.9.20.5"),  # behind the provider's router
        ):
            db.run(
                c,
                """INSERT INTO wan_links(device,name,position,status,since,first_seen,
                last_seen,ip,public_ip) VALUES(:d,:n,1,'up',1,1,1,:i,:p)""",
                d=device,
                n=name,
                i=ip,
                p=public,
            )
        assert {str(n) for n in ff._own(c)} == {"93.184.216.34/32", "45.9.20.5/32"}
    listed(FEEDS)
    assert lines("ips")[0] == ["100.43.64.0/19", "91.240.118.7"]


# ------------------------------------------------------------------ the server's side


def turn_on(client, **more):
    body = {"site": SITE, "enabled": True, "firewall": "fortigate"} | more
    return client.post("/firewall-feeds/settings", json=body)


def here(client, site=SITE):
    sites = client.get("/firewall-feeds").json()["sites"]
    return next(s for s in sites if s["site"] == site)


def test_settings_reach_the_connector_and_files_follow_the_lists(client):
    _, identity = paired(client)
    # A site without a connector has nothing that could serve the lists.
    assert turn_on(client, site="local").status_code == 409
    message = EMPTY | {"config": None}
    assert "feeds" not in site_exchange(identity, message)["config"]
    assert turn_on(client, lists=["ips", "domains", "hashes"]).is_success

    # Nothing was downloaded yet: no list is made, and a firewall is told to wait.
    assert ff.run_due() == []
    config = site_exchange(identity, message)["config"]
    assert config["feeds"] == {"lists": {}, "waiting": ["ips", "domains", "hashes"]}
    listed(FEEDS | {"majestic": []})
    # Without the well-known sites, names are not blocked.
    assert sorted(ff.run_due()) == ["hashes", "ips"]
    listed(FEEDS)
    assert ff.run_due() == ["domains"]
    config = site_exchange(identity, message)["config"]
    assert config["feeds"]["waiting"] == []
    named = config["feeds"]["lists"]["ips"]
    data = ff.file(named["sha256"])
    assert hashlib.sha256(data).hexdigest() == named["sha256"]
    assert len(data) == named["size"]
    assert gzip.decompress(data).startswith(b"100.43.64.0/19\n45.9.20.5\n")

    # Nothing new, nothing made. The same content keeps its checksum.
    assert ff.run_due() == []
    with db.engine.begin() as c:
        tf._bump(c)
    assert ff.run_due() == []
    assert ff.file(named["sha256"])
    # An allowed address leaves the list with the next run.
    client.post("/threat-intel/settings", json={"allow_ips": ["45.9.20.5"]})
    assert ff.run_due() == ["ips"]
    assert ff.file(named["sha256"]) is None

    # Off: the connector is told so, and the files go.
    assert client.post(
        "/firewall-feeds/settings", json={"site": SITE, "enabled": False}
    ).is_success
    ff.run_due()
    assert "feeds" not in site_exchange(identity, message)["config"]
    with db.engine.connect() as c:
        assert db.run(c, "SELECT COUNT(*) FROM feed_files").scalar() == 0


def test_a_list_waits_while_others_are_read(client):
    paired(client)
    turn_on(client, lists=["ips"])
    listed(FEEDS)
    assert ff.run_due() == ["ips"]
    with db.engine.begin() as c:
        s, _ = tf.state(c)
        tf._put(c, tf.STATE, s | {"running": True, "started": db.now()})
    listed(FEEDS | {"feodo": []})
    assert ff.run_due() == []
    with db.engine.begin() as c:
        s, _ = tf.state(c)
        tf._put(c, tf.STATE, s | {"running": False})
    assert ff.run_due() == ["ips"]


def test_a_firewall_gets_only_what_it_has_room_for(client, monkeypatch):
    paired(client)
    listed(FEEDS)
    monkeypatch.setitem(ff.SIZES, "paloalto", {"ips": 2, "domains": 3})
    # Palo Alto reads no file hashes.
    assert turn_on(client, firewall="paloalto", lists=["hashes"]).status_code == 422
    assert turn_on(client, firewall="paloalto", lists=["ips", "hashes"]).is_success
    ff.run_due()
    s = here(client)
    assert s["chosen"] == ["ips"] and s["lists"][0]["items"] == 2
    assert s["lists"][0]["total"] == 4


def test_the_page_says_what_the_connector_serves(client):
    _, identity = paired(client)
    turn_on(client, lists=["ips"])
    listed(FEEDS)
    ff.run_due()

    def box():
        s = here(client)
        return s["boxes"][0]

    assert box()["state"] == "waiting"
    sha = site_exchange(identity, EMPTY | {"config": None})["config"]["feeds"]["lists"]["ips"]["sha256"]  # fmt: skip
    said = {
        "now": db.now() + 5000,  # its clock is wrong
        "port": 6516,
        "mutual": False,
        "held": {"ips": {"sha256": sha, "items": 4, "at": db.now() + 4990}},
        "trouble": None,
        "readers": [
            {"address": "192.0.2.1", "lists": {"ips": db.now() + 4995}, "count": 3,
             "at": db.now() + 4995, "code": 200},
        ],
    }  # fmt: skip
    site_exchange(identity, EMPTY | {"lan": "192.0.2.5", "feeds": said})
    shown = box()
    assert shown["state"] == "ready"
    assert shown["url"] == "https://192.0.2.5:6516/feeds/"
    assert abs(shown["readers"][0]["at"] - (db.now() - 5)) <= 3
    said["held"]["ips"]["sha256"] = "0" * 64
    site_exchange(identity, EMPTY | {"lan": "192.0.2.5", "feeds": said})
    assert box()["state"] == "updating"
    # A report that is not valid costs itself only.
    for bad in ({"now": "x"}, [], said | {"held": {"../etc": said["held"]["ips"]}}):
        site_exchange(identity, EMPTY | {"lan": "192.0.2.5", "feeds": bad})
    assert box()["state"] == "updating"
    site_exchange(
        identity, EMPTY | {"lan": "192.0.2.5", "feeds": said | {"port": None}}
    )
    assert box()["state"] == "failed"


def test_another_organization_sees_and_changes_nothing(client):
    paired(client)
    turn_on(client)
    assert client.post(
        "/firewall-feeds/settings", json={"site": "Elsewhere", "enabled": True}
    ).status_code in (403, 404)
    user = {"tenant": "other", "role": "admin", "scope": "", "name": "x"}
    assert ff.listing(user)["sites"] == []
    from fastapi import HTTPException

    with pytest.raises(HTTPException):
        ff.save(user, ff.Setup(site=SITE, enabled=False))
    with pytest.raises(HTTPException):
        ff.listing(user | {"role": "viewer"})


# ------------------------------------------------------------------ at the site


def packed(text: str):
    data = gzip.compress(text.encode(), mtime=0)
    return data, {
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
        "items": text.count("\n"),
    }


def hold(server, name, text):
    data, item = packed(text)
    server.configure({"lists": {name: item}, "waiting": []})
    assert server.missing() == (name, item)
    server.use(name, item, server.store(name, item, data))
    return item


def tls(tmp_path):
    import site_receiver

    cert, key = tmp_path / "c.pem", tmp_path / "k.pem"
    if not cert.exists():
        site_receiver.make_certificate(cert, key)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    return context


async def ask(port, raw: bytes):
    context = ssl.create_default_context()
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    reader, writer = await asyncio.open_connection("127.0.0.1", port, ssl=context)
    writer.write(raw)
    await writer.drain()
    said = await asyncio.wait_for(reader.read(), 10)
    writer.close()
    head, _, body = said.partition(b"\r\n\r\n")
    first, *rest = head.decode().split("\r\n")
    return (
        int(first.split()[1]),
        {k.lower(): v for k, v in (h.split(": ", 1) for h in rest)},
        body,
    )


def get(name, *headers, method="GET"):
    lines = [f"{method} {name} HTTP/1.1", "Host: x", *headers, "", ""]
    return "\r\n".join(lines).encode()


def serving(tmp_path, work, server=None):
    server = server or feed_serve.Server()
    server.place(tmp_path / "state")
    (tmp_path / "state").mkdir(exist_ok=True)

    async def go():
        listener = dhcp_role.Listener(tls(tmp_path), accept=lambda address: False)
        listener.web = server
        await listener.start("127.0.0.1", 0)
        try:
            await work(server, listener)
        finally:
            listener.close()

    asyncio.run(go())
    return server


def test_a_firewall_reads_whole_lists_only(tmp_path):
    text = "".join(f"45.9.{i // 256}.{i % 256}\n" for i in range(60_000))

    async def work(server, listener):
        port = listener.port
        # Off, unknown and waiting are errors, never an empty list.
        assert (await ask(port, get("/feeds/ips.txt")))[0] == 404
        server.configure({"lists": {}, "waiting": ["ips"]})
        code, headers, _ = await ask(port, get("/feeds/ips.txt"))
        assert code == 503 and headers["retry-after"] == "60"

        hold(server, "ips", text)
        code, headers, body = await ask(port, get("/feeds/ips.txt"))
        assert code == 200 and body.decode() == text
        assert headers["content-length"] == str(len(text))
        assert headers["content-type"].startswith("text/plain")
        # Unchanged since the last time.
        same = f"If-None-Match: {headers['etag']}"
        assert (await ask(port, get("/feeds/ips.txt", same)))[::2] == (304, b"")
        code, headers, body = await ask(port, get("/feeds/ips.txt", method="HEAD"))
        assert (code, headers["content-length"], body) == (200, str(len(text)), b"")

        # A new copy on its way: the one from before is served until it is complete.
        data, item = packed("5.6.7.8\n")
        server.configure({"lists": {"ips": item}, "waiting": []})
        assert (await ask(port, get("/feeds/ips.txt")))[2].decode() == text
        with pytest.raises(ValueError):
            server.store("ips", item, data[:-1] + b"x")
        assert (await ask(port, get("/feeds/ips.txt")))[2].decode() == text
        server.use("ips", item, server.store("ips", item, data))
        assert (await ask(port, get("/feeds/ips.txt")))[2] == b"5.6.7.8\n"
        assert len(list((tmp_path / "state" / "feeds").glob("*.txt"))) == 1

        # Nothing else on the computer can be read.
        for path in ("/", "/feeds/", "/feeds/index.json", "/feeds/../index.json",
                     "/feeds/%2e%2e/x.txt", "/feeds/domains.txt", "//feeds/ips.txt"):  # fmt: skip
            assert (await ask(port, get(path)))[0] == 404, path
        assert (await ask(port, b"GET \r\n\r\n"))[0] in (400, 404)

    server = serving(tmp_path, work)
    said = server.message()
    assert said["readers"][0]["address"] == "127.0.0.1"
    assert set(said["readers"][0]["lists"]) == {"ips"}
    assert server.message() is None  # nothing new to say
    json.dumps(said)

    # After a restart the last copy is there before the hub is.
    async def later(server, listener):
        server.configure({"lists": {}, "waiting": ["ips"]})
        assert (await ask(listener.port, get("/feeds/ips.txt")))[2] == b"5.6.7.8\n"
        server.configure(None)
        assert (await ask(listener.port, get("/feeds/ips.txt")))[0] == 404
        assert not list((tmp_path / "state" / "feeds").glob("*.txt"))

    serving(tmp_path, later, feed_serve.Server())


def test_agents_keep_their_link_on_the_same_port(tmp_path):
    async def work(server, listener):
        hold(server, "ips", "5.6.7.8\n")
        context = ssl.create_default_context()
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", listener.port, ssl=context
        )
        writer.write(b'{"t":"hello","id":"a","secret":"b"}\n')
        said = json.loads(await asyncio.wait_for(reader.readline(), 5))
        assert said["code"] == "starting"
        writer.close()
        # Half a request, then nothing: the connection ends without an answer.
        assert server.readers == {}

    serving(tmp_path, work)


def test_only_the_sites_networks_may_read(tmp_path, monkeypatch):
    class Elsewhere:
        """A writer whose peer is another computer."""

        def __init__(self, writer):
            self.writer = writer

        def __getattr__(self, name):
            return getattr(self.writer, name)

        def get_extra_info(self, name):
            value = self.writer.get_extra_info(name)
            return ("203.0.113.9", 5) if name == "peername" else value

    async def work(server, listener):
        hold(server, "ips", "5.6.7.8\n")
        serve = listener.serve
        monkeypatch.setattr(
            listener, "serve", lambda reader, writer: serve(reader, Elsewhere(writer))
        )
        code, _, body = await ask(listener.port, get("/feeds/ips.txt"))
        assert code == 403 and b"5.6.7.8" not in body
        assert server.readers["203.0.113.9"]["code"] == 403
        # An agent from there is told what to do, as before.
        context = ssl.create_default_context()
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", listener.port, ssl=context
        )
        writer.write(b'{"t":"hello"}\n')
        said = json.loads(await asyncio.wait_for(reader.readline(), 5))
        assert said["code"] == "outside"
        writer.close()

    serving(tmp_path, work)


def test_settings_that_make_no_sense_are_refused():
    good = {"sha256": "a" * 64, "size": 5, "items": 1}
    assert feed_serve.settings(None) is None
    assert feed_serve.settings({"lists": {"ips": good}})["waiting"] == []
    for bad in (
        [],
        {"lists": []},
        {"lists": {"../x": good}},
        {"lists": {"ips": good | {"sha256": "../../etc/passwd"}}},
        {"lists": {"ips": good | {"size": feed_serve.MAX_PACKED + 1}}},
        {"lists": {"ips": good | {"items": True}}},
        {"lists": {}, "waiting": ["x"]},
    ):
        with pytest.raises((ValueError, TypeError)):
            feed_serve.settings(bad)


def test_a_bomb_does_not_fill_the_disk(tmp_path, monkeypatch):
    monkeypatch.setattr(feed_serve, "MAX_PLAIN", 100_000)
    server = feed_serve.Server()
    server.place(tmp_path)
    data, item = packed("0" * 1_000_000 + "\n")
    server.configure({"lists": {"ips": item}, "waiting": []})
    with pytest.raises(ValueError):
        server.store("ips", item, data)
    assert "ips" not in server.held


# ------------------------------------------------------------------ the whole way


def test_from_the_lists_to_the_firewall(client, monkeypatch, tmp_path):
    """A real connector on a real link: turned on in the console, read over HTTPS, and
    changed at the firewall after an address is allowed."""
    import connector
    import connector_runtime

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    monkeypatch.setenv("CONNECTOR_AGENT_PORT", str(port))
    monkeypatch.setenv("CONNECTOR_UPDATES", "0")
    monkeypatch.setenv("CONNECTOR_INTAKE", "off")
    monkeypatch.setenv("CONNECTOR_STATE", str(tmp_path / "state"))
    monkeypatch.setattr(connector, "FEEDS", feed_serve.Server())
    monkeypatch.setitem(connector.LISTS, "after", 0.0)
    listed(FEEDS)
    seen = {}

    async def until(check, seconds=30):
        async with asyncio.timeout(seconds):
            while not (value := await check()):
                await asyncio.sleep(0.1)
            return value

    async def work(lab):
        runtime = connector_runtime.Runtime(tmp_path / "state")
        with db.engine.connect() as c:
            site = db.run(c, "SELECT site FROM site_connectors").scalar()
        async with connector_running(lab, runtime):
            await lab.exchanging(30)
            assert (await ask(port, get("/feeds/ips.txt")))[0] == 404

            def post(path, body):
                return asyncio.to_thread(client.post, path, json=body)

            on = {"site": site, "enabled": True, "firewall": "fortigate"}
            assert (await post("/firewall-feeds/settings", on)).is_success
            await asyncio.to_thread(ff.run_due)

            async def there():
                code, _, body = await ask(port, get("/feeds/ips.txt"))
                return code == 200 and body

            seen["before"] = await until(there)
            await post("/threat-intel/settings", {"allow_ips": ["45.9.20.5"]})
            await asyncio.to_thread(ff.run_due)
            monkeypatch.setitem(connector.LISTS, "after", 0.0)

            async def changed():
                body = await there()
                return body != seen["before"] and body

            seen["after"] = await until(changed)

            async def shown():
                box = (await asyncio.to_thread(here, client, site))["boxes"][0]
                return box["readers"] and box["held"] and box

            seen["box"] = await until(shown)

    with tunnel_hub(client, monkeypatch, tmp_path) as lab:
        lab.run(work)
    assert b"45.9.20.5\n" in seen["before"] and b"45.9.20.5" not in seen["after"]
    assert b"91.240.118.7\n" in seen["after"]
    assert seen["box"]["readers"][0]["address"] == "127.0.0.1"
    saved = json.loads((tmp_path / "state" / "site-config.json").read_text())
    assert set(saved["feeds"]["lists"]) == {"ips", "domains"}
