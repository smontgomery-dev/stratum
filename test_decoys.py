"""Security › Decoys: the door, the player and the connector's link on real sockets, and
the server's side. A password typed into a decoy must not be anywhere afterwards."""

import asyncio
import json
import logging
import os
import struct
import time

import pytest

import decoy
from conftest import site_exchange
from test_app import login
from test_connectors import EMPTY, SITE
from test_receiver_ports import paired

SECRET = "Hunter2-secret"
ASKED = {"services": ["share", "web", "telnet"], "networks": "10.1.0.0/16", "name": "FILES01"}  # fmt: skip

# ------------------------------------------------------------------ at the site


class Visitor:
    """A writer whose peer is somebody on the network, not this computer."""

    def __init__(self, writer, source):
        self.writer, self.source = writer, source

    def __getattr__(self, name):
        return getattr(self.writer, name)

    def get_extra_info(self, name):
        value = self.writer.get_extra_info(name)
        return (self.source, value[1]) if name == "peername" else value


class Place:
    """A door and a player on loopback, and visitors from any address."""

    def __init__(self, tmp_path, monkeypatch):
        self.control = str(tmp_path / "c" / "door.sock")
        self.stage = str(tmp_path / "s" / "play.sock")
        monkeypatch.setattr(decoy, "places", lambda networks: ["127.0.0.1"])
        self.source = "10.1.0.7"
        self.door = decoy.Door(
            self.control, self.stage, dict.fromkeys(decoy.SERVICES, 0)
        )
        visit = self.door.visit

        async def from_somewhere(service, reader, writer):
            await visit(service, reader, Visitor(writer, self.source))

        self.door.visit = from_somewhere

    async def __aenter__(self):
        await self.door.start()
        self.player = asyncio.create_task(decoy.play(self.stage))
        await self.door.arrange(decoy.settings(ASKED))
        return self

    async def __aexit__(self, *_):
        self.player.cancel()
        await self.door.stop()

    async def connect(self, service):
        server = self.door.listeners[service, "127.0.0.1"]
        return await asyncio.open_connection(*server.sockets[0].getsockname())

    async def talk(self, service, data):
        """Everything the decoy says to these bytes."""
        reader, writer = await self.connect(service)
        writer.write(data)
        await writer.drain()
        said = await asyncio.wait_for(reader.read(), 15)
        writer.close()
        return said

    def hit(self, service="web", source=None):
        return self.door.noticed.open.get((source or self.source, service))


@pytest.fixture
def place(tmp_path, monkeypatch):
    return Place(tmp_path, monkeypatch)


def everything(place):
    """All that is kept in the door, as text."""
    noticed = place.door.noticed
    return json.dumps([list(noticed.open.values()), noticed.batch])


def test_the_page_asks_for_a_password_and_never_keeps_it(place, caplog):
    caplog.set_level(logging.DEBUG)

    async def go():
        async with place:
            page = (
                await place.talk("web", b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            ).decode()
            assert "FILES01" in page and 'type="password"' in page
            assert "name=" not in page.split("<form")[1]  # a browser submits nothing
            assert place.hit() == place.hit() | {
                "count": 1,
                "signins": 0,
                "listed": True,
            }

            body = f"user=bob&password={SECRET}".encode()
            head = b"POST /login HTTP/1.1\r\nContent-Length: %d\r\n\r\n" % len(body)
            assert b"not correct" in await place.talk("web", head + body)
            await place.talk("web", b"GET /?p=%s HTTP/1.1\r\n\r\n" % SECRET.encode())
            basic = (
                b"GET / HTTP/1.1\r\nAuthorization: Basic %s\r\n\r\n" % SECRET.encode()
            )
            await place.talk("web", basic)
            assert place.hit()["count"] == 4 and place.hit()["signins"] == 2
            assert place.hit()["accounts"] == [] and SECRET not in everything(place)

    asyncio.run(go())
    assert SECRET not in caplog.text


def test_telnet_refuses_and_forgets(place, monkeypatch):
    real = asyncio.sleep
    monkeypatch.setattr(asyncio, "sleep", lambda s: real(0))

    async def go():
        async with place:
            said = await place.talk("telnet", b"root\r\n")  # and nothing more
            assert b"login: " in said
            reader, writer = await place.connect("telnet")
            await reader.readuntil(b"login: ")
            writer.write(b"root\r\n")
            await reader.readuntil(b"Password: ")
            writer.write(SECRET.encode() + b"\r\n")
            await reader.readuntil(b"Login incorrect")
            writer.close()
            assert place.hit("telnet")["signins"] == 1
            assert SECRET not in everything(place) and "root" not in everything(place)

    # The first visitor leaves by closing its side.
    talk = place.talk

    async def leaves(service, data):
        reader, writer = await place.connect(service)
        writer.write(data)
        writer.write_eof()
        return await asyncio.wait_for(reader.read(), 15)

    place.talk = leaves
    asyncio.run(go())
    assert talk


def smb(command, body, number=1):
    head = (
        b"\xfeSMB"
        + struct.pack("<HHIHHIIQII", 64, 0, 0, command, 1, 0, 0, number, 0, 0)
        + bytes(24)
    )
    return struct.pack(">I", len(head) + len(body)) + head + body


def hello(*dialects):
    body = struct.pack("<HHHHI", 36, len(dialects), 1, 0, 0) + bytes(24)
    return smb(0, body + struct.pack(f"<{len(dialects)}H", *dialects), 0)


def setup(token, number):
    body = struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, 88, len(token), 0)
    return smb(1, body + token, number)


def proof(domain, user):
    """The last NTLM message, with the proof of the password in the usual place."""
    domain, user, answer = (
        domain.encode("utf-16-le"),
        user.encode("utf-16-le"),
        SECRET.encode() * 3,
    )
    at, fields, data = 64, b"", b""
    for part in (b"", answer, domain, user, b"", b""):
        fields += struct.pack("<HHI", len(part), len(part), at + len(data))
        data += part
    return b"NTLMSSP\0" + struct.pack("<I", 3) + fields + bytes(4) + data


async def message(reader):
    return await reader.readexactly(int.from_bytes(await reader.readexactly(4)))


def test_the_file_share_names_the_account_and_drops_the_proof(place):
    async def go():
        async with place:
            for user in ("bob", ""):
                reader, writer = await place.connect("share")
                writer.write(hello(0x0202, 0x0210, 0x0302, 0x0311))
                answer = await message(reader)
                assert struct.unpack_from("<H", answer, 68)[0] == 0x0302
                writer.write(setup(b"NTLMSSP\0" + struct.pack("<II", 1, 0), 1))
                answer = await message(reader)
                assert struct.unpack_from("<I", answer, 8)[0] == decoy.MORE
                assert struct.unpack_from("<Q", answer, 24)[0] == 1
                writer.write(setup(proof("ACME", user), 2))
                answer = await message(reader)
                assert struct.unpack_from("<I", answer, 8)[0] == decoy.REFUSED
                assert struct.unpack_from("<Q", answer, 24)[0] == 2
                writer.close()
            # An anonymous sign-in, as Windows does by itself, is only a connection.
            assert place.hit("share")["signins"] == 1
            assert place.hit("share")["accounts"] == ["ACME\\bob"]
            assert SECRET not in everything(place)
            await asyncio.sleep(0.05)
            first, second = place.hit("share")["visits"]
            assert first["signins"] == 1 and first["account"] == "ACME\\bob"
            assert second["did"] == ["anonymous"] and second["signins"] == 0

    asyncio.run(go())


def named(kind, computer=""):
    """An NTLM message of Windows 11 with the computer's name in it."""
    wide = computer.encode("utf-16-le")
    version = bytes([10, 0]) + struct.pack("<H", 22631) + bytes([0, 0, 0, 15])
    flags = struct.pack("<I", 0x02000000)
    if kind == 1:
        return b"NTLMSSP\0" + struct.pack("<I", 1) + flags + bytes(16) + version
    user, answer = "eve".encode("utf-16-le"), SECRET.encode() * 3
    fields, data = b"", b""
    for part in (b"", answer, b"", user, wide, b""):
        fields += struct.pack("<HHI", len(part), len(part), 72 + len(data))
        data += part
    return b"NTLMSSP\0" + struct.pack("<I", 3) + fields + flags + version + data


def test_a_visit_is_described_without_what_was_asked_for(place, caplog):
    caplog.set_level(logging.DEBUG)

    async def go():
        async with place:
            ask = f"GET /.env?key={SECRET} HTTP/1.1\r\nUser-Agent: Mozilla/5.0 (Nmap; {SECRET})\r\nCookie: {SECRET}\r\n\r\n"
            await place.talk("web", ask.encode())
            await place.talk("web", f"GET /{SECRET} HTTP/1.1\r\n\r\n".encode())
            reader, writer = await place.connect("web")  # a look at the port, no word
            writer.close()
            reader, writer = await place.connect("share")
            writer.write(hello(0x0302))
            await message(reader)
            writer.write(setup(named(1), 1))
            await message(reader)
            writer.write(setup(named(3, "EVE-LAPTOP"), 2))
            await message(reader)
            writer.close()
            reader, writer = await place.connect("share")
            old = b"\xffSMB\x72" + bytes(28) + b"\x02NT LM 0.12\0"
            writer.write(struct.pack(">I", len(old)) + old)
            await reader.read()
            writer.close()
            await asyncio.sleep(0.1)
            one, two, three = place.hit()["visits"]
            assert (one["did"], one["tool"]) == (["secrets"], "nmap")
            assert two["did"] == ["other"] and "tool" not in two
            assert three["silent"] and not one["silent"] and one["answered"]
            signed, old = place.hit("share")["visits"]
            assert signed["computer"] == "EVE-LAPTOP"
            assert signed["system"] == "10.0.22631" and signed["signins"] == 1
            assert old["did"] == ["old-share"]
            assert SECRET not in everything(place)

    asyncio.run(go())
    assert SECRET not in caplog.text


def test_many_visits_are_counted_and_only_some_described():
    noticed = decoy.Noticed()
    for i in range(decoy.HITS):
        for _ in range(decoy.VISITS + 5):
            source = f"10.1.0.{i}"
            noticed.add(source, "web", 80, True)
            noticed.visit(source, "web", 80, True, {"at": 1})
    hits = noticed.give(None)["hits"]
    assert sum(h["count"] for h in hits) == decoy.HITS * (decoy.VISITS + 5)
    assert sum(len(h.get("visits", ())) for h in hits) == decoy.DESCRIBED
    noticed.visit("10.1.0.1", "web", 80, True, {"at": 2})  # it ended after the report
    assert noticed.give(None) and noticed.give(noticed.batch["id"])["hits"][0]["count"] == 0  # fmt: skip


def test_nonsense_ends_a_visit_and_nothing_else(place):
    async def go():
        async with place:
            for service in decoy.SERVICES:
                for junk in (
                    b"\0" * 2000,
                    b"\xff" * 2000,
                    os.urandom(3000) + b"\r\n\r\n",
                ):
                    reader, writer = await place.connect(service)
                    writer.write(junk)
                    writer.write_eof()
                    await asyncio.wait_for(reader.read(), 20)
                    writer.close()
            for bad in (setup(proof("A", "b")[:40], 1), hello(*range(64))[:90]):
                await place.talk("share", bad + bytes(200))
            assert b"FILES01" in await place.talk("web", b"GET / HTTP/1.1\r\n\r\n")

    asyncio.run(go())


def test_who_is_noticed_and_who_is_answered(place):
    ask = b"GET / HTTP/1.1\r\n\r\n"

    async def go():
        async with place:
            for source, answered, noticed in (
                ("10.1.0.7", True, True),
                ("10.9.0.7", False, True),  # private, but not a network of this site
                ("203.0.113.9", False, False),  # the internet
                ("127.0.0.1", False, False),  # this computer: Stratum's own scan
                ("172.18.0.3", False, False),  # the connector's container
            ):
                place.door.own = {"172.18.0.3"}
                place.source = source
                try:
                    said = await place.talk("web", ask)
                except ConnectionResetError:
                    said = b""
                assert bool(said) == answered, source
                assert bool(place.hit()) == noticed, source
            assert place.door.noticed.outside["count"] == 1
            assert place.hit(source="10.9.0.7")["listed"] is False

    asyncio.run(go())


def test_a_flood_is_counted_and_not_played_for(place):
    async def go():
        async with place:
            held = [await place.connect("telnet") for _ in range(decoy.EACH)]
            for reader, _ in held:
                await reader.readuntil(b"login: ")
            assert await place.talk("telnet", b"") == b""
            assert place.hit("telnet")["count"] == decoy.EACH + 1
            for _, writer in held:
                writer.close()
        noticed = decoy.Noticed()
        for i in range(decoy.HITS + 5):
            noticed.add(f"10.1.{i // 256}.{i % 256}", "web", 80, True)
        assert len(noticed.open) == decoy.HITS and noticed.lost == 5

    asyncio.run(go())


def test_a_taken_over_player_can_tell_only_two_facts():
    assert decoy.note_of(b'{"signin": true, "account": "A\\\\b", "x": 1}') == {"account": "A\\b"}  # fmt: skip
    assert decoy.note_of(b'{"signin": true, "account": "a\\nb"}') == {"account": None}
    assert decoy.note_of(json.dumps({"signin": True, "account": "x" * 65}).encode()) == {"account": None}  # fmt: skip
    for bad in (b"", b"[]", b"{}", b'{"signin": 1}', b"\xff"):
        assert decoy.note_of(bad) is None

    fact = {"did": "secrets", "tool": "nmap", "computer": "PC-1", "system": "10.0.1"}
    assert decoy.fact_of(json.dumps(fact | {"x": SECRET}).encode()) == fact
    for bad in ({"did": SECRET}, {"tool": "x"}, {"computer": "a b"}, {"computer": "x" * 16}, {"system": "10"}, {"did": ["page"]}, []):  # fmt: skip
        assert decoy.fact_of(json.dumps(bad).encode()) is None
    assert decoy.fact_of(b"\xff") is None


def test_settings_are_checked():
    assert decoy.settings(None) is None
    assert decoy.settings(ASKED | {"services": []}) is None
    assert decoy.settings(ASKED)["networks"] == "10.1.0.0/16"
    for bad in (
        {"services": ["ssh"]},
        {"services": None},
        {"networks": "0.0.0.0/0"},
        {"networks": "x"},
        {"name": "<b>"},
        {"name": "a" * 16},
    ):
        with pytest.raises((ValueError, TypeError)):
            decoy.settings(ASKED | bad)
    assert decoy.private("172.31.0.1") and not decoy.private("100.64.0.1")


def test_the_link_carries_hits_until_the_server_has_them(place):
    def step(link):
        link.look()
        return link.message()

    async def go():
        async with place:
            link = decoy.Link(place.control)
            link.wanted = decoy.settings(ASKED)
            for _ in range(50):
                first = await asyncio.to_thread(step, link)
                if first["state"] == "ready":
                    break
                await asyncio.sleep(0.05)
            assert first["state"] == "ready" and set(first["listening"]) == set(decoy.SERVICES)  # fmt: skip
            assert first["batch"] is None
            link.delivered(first)
            assert await asyncio.to_thread(step, link) is None  # nothing new

            await place.talk("web", b"GET / HTTP/1.1\r\n\r\n")
            sent = await asyncio.to_thread(step, link)
            assert sent["batch"]["hits"][0]["source"] == place.source
            # Lost on the way: the same one again, also from a connector that restarted.
            assert (await asyncio.to_thread(step, link))["batch"] == sent["batch"]
            other = decoy.Link(place.control)
            other.wanted = link.wanted
            assert (await asyncio.to_thread(step, other))["batch"] == sent["batch"]
            link.delivered(sent)
            assert await asyncio.to_thread(step, link) is None
            assert place.door.noticed.batch is None

            link.wanted = None
            await asyncio.to_thread(link.look)
            assert not place.door.listeners

    asyncio.run(go())


def test_a_connector_without_a_door_says_so(tmp_path):
    link = decoy.Link(str(tmp_path / "none.sock"))
    link.wanted = decoy.settings(ASKED)
    link.look()
    assert link.message()["state"] == "absent"
    idle = decoy.Link(str(tmp_path / "none.sock"))
    idle.configure(None)
    assert idle.thread is None and idle.message() is None


def test_only_the_connectors_user_may_ask(tmp_path, monkeypatch):
    async def go():
        door = decoy.Door(str(tmp_path / "c.sock"), str(tmp_path / "s.sock"), uid=4242)
        monkeypatch.setattr(struct, "unpack", lambda *_: (1, 1000, 1))
        await door.start()
        with pytest.raises((ValueError, ConnectionError)):
            await asyncio.to_thread(decoy.ask, door.control, {"format": 1})
        await door.stop()

    asyncio.run(go())


# ------------------------------------------------------------------ on the server


def turn_on(client, **more):
    client.post("/plugins", json={"plugin": "deception", "everywhere": True})
    return client.post("/decoys/settings", json={"site": SITE, "enabled": True} | more)


def told(identity, hits=(), batch="a" * 16, **more):
    report = {
        "now": int(time.time()),
        "state": "ready",
        "listening": {"share": ["10.0.0.5"], "web": ["10.0.0.5"]},
        "failed": {"telnet": "in-use"},
        "outside": {"count": 0, "last": None},
        "lost": 0,
        "batch": {"id": batch, "hits": list(hits)} if hits else None,
        **more,
    }
    return site_exchange(identity, EMPTY | {"decoys": report})


def contact(source="10.0.0.77", **more):
    t = int(time.time())
    return {
        "source": source,
        "service": "web",
        "port": 80,
        "listed": True,
        "count": 1,
        "signins": 0,
        "accounts": [],
        "first": t - 5,
        "last": t - 5,
        **more,
    }


def test_settings_reach_the_connector(client):
    _, identity = paired(client, kind="docker")
    assert client.post("/sites", json={"name": "bare"}).is_success
    assert turn_on(client, site="bare").status_code == 409  # no connector to run them
    client.post("/plugins", json={"plugin": "deception", "everywhere": False})
    bare = site_exchange(identity, EMPTY | {"config": None})["config"]
    assert "decoys" not in bare
    assert turn_on(
        client, networks="10.20.0.0/16, 10.30.0.0/16", name="NAS2"
    ).is_success
    sent = site_exchange(identity, EMPTY | {"config": bare["digest"]})["config"]
    assert sent["decoys"] == {
        "services": ["share", "web", "telnet"],
        "networks": "192.0.2.0/25,10.20.0.0/16,10.30.0.0/16",
        "name": "NAS2",
    }
    assert decoy.settings(sent["decoys"])
    for bad in ({"networks": "203.0.113.0/24"}, {"networks": "x"}, {"name": "a b"}, {"services": []}):  # fmt: skip
        assert turn_on(client, **bad).status_code == 422
    client.post("/decoys/settings", json={"site": SITE, "enabled": False})
    assert "decoys" not in site_exchange(identity, EMPTY | {"config": None})["config"]


def test_hits_alert_until_handled_and_approved_scanners_do_not(client):
    import alerts
    import db
    import decoys

    login(client)
    _, identity = paired(client, kind="docker")
    turn_on(client)
    assert client.get("/decoys?site=" + SITE).json()["sites"][0]["state"] == "waiting"
    told(identity, [contact(), contact("10.0.0.9", signins=2, accounts=["ACME\\bob"], service="share")])  # fmt: skip
    told(identity, [contact()], batch="a" * 16)  # sent twice, counted once
    told(identity, [contact()], batch="b" * 16)

    page = client.get("/decoys?site=" + SITE).json()
    assert page["sites"][0]["state"] == "partial"
    assert "TCP 23" in page["sites"][0]["boxes"][0]["text"]
    found = {x["source"]: x for x in page["sources"]}
    assert (
        found["10.0.0.77"]["hits"] == 2 and found["10.0.0.77"]["severity"] == "medium"
    )
    assert found["10.0.0.9"]["severity"] == "high" and page["open"] == 2
    small = client.get("/decoys/summary").json()
    assert (small["sites"], small["listening"], small["hits"], small["high"]) == (1, 1, 2, 1)  # fmt: skip
    assert {(a["source"], a["severity"]) for a in small["alerts"]} == {("10.0.0.77", "medium"), ("10.0.0.9", "high")}  # fmt: skip

    def state():
        with db.engine.connect() as c:
            tenant = db.run(c, "SELECT id FROM organizations").scalar()
            told_ = {k: (label, down) for k, label, down, _ in decoys.alerts(c, tenant, SITE)}  # fmt: skip
            t = int(time.time())
            events = list(decoys.incident_events(c, tenant, t - 60, t))
            ports = decoys.open_ports(c, tenant, SITE)
        return told_, events, ports

    now_, events, ports = state()
    assert now_["10.0.0.9"] == (
        "10.0.0.9 tried to sign in to a decoy as ACME\\bob",
        True,
    )
    assert now_["decoys"][1] is False
    assert {e["severity"] for e in events} == {"high", "medium"}
    assert all(e["site"] == SITE and e["page"] == "decoys" for e in events)
    assert ports == {"10.0.0.5": {445, 80}}
    assert "decoy" in alerts.Rule.model_json_schema()["properties"]["kind"]["enum"]

    scanner = {"site": SITE, "network": "10.0.0.77", "note": "Nessus"}
    assert client.post("/decoys/scanners", json=scanner).is_success
    assert client.post("/decoys/scanners", json=scanner | {"network": "10.0.0.0/8"}).status_code == 422  # fmt: skip
    now_, events, _ = state()
    assert "10.0.0.77" not in now_ and [e["ip"] for e in events] == ["10.0.0.9"]

    done = {"site": SITE, "source": "10.0.0.9"}
    assert client.post("/decoys/handled", json=done).is_success
    assert (
        state()[0]["10.0.0.9"][1] is False
        and client.get("/decoys?site=" + SITE).json()["open"] == 0
    )
    t = int(time.time())
    told(identity, [contact("10.0.0.9", first=t, last=t)], batch="c" * 16)
    assert state()[0]["10.0.0.9"][1] is True  # it happened again

    uid = client.get("/decoys?site=" + SITE).json()["scanners"][0]["id"]
    assert client.post(f"/decoys/scanners/{uid}/delete", json={}).is_success
    assert "10.0.0.77" in state()[0]


def test_stratums_own_scan_and_bad_reports_leave_nothing(client):
    login(client)
    _, identity = paired(client, kind="docker")
    turn_on(client)
    import db

    with db.engine.begin() as c:
        db.run(c, "UPDATE site_connectors SET lan_address='10.0.0.5'")
    import decoys

    with db.engine.begin() as c:
        tenant = db.run(c, "SELECT id FROM organizations").scalar()
        where = {"t": tenant, "s": SITE}
        decoys.store(c, where, "x", [decoys.Hit(**contact("10.0.0.5"))])
        decoys.store(c, where, "x", [decoys.Hit(**contact("203.0.113.5"))])
    told(identity, [contact(service="ssh")])
    told(identity, [contact(accounts=["a\nb"])])
    told(identity, [contact(source="x")])
    site_exchange(identity, EMPTY | {"decoys": "x"})
    assert client.get("/decoys?site=" + SITE).json()["sources"] == []


def test_times_of_a_site_whose_clock_is_wrong(client):
    login(client)
    _, identity = paired(client, kind="docker")
    turn_on(client)
    t = int(time.time())
    late = contact(first=t - 7205, last=t - 7205)
    told(identity, [late], now=t - 7200)
    assert (
        abs(
            client.get("/decoys?site=" + SITE).json()["sources"][0]["last_seen"]
            - (t - 5)
        )
        <= 2
    )


def visit(ago=5, **more):
    return {
        "at": int(time.time()) - ago,
        "seconds": 1,
        "answered": True,
        "silent": False,
        "signins": 0,
        "did": [],
    } | more


def test_a_visitor_and_the_same_one_at_another_site(client):
    import db
    import decoys

    login(client)
    _, identity = paired(client, kind="docker")
    turn_on(client)
    with db.engine.begin() as c:
        where = {"t": "default", "s": "local"}
        there = contact("10.7.0.4", service="share", signins=1, accounts=["ACME\\bob"])
        decoys.store(c, where, "x", [decoys.Hit(**there)])
        # A name that exists everywhere does not make two visitors the same.
        there = contact(
            "10.7.0.5", service="share", signins=1, accounts=["X\\Administrator"]
        )
        decoys.store(c, where, "x", [decoys.Hit(**there)])
    told(identity, [
        contact("10.0.0.9", service="share", count=2, signins=12, accounts=["ACME\\bob", "Y\\administrator"],
                visits=[visit(14, signins=12, account="ACME\\bob", computer="EVE-PC", system="10.0.22631")]),
        contact("10.0.0.9", visits=[visit(10, did=["secrets"], tool="nmap")]),
    ])  # fmt: skip
    x = client.get(f"/decoys/visitor?site={SITE}&source=10.0.0.9").json()
    assert [v["service"] for v in x["visits"]] == ["web", "share"]
    assert x["visits"][0]["tool"] == "Nmap" and x["visits"][1]["connector"]
    assert x["computers"] == ["EVE-PC"] and x["systems"] == ["Windows 11"]
    assert [(e["kind"], e["site"], e["source"]) for e in x["elsewhere"]] == [("account", "local", "10.7.0.4")]  # fmt: skip
    signs = " ".join(x["signs"])
    assert "guessing" in signs and "Nmap" in signs and "ports" in signs and "weak spots" in signs  # fmt: skip
    page = client.get("/decoys?site=" + SITE).json()
    row = page["sources"][0]
    assert row["elsewhere"] == ["local"] and row["computer"] == "EVE-PC"
    assert page["timeline"][-1]["signins"] == 12 and len(page["accounts"]) == 2
    held = {d["service"]: d for d in page["sites"][0]["boxes"][0]["decoys"]}
    assert held["web"]["addresses"] and held["web"]["last"] and held["telnet"]["trouble"]  # fmt: skip
    assert client.get(f"/decoys/visitor?site={SITE}&source=10.9.9.9").status_code == 404
    login(client, "viewer")
    assert client.get(f"/decoys/visitor?site={SITE}&source=10.0.0.9").status_code == 403


def test_a_visit_in_other_words_is_refused(client):
    _, identity = paired(client, kind="docker")
    turn_on(client)
    for bad in ({"did": [SECRET]}, {"tool": SECRET}, {"computer": "a b"}, {"account": "a\nb"}):  # fmt: skip
        told(identity, [contact(visits=[visit(**bad)])], batch=os.urandom(8).hex())
    assert client.get("/decoys?site=" + SITE).json()["sources"] == []


def test_a_door_from_before_only_counts(client):
    """A site keeps its decoys when Stratum is newer than the install on its computer."""
    _, identity = paired(client, kind="docker")
    turn_on(client)
    told(identity, [contact()])
    page = client.get("/decoys?site=" + SITE).json()
    assert page["sites"][0]["boxes"][0]["counts"] is True and page["open"] == 1
    x = client.get(f"/decoys/visitor?site={SITE}&source=10.0.0.77").json()
    assert x["visits"] == [] and x["hits"] == 1
    told(identity, visits=True)
    assert not client.get("/decoys?site=" + SITE).json()["sites"][0]["boxes"][0][
        "counts"
    ]


def test_old_hits_go(client):
    import db
    import decoys

    login(client)
    _, identity = paired(client, kind="docker")
    turn_on(client)
    told(identity, [contact(visits=[visit()])])
    with db.engine.begin() as c:
        assert decoys.prune(c, int(time.time())) == 0
        assert decoys.prune(c, int(time.time()) + 5000 * 86400) == 2
