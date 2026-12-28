"""The DNS service beside a connector, on real UDP and TCP sockets of this computer: what
is blocked, where a question goes, and what happens when something is away. The names are
arbitrary; no real list is read."""

import asyncio
import gzip
import hashlib
import json
import socket
import struct
import time

import pytest

import dns_block as d

A, AAAA, CNAME, SOA, PTR = 1, 28, 5, 6, 12
CORP = "corp.example"


def wire(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".") if p) + b"\0"


def asking(name, kind=A, number=7, edns=None, flags=0x0100):
    extra = b"" if edns is None else struct.pack(">BHHIH", 0, 41, edns, 0, 0)
    return (
        struct.pack(">6H", number, flags, 1, 0, 0, bool(extra))
        + wire(name)
        + struct.pack(">HH", kind, 1)
        + extra
    )


def record(name, kind, data, ttl=300):
    return wire(name) + struct.pack(">HHIH", kind, 1, ttl, len(data)) + data


def told(raw):
    """An answer as (code, [(type, TTL, content)], flags, EDNS)."""
    _, flags, asked, *counts = struct.unpack_from(">6H", raw)
    at = 12
    if asked:
        at = d.read_name(raw, 12)[1] + 4
    rows, edns = [], None
    for section, _, kind, _, ttl, content, end in d.records(raw, at, counts):
        life = struct.unpack_from(">I", raw, ttl)[0]
        if kind == 41:
            edns = raw[content:end]
        elif section == 0:
            rows.append((kind, life, raw[content:end]))
    assert end_of(raw, at, counts) == len(raw)
    return flags & 15, rows, flags, edns


def end_of(raw, at, counts):
    for *_, end in d.records(raw, at, counts):
        at = max(at, end)
    return at


class Upstream(asyncio.DatagramProtocol):
    """A DNS server that knows a few names, on its own loopback address."""

    def __init__(self, names, code=0):
        self.names, self.code, self.asked, self.silent = names, code, [], False
        self.old = False  # from before EDNS

    def reply(self, raw):
        q = d.Question(raw)
        self.asked.append(q.name)
        if self.old and q.edns:
            return struct.pack(">6H", q.id, 0x8001, 0, 0, 0, 0)
        rows = self.names.get(q.name)
        code = self.code or (0 if rows is not None else 3)
        body = b"".join(rows or [])
        soa = b"" if rows else record("example", SOA, b"\0\0" + struct.pack(">5I", 1, 1, 1, 1, 40))  # fmt: skip
        extra = q.options()
        head = struct.pack(">6H", q.id, 0x8180 | code, 1, len(rows or []), bool(soa), bool(extra))  # fmt: skip
        return head + q.section + body + soa + extra

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        if self.silent:
            return
        out = self.reply(data)
        if len(out) > 1232:
            out = out[:2] + struct.pack(">H", 0x8380) + out[4:6] + bytes(6) + d.Question(data).section  # fmt: skip
        self.transport.sendto(out, addr)

    async def stream(self, reader, writer):
        size = struct.unpack(">H", await reader.readexactly(2))[0]
        out = self.reply(await reader.readexactly(size))
        writer.write(struct.pack(">H", len(out)) + out)
        await writer.drain()
        writer.close()

    async def start(self, address, port):
        loop = asyncio.get_running_loop()
        await loop.create_datagram_endpoint(lambda: self, local_addr=(address, port))
        self.tcp = await asyncio.start_server(self.stream, address, port)
        return self


def free():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("0.0.0.0", 0))
        return s.getsockname()[1]


OUT, OUT2, IN, HERE = "127.0.0.11", "127.0.0.12", "127.0.0.13", "127.0.0.20"
PC = "127.0.0.30"


def packed(*names):
    data = gzip.compress("".join(n + "\n" for n in names).encode(), mtime=0)
    return {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data), "items": len(names)}, data  # fmt: skip


async def ask(raw, client=PC, tcp=False, port=None, wait=6):
    if tcp:
        reader, writer = await asyncio.open_connection(HERE, port, local_addr=(client, 0))  # fmt: skip
        writer.write(struct.pack(">H", len(raw)) + raw)
        size = struct.unpack(">H", await asyncio.wait_for(reader.readexactly(2), wait))[0]  # fmt: skip
        out = await reader.readexactly(size)
        writer.close()
        return out
    loop = asyncio.get_running_loop()
    done = loop.create_future()

    class One(asyncio.DatagramProtocol):
        def datagram_received(self, data, addr):
            if not done.done():
                done.set_result(data)

    transport, _ = await loop.create_datagram_endpoint(
        One, local_addr=(client, 0), remote_addr=(HERE, port)
    )
    transport.sendto(raw)
    try:
        return await asyncio.wait_for(done, wait)
    finally:
        transport.close()


@pytest.fixture
def lab(tmp_path, monkeypatch):
    """Runs a test with the service, two forwarders and the site's own DNS server."""
    monkeypatch.setattr(
        d, "PRIVATE", (*d.PRIVATE, d.ipaddress.IPv4Network("127.0.0.0/8"))
    )
    # Loopback stands in for addresses of a network.
    monkeypatch.setattr(d, "_servers", list)
    d.private.cache_clear()

    class Lab:
        def __init__(self):
            self.port, self.dns = free(), free()
            self.control = str(tmp_path / "c.sock")
            self.wanted = {
                "forward": [OUT, OUT2],
                "zones": {CORP: [IN]},
                "networks": "192.0.2.0/24",
                "list": None,
            }

        def only_private(self):
            monkeypatch.setattr(d, "PRIVATE", d.PRIVATE[:3])

        def server(self):
            return d.Server(
                self.control, tmp_path / "state", self.port, find=lambda _: [HERE],
                ask_port=self.dns,
            )  # fmt: skip

        async def ask(self, name, kind=A, client=PC, tcp=False, **more):
            raw = await ask(asking(name, kind, **more), client, tcp, self.port)
            return told(raw)

        def run(self, test):
            async def go():
                ip = socket.inet_aton
                self.out = await Upstream(
                    {
                        "www.example.org": [record("www.example.org", A, ip("198.51.100.1"))],
                        "ads.example.org": [
                            record("ads.example.org", CNAME, wire("x.bad.example.net")),
                            record("x.bad.example.net", A, ip("198.51.100.2")),
                        ],
                        "short.example.org": [record("short.example.org", A, ip("198.51.100.3"), 1)],
                        "big.example.org": [
                            record("big.example.org", 16, b"\xc8" + b"x" * 200)
                            for _ in range(20)
                        ],
                        "": [],
                    }
                ).start(OUT, self.dns)  # fmt: skip
                self.out2 = await Upstream(self.out.names).start(OUT2, self.dns)
                self.inside = await Upstream(
                    {
                        CORP: [record(CORP, SOA, b"\0\0" + bytes(20))],
                        "dc1.corp.example": [record("dc1.corp.example", A, ip("10.0.0.10"))],
                        "9.0.0.10.in-addr.arpa": [record("9.0.0.10.in-addr.arpa", PTR, wire("pc9.corp.example"))],
                    }
                ).start(IN, self.dns)  # fmt: skip
                self.service = self.server()
                await self.service.start(every=30)
                await self.service.configure(d.settings(self.wanted))
                about, data = packed("bad.example.net", "bad.corp.example")
                await self.service.store(about, data)
                try:
                    return await test(self)
                finally:
                    await self.service.stop()

            asyncio.run(go())

    yield Lab()
    d.private.cache_clear()


def test_listed_names_do_not_exist_and_others_pass(lab):
    async def go(lab):
        code, rows, flags, edns = await lab.ask("www.example.org")
        assert code == 0 and rows == [(A, 300, socket.inet_aton("198.51.100.1"))]
        assert (
            flags & 0x0080 and edns is None
        )  # recursion, and nothing it did not ask for
        for name in ("bad.example.net", "a.b.BAD.example.net"):
            for tcp in (False, True):
                code, rows, _, edns = await lab.ask(name, tcp=tcp, edns=1232)
                assert code == 3 and not rows
                assert edns[:6] == struct.pack(">HHH", 15, 2, 15)  # "blocked"
        # A name that only looks alike is another name.
        assert (await lab.ask("notbad.example.net"))[0] == 3
        assert lab.out.asked == ["www.example.org", "notbad.example.net"]
        batch = lab.service.status(None)["batch"]
        assert batch["counts"] == {"queries": 6, "blocked": 4}
        assert [(h["client"], h["name"], h["listed"], h["count"]) for h in batch["hits"]] == [
            (PC, "bad.example.net", "bad.example.net", 2),
            (PC, "a.b.bad.example.net", "bad.example.net", 2),
        ]  # fmt: skip
        # Reported again until the connector has it, and then gone.
        assert lab.service.status(None)["batch"] == batch
        assert lab.service.status(batch["id"])["batch"] is None

    lab.run(go)


def test_a_name_that_leads_to_a_listed_one(lab):
    async def go(lab):
        for _ in range(2):  # the second time from memory
            assert (await lab.ask("ads.example.org"))[0] == 3
        (hit,) = lab.service.status(None)["batch"]["hits"]
        assert hit["name"] == "ads.example.org" and hit["count"] == 2
        assert (hit["listed"], hit["via"]) == ("bad.example.net", "x.bad.example.net")

    lab.run(go)


def test_the_sites_own_names_stay_inside(lab):
    async def go(lab):
        assert (await lab.ask("dc1.corp.example"))[1][0][2] == socket.inet_aton(
            "10.0.0.10"
        )
        # Its own domain is never blocked, listed or not.
        assert (await lab.ask("bad.corp.example"))[0] == 3
        assert lab.inside.asked[-1] == "bad.corp.example"
        assert (await lab.ask("9.0.0.10.in-addr.arpa", PTR))[1]
        assert (await lab.ask("printer.local"))[0] == 3
        assert not lab.out.asked  # none of it went to the internet
        # With its server away the answer is an error, and still not a question outside.
        lab.inside.silent = True
        assert (await lab.ask("other.corp.example"))[0] == 2
        assert not lab.out.asked and not lab.out2.asked
        # The site's DNS server, sent back here for its own domain, gets no loop.
        lab.inside.silent = False
        seen = len(lab.inside.asked)
        assert (await lab.ask("nowhere.corp.example", client=IN))[0] == 2
        assert (await lab.ask("8.0.0.10.in-addr.arpa", PTR, client=IN))[0] == 3
        assert (await lab.ask("www.example.org", client=IN))[0] == 0
        assert len(lab.inside.asked) == seen

    lab.run(go)


def test_a_forwarder_that_is_away_or_refuses(lab):
    async def go(lab):
        lab.out.silent = True
        start = time.monotonic()
        assert (await lab.ask("www.example.org"))[0] == 0
        assert 0.9 < time.monotonic() - start < 2
        await lab.ask("nothing.example.org")
        # Twice silent: asked last from now on.
        start = time.monotonic()
        assert (await lab.ask("ns.example.org"))[0] == 3
        assert time.monotonic() - start < 0.5
        lab.out2.code = 5
        code, rows, *_ = await lab.ask("other.example.org")
        assert code == 5 and not rows  # nobody had better
        status = lab.service.status(None)["servers"]
        assert status == {OUT: "silent", OUT2: "refused", IN: "waiting"}
        # Names that are blocked need no forwarder.
        lab.out2.silent = True
        assert (await lab.ask("bad.example.net"))[0] == 3
        start = time.monotonic()
        code, _, _, edns = await lab.ask("third.example.org", edns=1232)
        assert code == 2 and edns and time.monotonic() - start < d.PATIENCE + 0.5

    lab.run(go)


def test_answers_are_remembered_as_long_as_they_say(lab):
    async def go(lab):
        await asyncio.gather(*(lab.ask("www.example.org") for _ in range(20)))
        await lab.ask("WWW.example.org")
        assert lab.out.asked == ["www.example.org"]
        raw = await ask(asking("wWw.Example.org", number=9), port=lab.port)
        assert raw[:2] == b"\0\x09" and b"\x03wWw\x07Example" in raw  # as it was asked
        await lab.ask("short.example.org")
        await asyncio.sleep(1.1)
        assert (await lab.ask("www.example.org"))[1][0][1] < 300
        await lab.ask("short.example.org")
        assert lab.out.asked.count("short.example.org") == 2
        await lab.ask("none.example.org")
        await lab.ask("none.example.org")
        assert lab.out.asked.count("none.example.org") == 1
        # A new list counts at once, for what is remembered too.
        about, data = packed("example.org")
        await lab.service.store(about, data)
        assert (await lab.ask("www.example.org"))[0] == 3

    lab.run(go)


def test_long_answers_and_old_servers(lab):
    async def go(lab):
        _, rows, flags, _ = await lab.ask("big.example.org", 16, edns=4096)
        assert not rows and flags & 0x0200  # too long: ask over TCP
        _, rows, flags, edns = await lab.ask("big.example.org", 16, edns=4096, tcp=True)  # fmt: skip
        assert len(rows) == 20 and not flags & 0x0200 and edns == b""
        lab.out.old = True
        assert (await lab.ask("www.example.org", edns=1232))[1]

    lab.run(go)


def test_what_is_not_answered(lab):
    async def go(lab):
        for raw in (b"abc", asking("www.example.org", flags=0x8180)):
            with pytest.raises(TimeoutError):
                await ask(raw, port=lab.port, wait=0.2)
        assert told(await ask(bytes(12), port=lab.port))[0] == 1
        assert told(await ask(asking("x.example", flags=0x2800), port=lab.port))[0] == 4
        assert (await lab.ask("example.org", 252))[0] == 5  # no zone transfers
        assert told(await ask(asking("x.example")[:-3], port=lab.port))[0] == 1
        # Somebody outside private networks gets nothing at all.
        d.private.cache_clear()
        lab.only_private()
        with pytest.raises(TimeoutError):
            await ask(asking("www.example.org"), port=lab.port, wait=0.3)
        with pytest.raises((asyncio.IncompleteReadError, OSError)):
            await ask(asking("www.example.org"), port=lab.port, tcp=True)
        assert lab.service.outside == 2 and not lab.out.asked

    lab.run(go)


def test_nonsense_never_stops_it(lab):
    import random

    async def go(lab):
        dice = random.Random(4)
        good = [asking("www.example.org", edns=1232), asking("bad.example.net")]
        for _ in range(3000):
            raw = bytearray(dice.choice(good))
            for _ in range(dice.randrange(1, 6)):
                raw[dice.randrange(len(raw))] = dice.randrange(256)
            cut = bytes(raw[: dice.randrange(len(raw)) + 1])
            try:
                q = d.Question(cut)
            except (d.Bad, struct.error):
                continue
            q.missing(15), q.error(2)
            with pytest.MonkeyPatch.context() as m:
                m.setattr(lab.service.resolver, "fetch", lambda *a: asyncio.sleep(0))
                await lab.service.resolver.answer(cut, PC, True)
        # And from a forwarder.
        q = d.Question(asking("ads.example.org", edns=1232))
        full = lab.out.reply(q.ask(5))
        for _ in range(3000):
            raw = bytearray(full)
            for _ in range(dice.randrange(1, 6)):
                raw[dice.randrange(len(raw))] = dice.randrange(256)
            try:
                a = d.Answer(bytes(raw[: dice.randrange(20, len(raw)) + 1]), q, 0)
            except (ValueError, struct.error):
                continue
            a.to(q, 5, True)
        assert (await lab.ask("www.example.org"))[0] == 0

    lab.run(go)


def test_it_goes_on_without_the_connector(lab):
    async def go(lab):
        await lab.service.stop()
        # stop() in a test turns it off; a computer that restarts does not.
        lab.service._write("settings.json", json.dumps({"dns": lab.wanted}).encode())
        again = lab.server()
        await again.start(every=30)
        assert (await lab.ask("bad.example.net"))[0] == 3
        assert (await lab.ask("www.example.org"))[0] == 0
        await again.stop()
        # A list that was damaged on the disk blocks nothing, and names still resolve.
        (again.folder / "list.gz").write_bytes(b"damaged")
        third = lab.server()
        await third.start(every=30)
        assert (await lab.ask("www.example.org"))[0] == 0
        assert third.status(None)["list"] is None
        await third.stop()

    lab.run(go)


def test_the_connector_hands_it_settings_and_the_list(lab):
    async def go(lab):
        link = d.Link(lab.control)
        about, data = packed("other.example.net", *(f"n{i}.example.net" for i in range(70_000)))  # fmt: skip
        wanted = d.settings(lab.wanted | {"list": about})
        link.wanted = wanted
        await asyncio.to_thread(link.look)
        assert link.missing() == ("domains", about)
        with pytest.raises(ValueError):  # not what the server named
            await asyncio.to_thread(link.store, "domains", about, data[:-1] + b"x")
        held = await asyncio.to_thread(link.store, "domains", about, data)
        link.use("domains", about, held)
        assert link.missing() is None and held["items"] == 70_001
        assert (await lab.ask("n69999.example.net"))[0] == 3
        assert (await lab.ask("n70000.example.net"))[0] == 3  # simply unknown
        await asyncio.to_thread(link.look)
        sent = link.message()
        assert sent["state"] == "ready" and sent["listening"] == [HERE]
        assert sent["batch"]["counts"]["blocked"] == 1
        link.delivered(sent)
        await asyncio.to_thread(link.look)
        assert link.message() is None  # nothing new
        # Removed from Stratum: the port closes at once.
        await asyncio.to_thread(link.off)
        assert not lab.service.open
        with pytest.raises((TimeoutError, OSError)):
            await ask(asking("www.example.org"), port=lab.port, wait=0.3)

    lab.run(go)


def test_a_site_from_before_or_without_it(tmp_path):
    link = d.Link(str(tmp_path / "none.sock"))
    link.wanted = {"list": None}
    link.look()
    assert link.message()["state"] == "absent"
    link = d.Link(str(tmp_path / "none.sock"))
    link.configure(None)
    assert link.thread is None and link.message() is None


def test_whether_a_server_knows_the_domain(lab):
    async def go(lab):
        await lab.service.resolver.look()
        assert lab.service.status(None)["servers"] == {OUT: "ok", OUT2: "ok", IN: "ok"}
        wrong = lab.wanted | {"zones": {"typo.example": [IN]}}
        await lab.service.configure(d.settings(wrong))
        await lab.service.resolver.look()
        assert lab.service.status(None)["servers"][IN] == "lacks"
        assert "queries" not in lab.service.resolver.noticed.counts

    lab.run(go)


def test_the_test_name_and_the_canary(lab):
    async def go(lab):
        assert (await lab.ask(d.TEST))[0] == 3
        assert (await lab.ask(d.CANARY))[0] == 3
        hits = lab.service.status(None)["batch"]["hits"]
        assert [h["name"] for h in hits] == [d.TEST]
        assert not lab.out.asked

    lab.run(go)


@pytest.mark.parametrize(
    "wrong",
    [
        {"forward": []},
        {"forward": ["127.0.0.1"]},
        {"forward": ["dns.example"]},
        {"zones": {"a b": ["10.0.0.1"]}},
        {"zones": {"corp.example": []}},
        {"networks": "everywhere"},
        {"list": {"sha256": "x", "size": 1, "items": 1}},
    ],
)
def test_settings_are_checked(wrong):
    good = {"forward": ["9.9.9.9"], "zones": {"Corp.Example.": ["10.0.0.1"]}, "networks": "10.0.0.0/8"}  # fmt: skip
    assert d.settings(good)["zones"] == {"corp.example": ["10.0.0.1"]}
    with pytest.raises((ValueError, TypeError)):
        d.settings(good | wrong)


@pytest.mark.parametrize(
    ("name", "inside"),
    [
        ("5.0.0.10.in-addr.arpa", True),
        ("1.16.172.in-addr.arpa", True),
        ("1.32.172.in-addr.arpa", False),
        ("1.1.168.192.in-addr.arpa", True),
        ("8.8.8.8.in-addr.arpa", False),
        ("1.0.d.f.ip6.arpa", True),
        ("1.8.e.f.ip6.arpa", True),
        ("8.b.d.0.1.0.0.2.ip6.arpa", False),
        ("nas.lan", True),
        ("plan.example", False),
        ("x.in-addr.arpa", False),
    ],
)
def test_names_that_mean_something_inside_only(name, inside):
    assert bool(d._only_inside(name)) == inside
