"""The link between a site and the hub under faults.

A real hub (the API as a tunnel's public edge serves it, as in test_tunnel) and a
real connector, with a TCP proxy in between that can cut, silence or refuse the
connection. Each test breaks the path in one way and checks that the connector is
exchanging with the hub again without anybody touching it.
"""

import asyncio
import contextlib
import json
import socket
import time

import pytest

from test_connectors import prepare
from test_tunnel import HOST, edge_certificate


class Path_:
    """A TCP proxy in front of the hub that can break in the ways networks do."""

    def __init__(self, target):
        self.target = target
        self.mode = "pass"
        self.links = set()
        self.server = None
        self.port = None
        self.accepted = 0

    async def start(self):
        self.server = await asyncio.start_server(self.accept, HOST, 0)
        self.port = self.server.sockets[0].getsockname()[1]

    async def stop(self):
        self.server.close()
        self.cut()
        await asyncio.sleep(0)

    def cut(self):
        """Reset every open connection, as a restarted firewall or proxy does."""
        for writer in list(self.links):
            with contextlib.suppress(Exception):
                writer.transport.abort()
        self.links.clear()

    async def accept(self, reader, writer):
        self.accepted += 1
        if self.mode == "refuse":
            writer.transport.abort()
            return
        self.links.add(writer)
        if self.mode == "silent":
            # Accepts and then says nothing: a path that drops packets.
            return
        try:
            away_reader, away = await asyncio.open_connection(HOST, self.target)
        except OSError:
            writer.transport.abort()
            return
        self.links.add(away)
        await asyncio.gather(self.copy(reader, away), self.copy(away_reader, writer))

    async def copy(self, reader, writer):
        try:
            while data := await reader.read(65536):
                while self.mode == "silent":
                    # Keeps both sockets open and delivers nothing more.
                    await asyncio.sleep(0.05)
                writer.write(data)
                await writer.drain()
        except (OSError, asyncio.CancelledError):
            pass
        finally:
            with contextlib.suppress(Exception):
                writer.transport.abort()


class Lab:
    def __init__(self):
        self.exchanges = []
        self.states = []
        self.path = None
        self.site = None

    def seen(self):
        return len(self.exchanges)

    async def exchanging(self, within, more=2):
        """Wait until the hub has answered `more` further exchanges."""
        target = self.seen() + more
        started = time.monotonic()
        async with asyncio.timeout(within):
            while self.seen() < target:
                await asyncio.sleep(0.05)
        return time.monotonic() - started


@contextlib.contextmanager
def tunnel_hub(client, monkeypatch, tmp_path):
    """Pair one site through the tunnel, and return what a lab needs to run it."""
    import uvicorn

    import api
    import connector_enroll
    import connector_hub
    import connector_pki

    edge_ca = edge_certificate(tmp_path)
    monkeypatch.setenv("CONNECTOR_TUNNEL", "1")
    monkeypatch.setenv("CONNECTOR_HOST", HOST)
    monkeypatch.setenv("CONNECTOR_TRANSPORT", "tunnel")
    monkeypatch.setenv("CONNECTOR_PUBLIC_CA", str(edge_ca))
    api.prepare_tunnel()
    pairing = prepare(client)
    lab = Lab()
    lab.site = tmp_path / "site"
    real = connector_hub.exchange

    def exchange(identity, message):
        answer = real(identity, message)
        lab.exchanges.append(time.monotonic())
        return answer

    monkeypatch.setattr(connector_hub, "exchange", exchange)
    sock = socket.socket()
    sock.bind((HOST, 0))
    port = sock.getsockname()[1]
    server = uvicorn.Server(
        uvicorn.Config(
            api.app,
            ws="wsproto",
            lifespan="off",
            log_level="warning",
            ssl_certfile=str(tmp_path / "edge.pem"),
            ssl_keyfile=str(tmp_path / "edge.key"),
        )
    )

    async def serving(work):
        task = asyncio.create_task(server.serve(sockets=[sock]))
        try:
            while not server.started:
                await asyncio.sleep(0.02)
            await asyncio.to_thread(
                connector_enroll.enroll,
                HOST,
                f"{pairing['code']}.{connector_pki.pin()}",
                lab.site,
                port,
            )
            lab.path = Path_(port)
            await lab.path.start()
            try:
                await work(lab)
            finally:
                await lab.path.stop()
        finally:
            server.should_exit = True
            await task

    lab.run = lambda work: asyncio.run(serving(work))
    yield lab


@contextlib.asynccontextmanager
async def connector_running(lab, runtime=None):
    import connector

    agent = asyncio.create_task(
        connector.run(
            HOST,
            lab.site,
            port=lab.path.port,
            notify=lab.states.append,
            runtime=runtime,
        )
    )
    try:
        yield agent
    finally:
        agent.cancel()
        await asyncio.gather(agent, return_exceptions=True)


@pytest.fixture
def lab(client, monkeypatch, tmp_path):
    with tunnel_hub(client, monkeypatch, tmp_path) as made:
        yield made


def test_outages_heal_by_themselves(lab):
    """A reset, a path that goes silent and a path that refuses: no one steps in."""
    took = {}

    async def work(lab):
        async with connector_running(lab):
            await lab.exchanging(30)
            lab.path.cut()
            took["reset"] = await lab.exchanging(20)
            # Both sockets stay open and nothing arrives any more.
            lab.path.mode = "silent"
            await asyncio.sleep(12)
            lab.path.mode = "pass"
            took["silence"] = await lab.exchanging(60)
            lab.path.mode = "refuse"
            lab.path.cut()
            await asyncio.sleep(12)
            lab.path.mode = "pass"
            took["refused"] = await lab.exchanging(45)

    lab.run(work)
    assert took["reset"] < 15, took
    assert lab.states[0] == "connected" and lab.states[-1] == "connected"
    assert "rejected" not in lab.states and "certificate" not in lab.states


def test_a_report_the_hub_cannot_take_costs_only_its_share(lab, monkeypatch):
    """One feature's report that fails on the server every time. Before, that ended
    the session, the site sent the same report again, and it never connected."""
    import connector
    import connector_hub

    emitted = []
    real = connector_hub.events.emit

    def emit(name, *args, **fields):
        emitted.append((name, fields))
        return real(name, *args, **fields)

    monkeypatch.setattr(connector_hub.events, "emit", emit)

    def broken(c, remote, report):
        c.exec_driver_sql("UPDATE site_connectors SET lan_address='203.0.113.9'")
        raise ValueError("a report nobody foresaw")

    monkeypatch.setattr(connector_hub.listeners, "accept_from_site", broken)
    monkeypatch.setattr(connector, "lan_address", lambda ws: "192.0.2.77")

    async def work(lab):
        async with connector_running(lab):
            await lab.exchanging(30, more=6)

    lab.run(work)
    assert lab.states == ["connected"]
    assert lab.path.accepted <= 2  # the exchange and the relay: no reconnect
    dropped = [f for name, f in emitted if name == "connector.rejected"]
    # Said once, not on each of the six exchanges, and without the report's text.
    assert len(dropped) == 1
    assert dropped[0]["part"] == "listeners" and dropped[0]["reason"] == "ValueError"
    assert "foresaw" not in json.dumps(dropped[0])
    # What the failed share wrote is undone. The other shares are kept.
    import db

    with db.engine.begin() as c:
        held = c.exec_driver_sql("SELECT lan_address FROM site_connectors").scalar()
    assert held == "192.0.2.77"


def test_a_database_that_is_away_still_fails_the_whole_exchange(lab, monkeypatch):
    """Nothing is acknowledged that was not stored: the site sends it all again."""
    from sqlalchemy.exc import OperationalError

    import connector_hub

    failing = {"left": 2}

    def away(c, remote, report):
        if failing["left"]:
            failing["left"] -= 1
            raise OperationalError("INSERT", {}, Exception("database is locked"))

    monkeypatch.setattr(connector_hub.listeners, "accept_from_site", away)

    async def work(lab):
        async with connector_running(lab):
            await lab.exchanging(60, more=3)

    lab.run(work)
    assert lab.states.count("retrying") == 2 and lab.states[-1] == "connected"


def test_a_faulty_feature_at_the_site_costs_only_its_share(lab, monkeypatch, caplog):
    """A feature that raises on every exchange, and a finished job that failed."""
    import connector

    def broken(ws):
        raise RuntimeError("a card nobody foresaw")

    monkeypatch.setattr(connector, "lan_address", broken)

    class Sources:
        @staticmethod
        def sources():
            raise OSError("no such device")

    monkeypatch.setattr(connector, "packet_probe", Sources)

    async def work(lab):
        async with connector_running(lab):
            await lab.exchanging(30, more=5)

    with caplog.at_level("WARNING", logger="connector"):
        lab.run(work)
    assert lab.states == ["connected"]
    said = [r.getMessage() for r in caplog.records if "left out" in r.getMessage()]
    assert len(said) == 2 and "foresaw" not in " ".join(said)


def test_a_feature_that_hangs_is_left_behind(lab, monkeypatch):
    import threading

    import connector

    release = threading.Event()

    class Sources:
        @staticmethod
        def sources():
            release.wait(60)

    monkeypatch.setattr(connector, "packet_probe", Sources)
    monkeypatch.setattr(connector, "SHARE_SECONDS", 1)
    monkeypatch.setattr(connector, "CAPTURE_STATUS_EVERY", 2)

    async def work(lab):
        try:
            async with connector_running(lab):
                await lab.exchanging(40, more=5)
        finally:
            release.set()

    lab.run(work)
    assert lab.states == ["connected"]


def test_a_slow_hub_is_not_taken_for_a_lost_link(lab, monkeypatch):
    """An answer that takes longer than the old limit of ten seconds. Before, every
    site hung up and connected again, which a busy server could least afford."""
    import connector_hub

    quick = connector_hub.exchange
    slow = {"left": 2}

    def exchange(identity, message):
        if slow["left"]:
            slow["left"] -= 1
            time.sleep(12)
        return quick(identity, message)

    monkeypatch.setattr(connector_hub, "exchange", exchange)

    async def work(lab):
        async with connector_running(lab):
            await lab.exchanging(60, more=4)

    lab.run(work)
    assert lab.states == ["connected"]


def test_a_link_that_fails_right_after_opening_backs_off(lab, monkeypatch):
    """The hub accepts the site and then fails each exchange. Before, the site came
    back every second for as long as that lasted."""
    import connector_hub

    def exchange(identity, message):
        raise RuntimeError("hub in trouble")

    monkeypatch.setattr(connector_hub, "exchange", exchange)

    async def work(lab):
        async with connector_running(lab):
            await asyncio.sleep(16)

    lab.run(work)
    # 1, 2, 4 and 8 seconds apart, each with up to a second added.
    assert 3 <= lab.states.count("connected") <= 5, lab.states


def hang_at_start(monkeypatch, times):
    """The link hangs where it has no timeout of its own, `times` times."""
    import connector

    real = connector.Rotation.probe
    left = {"n": times}

    async def probe(self):
        if left["n"]:
            left["n"] -= 1
            await asyncio.Event().wait()
        return await real(self)

    monkeypatch.setattr(connector.Rotation, "probe", probe)
    monkeypatch.setattr(connector, "STALL_SECONDS", 6)
    monkeypatch.setattr(connector, "WATCH_EVERY", 0.2)
    gone = []
    monkeypatch.setattr(connector, "leave", gone.append)
    return gone


def test_a_link_that_hangs_is_started_again(lab, monkeypatch):
    gone = hang_at_start(monkeypatch, 2)

    async def work(lab):
        async with connector_running(lab):
            await lab.exchanging(30, more=3)

    lab.run(work)
    assert lab.states == ["retrying", "retrying", "connected"]
    assert not gone


def test_a_link_that_keeps_hanging_ends_the_process(lab, monkeypatch):
    """The service manager then starts a fresh one. Three tries come first."""
    gone = hang_at_start(monkeypatch, 99)

    async def work(lab):
        async with connector_running(lab):
            async with asyncio.timeout(30):
                while not gone:
                    await asyncio.sleep(0.1)

    lab.run(work)
    assert lab.states == ["retrying", "retrying"]
    assert gone == ["stopped moving 3 times in a row"]
    assert lab.seen() == 0


def test_cancelling_the_connector_is_not_a_stall(lab):
    """A stop from outside ends run() at once, whatever the watch thinks."""

    async def work(lab):
        async with connector_running(lab) as agent:
            await lab.exchanging(30)
        assert agent.cancelled()

    lab.run(work)
    assert lab.states == ["connected"]


def test_one_log_line_that_cannot_be_stored_goes_alone(client, monkeypatch):
    """A batch with lines the server fails on: every other line is stored."""
    import connector_hub
    import db
    import syslog_intake
    from test_syslog import enroll, login

    login(client)
    enroll(client)  # 192.0.2.20 in site sandbox
    emitted = []
    real_emit = connector_hub.events.emit

    def emit(name, *args, **fields):
        emitted.append((name, fields))
        return real_emit(name, *args, **fields)

    monkeypatch.setattr(connector_hub.events, "emit", emit)
    real = syslog_intake.parse

    def parse(raw):
        if "POISON" in str(raw):
            raise ValueError("a line nobody foresaw")
        return real(raw)

    monkeypatch.setattr(syslog_intake, "parse", parse)
    monkeypatch.setattr(connector_hub, "intake_allowed", lambda remote, address: True)
    records = [
        {"source": "192.0.2.20", "raw": f"<189>%SYS-5-CONFIG_I: line {i}"}
        for i in range(40)
    ]
    records[7]["raw"] = "<189>POISON one"
    records[31]["raw"] = "<189>POISON two"
    remote = {"id": "conn-1", "tenant": "default", "site": "sandbox"}
    message = {"syslog": records, "intake": {"listening": {"udp": 5514}}}
    with db.engine.begin() as c:
        connector_hub._logs(c, remote, message)
    with db.engine.connect() as c:
        kept = [r.message for r in db.run(c, "SELECT message FROM syslog_messages")]
    assert len(kept) == 38 and not any("POISON" in text for text in kept)
    assert sorted(int(text.rsplit(" ", 1)[1]) for text in kept) == [
        i for i in range(40) if i not in (7, 31)
    ]
    assert remote["traffic"]["syslog"] == 38
    # The listener status that came with the batch was taken once.
    status = client.get("/syslog/status").json()
    assert status["receivers"][0]["status"]["listening"] == {"udp": 5514}
    said = [f for name, f in emitted if name == "connector.rejected"]
    assert said[-1]["lines"] == 2 and said[-1]["of"] == 40
    assert "foresaw" not in json.dumps(said) and "POISON" not in json.dumps(said)

    # A batch of nothing but such lines is given up after a few, not tried one by one.
    tried = []
    monkeypatch.setattr(
        syslog_intake, "parse", lambda raw: tried.append(raw) or parse("POISON")
    )
    flood = [{"source": "192.0.2.20", "raw": "<189>POISON"} for _ in range(2000)]
    with db.engine.begin() as c:
        connector_hub._logs(c, dict(remote), {"syslog": flood})
    assert len(tried) < 400
