"""Device passwords stay on the server: the relay between it and a site connector."""

import asyncio
import base64
import contextlib
import json
import socket
import ssl

import asyncssh
import httpx
import pytest

import connector
import connector_hub as hub
import connector_lab
import connector_link
import connectors
import console_relay
import db
import drivers
import port_config
import radius_collector
import site_jobs
import site_receiver
import site_relay
import site_trust
from test_app import device, login
from test_connectors import PAIR, SITE, prepare
from test_fortinet import GATE, TOKEN, RestGate
from test_port_config import NX_ALL, Cli

HOST = "127.0.0.1"
PASSWORD = "Never-At-The-Edge-7"
KEY = asyncssh.generate_private_key("ssh-ed25519")
VERSION = {
    "chassis_id": "Lab-N9K",
    "proc_board_id": "SIM-20",
    "kickstart_ver_str": "10.3(4)",
}


async def until(found, seconds=20):
    async with asyncio.timeout(seconds):
        while not (value := found()):
            await asyncio.sleep(0.05)
        return value


async def rest(reader, writer, gate, seen):
    """The simulated FortiGate of test_fortinet.py, over HTTPS."""
    with contextlib.suppress(asyncio.IncompleteReadError, OSError, ssl.SSLError):
        while True:
            head = (await reader.readuntil(b"\r\n\r\n")).decode()
            method, target = head.split()[:2]
            fields = [line.split(": ", 1) for line in head.split("\r\n")[1:] if line]
            sent = {k.lower(): v for k, v in fields}.get("content-length", "0")
            body = await reader.readexactly(int(sent))
            asked = httpx.Request(
                method, "https://" + GATE + target, headers=fields, content=body
            )
            seen.append((asked.headers.get("authorization"), target))
            reply = gate(asked)
            size = f"HTTP/1.1 {reply.status_code} -\r\nContent-Length: {len(reply.content)}"
            writer.write(size.encode() + b"\r\n\r\n" + reply.content)
            await writer.drain()
    writer.close()


async def nexus(reader, writer, seen, port=None):
    """A switch that answers NX-API over HTTPS. port: takes what is about one port."""
    with contextlib.suppress(asyncio.IncompleteReadError, OSError, ssl.SSLError):
        while True:
            head = (await reader.readuntil(b"\r\n\r\n")).decode()
            fields = {
                k.lower(): v.strip()
                for k, _, v in (line.partition(":") for line in head.split("\r\n")[1:])
            }
            sent = await reader.readexactly(int(fields.get("content-length", 0)))
            if "x-api-key" in fields:  # a UniFi console asks for a better key
                seen.append((fields["x-api-key"], head.split()[1]))
                writer.write(b"HTTP/1.1 401 No\r\nContent-Length: 0\r\n\r\n")
                await writer.drain()
                continue
            command = json.loads(sent)["ins_api"]["input"]
            kind = json.loads(sent)["ins_api"]["type"]
            if port and (kind == "cli_conf" or kind == "cli_show_ascii"):
                seen.append((None, command))
                content = port(
                    httpx.Request("POST", f"https://{HOST}", content=sent)
                ).content
                writer.write(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    b"Content-Length: %d\r\n\r\n%s" % (len(content), content)
                )
                await writer.drain()
                continue
            login_ = base64.b64decode(fields["authorization"].split()[1]).decode()
            seen.append((login_, command))
            body = VERSION if command == "show version" else {}
            answer = json.dumps(
                {"ins_api": {"outputs": {"output": {"body": body, "code": "200"}}}}
            ).encode()
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                b"Content-Length: %d\r\n\r\n%s" % (len(answer), answer)
            )
            await writer.drain()
    writer.close()


class Login(asyncssh.SSHServer):
    def begin_auth(self, username):
        return True

    def password_auth_supported(self):
        return True

    def validate_password(self, username, password):
        return password == PASSWORD


async def shell(process):
    process.stdout.write("switch# ")
    async for line in process.stdin:
        process.stdout.write(f"echo {line.strip()}\r\nswitch# ")


class Lab:
    """A hub, a connector and a switch on this computer. Everything the hub and the
    connector tell each other is kept in `wire`, before it is encrypted."""

    def __init__(self, client, monkeypatch, tmp_path):
        self.client, self.monkeypatch = client, monkeypatch
        self.pairing = prepare(client)
        self.root = tmp_path / "pki"
        connector_lab.generate(self.root, HOST, 2)
        self.site = self.root / "site"
        (self.site / "pairing-code").write_text(self.pairing["code"])
        self.wire, self.dialled, self.seen = [], [], []
        self.ports = {}
        self.gate = None  # a FortiGate in place of the switch
        self.port = None  # answers for one port of the switch
        monkeypatch.setattr(connector, "PERIOD", 0.1)
        monkeypatch.setattr(site_relay, "PERIOD", 0.3)
        monkeypatch.setenv("CONNECTOR_AGENTS", "off")
        monkeypatch.setattr(site_receiver, "enabled", lambda: False)
        monkeypatch.setenv("CONNECTOR_UPDATES", "0")
        self.tap()

    def tap(self):
        lab, dial = self, connector_link.Edge._dial
        real = connector.outbound

        class Tap:
            def __init__(self, ws):
                self.ws = ws

            def __getattr__(self, name):
                return getattr(self.ws, name)

            async def send(self, data):
                lab.wire.append(data)
                await self.ws.send(data)

            async def recv(self):
                data = await self.ws.recv()
                lab.wire.append(data)
                return data

        @contextlib.asynccontextmanager
        async def outbound(*args):
            async with real(*args) as ws:
                yield Tap(ws)

        async def _dial(edge, wire, number, payload):
            """The switch answers on 127.0.0.1, at ports of its own."""
            asked = json.loads(payload)
            lab.dialled.append((asked["address"], asked["port"]))
            if not edge.permitted(asked["address"]):
                return "outside"
            asked.update(address=HOST, port=lab.ports.get(asked["port"], 1))
            inside = connector_link.Edge(lambda address: True)
            inside.wire = wire
            return await dial(inside, wire, number, json.dumps(asked))

        self.monkeypatch.setattr(connector, "outbound", outbound)
        self.monkeypatch.setattr(connector_link.Edge, "_dial", _dial)

    @contextlib.asynccontextmanager
    async def running(self):
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        switch = self.root / "site-2"  # any certificate no CA here vouches for
        tls.load_cert_chain(switch / "cert.pem", switch / "key.pem")
        web = await asyncio.start_server(
            lambda r, w: (
                rest(r, w, self.gate, self.seen)
                if self.gate
                else nexus(r, w, self.seen, self.port)
            ),
            HOST,
            0,
            ssl=tls,
        )
        ssh = await asyncssh.listen(
            HOST, 0, server_host_keys=[KEY], server_factory=Login, process_factory=shell
        )
        self.ports.update(
            {
                443: web.sockets[0].getsockname()[1],
                22: ssh.sockets[0].getsockname()[1],
            }
        )
        async with hub.listener(HOST, 0, self.root / "hub") as server:
            self.server = server
            port = server.sockets[0].getsockname()[1]
            agent = asyncio.create_task(connector.run(HOST, self.site, port=port))
            try:
                yield self
                if agent.done():
                    agent.result()
            finally:
                agent.cancel()
                await asyncio.gather(agent, return_exceptions=True)
                web.close()
                ssh.close()
                await until(lambda: not site_relay.SITES)

    def said(self):
        return b"".join(d if isinstance(d, bytes) else d.encode() for d in self.wire)

    def nothing_leaked(self):
        said = self.said()
        assert len(said) > 1000
        for secret in (PASSWORD, "readonly"):
            for form in (
                secret.encode(),
                base64.b64encode(f"netops:{secret}".encode()),
                base64.b64encode(secret.encode()),
            ):
                assert form not in said
        assert b'"password"' not in said


@pytest.fixture
def lab(client, monkeypatch, tmp_path):
    return Lab(client, monkeypatch, tmp_path)


def pinned(lab, address=device["address"], password=PASSWORD):
    """Store the sign-in with the switch's own certificate confirmed."""
    der = ssl.PEM_cert_to_DER_cert(
        (lab.root / "site-2" / "cert.pem").read_text().split("-----END")[0]
        + "-----END CERTIFICATE-----\n"
    )
    pin = connector_link.hashlib.sha256(der).hexdigest()
    sealed = db.vault().encrypt(
        json.dumps([drivers.with_pin("netops", pin), password]).encode()
    )
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET secret=:s,due=0", s=sealed.decode())
    return pin


def sample():
    with db.engine.connect() as c:
        row = db.run(
            c, "SELECT latest FROM devices WHERE address=:a", a=device["address"]
        ).scalar()
    return json.loads(row) if row else None


def test_a_poll_signs_in_from_the_server(lab):
    """The whole way: HTTPS from the driver on the server to the switch at the site."""
    pinned(lab)

    async def exercise():
        async with lab.running():
            await until(sample)

    asyncio.run(exercise())
    assert sample()["serial"] == "SIM-20", sample()
    assert lab.seen[0] == (f"netops:{PASSWORD}", "show version")
    assert set(lab.dialled) == {(device["address"], 443)}
    lab.nothing_leaked()
    [shown] = lab.client.get("/connectors?site=" + SITE).json()["connectors"]
    assert shown["relay"] in (True, None)


def test_a_port_is_bounced_from_the_server(lab, monkeypatch):
    """Bounce in the phone app (mobile.js) at a site with a connector."""
    monkeypatch.setattr(drivers, "BOUNCE_WAIT", 0)
    monkeypatch.setattr(drivers, "PORT_RETRY", (0, 0))
    pinned(lab)
    switch = Cli("nxos", "Ethernet1/5", NX_ALL)
    lab.port = switch.nxapi
    with db.engine.begin() as c:
        uid = db.run(
            c, "SELECT id FROM devices WHERE address=:a", a=device["address"]
        ).scalar()

    def ask():
        """As a poll would leave it: the simulated switch reports no ports."""
        latest = {**sample(), "ports": [{"port": "Eth1/5", "vlan": "10"}]}
        with db.engine.begin() as c:
            db.run(
                c,
                "UPDATE devices SET latest=:v WHERE id=:i",
                v=json.dumps(latest),
                i=uid,
            )
        r = lab.client.post(
            f"/devices/{uid}/port-bounce", json={"port": "Eth1/5", "confirm": True}
        )
        assert r.is_success, r.text

    def outcome():
        with db.engine.connect() as c:
            return db.run(c, "SELECT code FROM port_jobs").scalar()

    async def exercise():
        async with lab.running():
            await until(sample)
            await asyncio.to_thread(ask)
            await until(outcome)

    asyncio.run(exercise())
    assert outcome() == "applied"
    assert [x for x in switch.sent if "shut" in x] == ["shutdown", "no shutdown"]
    lab.nothing_leaked()


def test_a_unifi_api_key_stays_on_the_server(lab):
    """Polls and changes of a UniFi console on the site's own network."""
    pin, key = pinned(lab), "Unifi-Never-At-The-Edge"
    sealed = db.vault().encrypt(json.dumps([f"default;pin={pin}", key]).encode())
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET platform='unifi',secret=:s", s=sealed.decode())

    def read_settings():
        with db.engine.begin() as c:
            sql = "SELECT * FROM devices WHERE address=:a"
            row = db.run(c, sql, a=device["address"]).mappings().one()
            job = {"kind": "unifi", "op": "read"}
            port_config._queue(c, {"name": "sam"}, row, port_config.UNIFI, "read", job)

    def outcome():
        with db.engine.connect() as c:
            return db.run(c, "SELECT code FROM port_jobs").scalar()

    async def exercise():
        async with lab.running():
            await until(sample)
            assert (polls := len(lab.seen)) and lab.dialled
            read_settings()
            await until(outcome)
            assert len(lab.seen) > polls

    asyncio.run(exercise())
    assert {k for k, _ in lab.seen} == {key}, lab.seen
    assert key.encode() not in lab.said()
    assert base64.b64encode(key.encode()) not in lab.said()
    lab.nothing_leaked()


@pytest.mark.parametrize("trusted", [True, False])
def test_a_fortigate_is_read_over_rest_from_the_server(lab, monkeypatch, trusted):
    """SNMP is silent. The API token leaves the server only inside TLS, and only for
    the certificate an administrator confirmed."""
    monkeypatch.setattr(drivers.FortiSystem, "GAP", 0.1)
    drivers._rules_read.clear()
    lab.gate = RestGate()
    pin = pinned(lab)
    user = drivers.with_pin("stratum", pin) if trusted else "stratum"
    secret = f"{PASSWORD}\nPrivacy-Never-At-The-Edge\n{TOKEN}"
    sealed = db.vault().encrypt(json.dumps([user, secret]).encode()).decode()
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET platform='fortigate',secret=:s", s=sealed)

    async def exercise():
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as silent:
            silent.bind((HOST, 0))
            lab.ports[161] = silent.getsockname()[1]
            async with lab.running():
                await until(sample, 40)

    asyncio.run(exercise())
    seen = sample()
    assert {(device["address"], 161), (device["address"], 443)} <= set(lab.dialled)
    if trusted:
        assert seen["status"] == "partial", seen
        assert (seen["hostname"], seen["model"]) == ("edge-fw", "FortiGate 60F")
        assert seen["fortinet"]["aps_online"] == 1
        assert {who for who, _ in lab.seen} == {"Bearer " + TOKEN}
    else:
        assert seen["status"] == "error" and not lab.seen
        assert seen["api_read"] == {**seen["api_read"], "state": "untrusted", "fingerprint": pin}  # fmt: skip
    assert seen["polled_from"]["connector"] == PAIR["name"]
    for kept in (TOKEN, "Privacy-Never-At-The-Edge"):
        assert kept.encode() not in lab.said()
        assert base64.b64encode(kept.encode()) not in lab.said()
    lab.nothing_leaked()


def test_radius_is_checked_and_answered_from_the_server(lab, monkeypatch):
    """Accounting heard at the site is answered with the shared secret that only the
    server has, and the server asks the site's RADIUS server whether it is there."""
    shared, asked = "Radius-Never-At-The-Edge", []
    monkeypatch.delenv("CONNECTOR_KIND", raising=False)
    monkeypatch.delenv("CONNECTOR_RADIUS_PUBLISHED", raising=False)
    collector = radius_collector.Collector(accept=lambda address: True)
    collector.host = HOST
    monkeypatch.setattr(connector, "RADIUS", collector)
    monkeypatch.setattr(hub, "intake_allowed", lambda remote, address: True)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind((HOST, 0))
        port = s.getsockname()[1]
    settings = {"site": SITE, "enabled": True, "port": port, "secret": shared}
    server = {"site": SITE, "name": "ise", "address": "192.0.2.9", "probe": "status"}
    assert lab.client.post("/authentication/settings", json=settings).is_success
    assert lab.client.post("/authentication/servers", json=server).is_success

    class Radius(asyncio.DatagramProtocol):
        def connection_made(self, transport):
            self.transport = transport

        def datagram_received(self, data, addr):
            asked.append(data)
            head = bytes((2, data[1])) + (20).to_bytes(2, "big")
            signed = radius_collector.md5(head, data[4:20], shared.encode())
            self.transport.sendto(head + signed, addr)

    def packet(secret):
        listed = [(40, (1).to_bytes(4, "big")), (1, b"dana"), (44, b"s1")]
        body = radius_collector.encode(4, 7, bytes(16), listed)
        return body[:4] + radius_collector.md5(body, secret.encode()) + body[20:]

    def stored():
        with db.engine.connect() as c:
            seen = db.run(c, "SELECT COUNT(*) FROM radius_sessions").scalar()
            state = db.run(c, "SELECT state FROM radius_servers").scalar()
        return seen and state == "up"

    async def exercise():
        loop = asyncio.get_running_loop()
        there, _ = await loop.create_datagram_endpoint(Radius, local_addr=(HOST, 0))
        lab.ports[1812] = there.get_extra_info("sockname")[1]
        async with lab.running():
            await until(lambda: collector.open)
            await until(lambda: any(s.radius.get("secret") for s in site_relay.SITES.values()))  # fmt: skip
            good = packet(shared)
            reply, _ = await radius_collector.ask(HOST, port, good)
            assert reply == radius_collector.response(good, shared.encode())
            with pytest.raises(TimeoutError):
                await radius_collector.ask(HOST, port, packet("guess"), 0.5, 1)
            await until(stored)
        there.close()

    asyncio.run(exercise())
    assert asked and shared.encode() not in lab.said()
    assert base64.b64encode(shared.encode()) not in lab.said()


def test_a_lost_link_says_nothing_about_a_radius_server():
    async def exercise():
        site = site_relay.Site("x", None, None)
        site.wire = object()

        async def question():
            site.wire = None
            return {"server": "s", "error": "closed"}

        assert await site.checked(question()) is None and not site.checks
        assert await site.checked(question()) is None and not site.checks

    asyncio.run(exercise())


def test_another_certificate_gets_no_password(lab):
    """What a compromised connector would do: answer for the switch itself."""
    pinned(lab)
    with db.engine.begin() as c:
        wrong = db.vault().encrypt(
            json.dumps([drivers.with_pin("netops", "0" * 64), PASSWORD]).encode()
        )
        db.run(c, "UPDATE devices SET secret=:s", s=wrong.decode())

    async def exercise():
        async with lab.running():
            await until(sample)

    asyncio.run(exercise())
    assert sample()["status"] == "error"
    assert lab.dialled and not lab.seen
    lab.nothing_leaked()


def test_a_terminal_runs_from_the_server(lab, monkeypatch):
    pinned(lab)
    monkeypatch.setattr(console_relay, "LOCAL", True)
    line = drivers.known_hosts_line(device["address"], KEY)

    async def exercise():
        async with lab.running():
            await until(sample)

            def ask():
                with db.engine.begin() as c:
                    return console_relay.request(
                        c,
                        "default",
                        SITE,
                        "session",
                        {
                            "address": device["address"],
                            "username": "netops",
                            "password": PASSWORD,
                            "host_key": line,
                        },
                    )

            rid, _ = ask()
            link, finished = await asyncio.wait_for(console_relay.expect(rid), 15)
            assert json.loads(await link.recv()) == {"ready": True}
            await link.send(json.dumps({"data": "show clock\n"}))
            output = ""
            while "echo show clock" not in output:
                output += json.loads(await asyncio.wait_for(link.recv(), 5))["data"]
            finished.set()

    asyncio.run(exercise())
    assert (device["address"], 22) in lab.dialled
    lab.nothing_leaked()


def test_work_goes_on_after_the_link_is_lost(lab, monkeypatch):
    """A job survives a broken link: its next connection waits for the connector."""
    pinned(lab)
    asked = asyncio.Event()

    async def observe(platform, address, account, routing_, host_key=None):
        assert await site_jobs.reachable(address, 443)
        lab.cut()
        await asyncio.sleep(0.5)
        _, writer = await asyncio.open_connection(address, 443)
        writer.close()
        lab.loop.call_soon_threadsafe(asked.set)
        return {"status": "error", "reason": "Reached twice"}

    monkeypatch.setattr(site_jobs, "observe", observe)

    async def exercise():
        lab.loop = asyncio.get_running_loop()
        async with lab.running():

            def cut():
                for ws in list(lab.server.connections):
                    asyncio.run_coroutine_threadsafe(ws.close(), lab.loop)

            lab.cut = cut
            await asyncio.wait_for(asked.wait(), 20)
            await until(sample)

    asyncio.run(exercise())
    assert sample()["reason"] == "Reached twice"


def test_nothing_secret_is_offered_to_a_connector(client):
    """Whatever a connector says it is or can do, the exchange has no sign-in for it."""
    pairing = prepare(client)
    identity = connectors.authenticate("cert", pairing["code"])
    check = dict(device, name="new", address="192.0.2.77", password=PASSWORD)
    greedy = {
        "poll": None,
        "check": None,
        "scan": None,
        "action": None,
        "port": None,
        "test": None,
        "capture": None,
        "poll_ready": True,
        "software": {"busy": False, "reports": []},
        "relay": 1,
    }
    client.post("/connections", json=check)
    for _ in range(3):
        reply = hub.exchange(identity, dict(greedy))
        assert not set(reply) & {
            "poll",
            "check",
            "scan",
            "action",
            "port",
            "test",
            "capture",
            "console",
            "software",
        }
        text = json.dumps(reply)
        assert "password" not in text and "readonly" not in text
    # A result for work it was not given is not even looked at.
    hub.exchange(identity, dict(greedy, poll={"id": "x" * 99, "result": "made up"}))
    assert hub.work(identity["uid"], {"poll": None})["poll"]["password"]


def test_a_revoked_connector_gets_no_relay(client):
    pairing = prepare(client)
    identity = connectors.authenticate("cert", pairing["code"])
    assert client.post(f"/connectors/{pairing['id']}/revoke", json={}).is_success
    with pytest.raises(PermissionError):
        hub.work(identity["uid"], {})


# ------------------------------------------------------------------- the loop


def test_the_loop_opens_nothing_without_a_site():
    async def tried(address):
        with pytest.raises(PermissionError):
            await asyncio.open_connection(address, 80)
        with pytest.raises(PermissionError):
            await asyncio.get_running_loop().create_datagram_endpoint(
                asyncio.DatagramProtocol, remote_addr=(address, 161)
            )
        with pytest.raises(PermissionError):
            await asyncio.get_running_loop().create_datagram_endpoint(
                asyncio.DatagramProtocol, local_addr=("0.0.0.0", 0)
            )
        with socket.socket() as sock:
            sock.setblocking(False)
            with pytest.raises(PermissionError):
                await asyncio.get_running_loop().sock_connect(sock, (address, 80))

    with asyncio.Runner(loop_factory=site_relay.SiteLoop) as runner:
        for address in ("192.0.2.20", "127.0.0.1"):
            runner.run(tried(address))


class Joined:
    """Two ends of a link in one event loop."""

    def __init__(self):
        self.queue = asyncio.Queue()
        self.other = None

    @classmethod
    def pair(cls):
        one, other = cls(), cls()
        one.other, other.other = other, one
        return one, other

    async def send(self, data):
        self.other.queue.put_nowait(data)

    async def recv(self):
        return await self.queue.get()

    async def close(self, code=1000, reason=""):
        pass


@contextlib.asynccontextmanager
async def joined(allowed=lambda address: True, trust=None):
    """A Site and an Edge without a hub, a database or work."""
    near, far = Joined.pair()
    edge = connector_link.Edge(allowed, trust)
    kept = []
    quiet = {"networks": ["127.0.0.0/8"], "trust": {}}
    site = site_relay.Site("s", lambda uid, message: quiet, lambda *a: kept.append(a))
    site.kept, site.edge = kept, edge
    tasks = [
        asyncio.create_task(site.attach(near, asyncio.get_running_loop(), 3600)),
        asyncio.create_task(edge.serve(far)),
    ]
    site_jobs.ROUTE.set(site)
    try:
        yield site
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        if site.worker:
            await asyncio.wait_for(site.worker, 5)


def in_site(work):
    """Run on a loop of the kind the relay uses. The test's own servers listen in
    another one, because this one opens nothing locally."""
    with asyncio.Runner(loop_factory=site_relay.SiteLoop) as runner:
        return runner.run(work())


@pytest.fixture
def anywhere(monkeypatch):
    """Devices on 127.0.0.1, which a real site never has."""
    monkeypatch.setattr(drivers, "permitted", lambda address, networks=None: True)
    # The connector's end opens real connections; in these tests it shares the loop.
    monkeypatch.setattr(connector_link.Edge, "_dial", real_dial(connector_link.Edge))


def real_dial(edge):
    original = edge._dial

    async def _dial(self, wire, number, payload):
        loop, own = asyncio.get_running_loop(), site_relay.SiteLoop
        loop.__class__ = asyncio.SelectorEventLoop
        try:
            work = asyncio.ensure_future(original(self, wire, number, payload))
            await asyncio.sleep(0)
            await asyncio.sleep(0)
        finally:
            loop.__class__ = own
        return await work

    return _dial


@contextlib.contextmanager
def echoing():
    """A TCP server in a thread: sends back what it gets, then closes."""
    import socketserver
    import threading

    class Echo(socketserver.BaseRequestHandler):
        def handle(self):
            while data := self.request.recv(65536):
                self.request.sendall(data)

    class Server(socketserver.ThreadingTCPServer):
        daemon_threads = True

    with Server((HOST, 0), Echo) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        yield server.server_address[1]
        server.shutdown()


def test_streams_pass_everything_and_stay_apart(anywhere):
    """More than the window, several at once, and a slow reader holds up nobody."""
    size = connector_link.WINDOW * 3 + 17

    async def scenario():
        async with joined() as site:

            async def once(port, mark):
                reader, writer = await asyncio.open_connection(HOST, port)
                data = bytes([mark]) * size

                async def feed():
                    writer.write(data)
                    await writer.drain()

                feeding = asyncio.create_task(feed())
                got = await reader.readexactly(size)
                await feeding
                writer.close()
                return got == data

            with echoing() as port:
                _, held = await asyncio.open_connection(HOST, port)
                held.write(b"x" * size)
                async with asyncio.timeout(30):
                    assert all(await asyncio.gather(*(once(port, i) for i in range(4))))
                assert len(site.wire.streams) >= 1
                held.close()
                await until(lambda: not site.wire.streams)
                await until(lambda: not site.edge.wire.streams)

    in_site(scenario)


def test_failures_reach_the_driver_as_its_own(anywhere):
    async def scenario():
        async with joined(allowed=lambda address: address == HOST):
            with socket.socket() as sock:
                sock.bind((HOST, 0))
                with pytest.raises(ConnectionRefusedError):
                    await asyncio.open_connection(HOST, sock.getsockname()[1])
            # The connector checks its own networks too, whatever the server asks.
            with pytest.raises(PermissionError):
                await asyncio.open_connection("127.0.0.9", 80)

    in_site(scenario)


def test_snmp_goes_through_the_site(anywhere):
    async def scenario():
        async with joined() as site:
            heard = []

            class Agent:
                def datagram_received(self, data, addr):
                    heard.append((data, addr))

                def connection_made(self, transport):
                    pass

                def connection_lost(self, exc):
                    heard.append("closed")

                def error_received(self, exc):
                    heard.append(type(exc))

            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.bind((HOST, 0))
                sock.settimeout(5)
                place = sock.getsockname()
                loop = asyncio.get_running_loop()
                transport, _ = await loop.create_datagram_endpoint(
                    Agent, remote_addr=place
                )
                transport.sendto(b"question")
                data, back = await asyncio.to_thread(sock.recvfrom, 100)
                assert data == b"question"
                sock.sendto(b"answer", back)
                await until(lambda: heard)
                assert heard == [(b"answer", place)]
                transport.close()
                await until(lambda: heard[-1] == "closed")
                await until(lambda: not site.edge.wire.streams)

    in_site(scenario)


def test_a_restart_waits_for_the_work_in_hand(anywhere):
    async def scenario():
        async with joined() as site:
            release = asyncio.Event()
            await until(lambda: site.edge.wire)
            site.pending["port"] = asyncio.create_task(release.wait())
            assert not site.edge.hold(True)
            await asyncio.sleep(0.6)
            assert site.holding and not site.edge.hold(True)
            del site.pending["port"]
            release.set()
            await until(lambda: site.edge.hold(True))
            # The restart was called off: work goes on.
            site.edge.hold(False)
            await until(lambda: not site.holding)

    in_site(scenario)


# ----------------------------------------------------------------- trust


def test_the_connector_hands_its_trust_files_over_once(client, tmp_path, monkeypatch):
    pairing = prepare(client)
    uid = pairing["id"]
    connectors.authenticate("cert", pairing["code"])
    connector_lab.generate(tmp_path / "pki", HOST, 1)
    authority = (tmp_path / "pki" / "site" / "ca.pem").read_text()
    line = drivers.known_hosts_line(device["address"], KEY)
    for name, text in (("DEVICE_CA", authority), ("DEVICE_KNOWN_HOSTS", line + "\n")):
        path = tmp_path / name
        path.write_text(text)
        monkeypatch.setenv(name, str(path))
    files = connector.device_trust()
    assert site_trust.take_over(uid, files)
    place = "/connectors/trust?site=" + SITE
    shown = client.get(place).json()
    assert shown["ca"] == authority and line in shown["hosts"]
    assert shown["source"] == "connector"
    assert hub.work(uid, {})["trust"] == files
    assert "take over device trust" in client.get("/audit").text
    # Never again: a compromised connector could vouch for a device of its own.
    assert not site_trust.take_over(uid, {"ca": "", "hosts": line})
    assert client.get(place).json() == shown

    # An administrator changes them, and only with something that can be read.
    body = {"site": SITE, "ca": "", "hosts": ""}
    for bad in (
        {"ca": "hello"},
        {"ca": "é"},
        {"hosts": "192.0.2.20 ssh-ed25519 nonsense"},
    ):
        assert client.post("/connectors/trust", json=body | bad).status_code == 422
    assert client.post("/connectors/trust", json=body).is_success
    assert client.get(place).json()["ca"] == ""
    assert not site_trust.take_over(uid, files)
    login(client, "viewer")
    assert client.get(place).status_code == 403
    assert client.post("/connectors/trust", json=body).status_code == 403


def test_a_site_with_no_files_is_settled_too(client, monkeypatch):
    uid = prepare(client)["id"]
    for name in ("DEVICE_CA", "NX_CA", "DEVICE_KNOWN_HOSTS"):
        monkeypatch.delenv(name, raising=False)
    assert site_trust.take_over(uid, connector.device_trust())
    assert not site_trust.take_over(uid, {"hosts": "192.0.2.20 ssh-ed25519 AAAA"})


def test_a_site_uses_its_own_trust_and_networks(monkeypatch, tmp_path):
    hosts = tmp_path / "hosts"
    hosts.write_text("")
    monkeypatch.setenv("DEVICE_KNOWN_HOSTS", str(hosts))
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    assert drivers.device_hosts() == str(hosts)
    place = drivers.Place(("192.0.2.0/24", "192.0.2.0/25"), ca="/site-ca")
    token = drivers.PLACE.set(place)
    try:
        # Another site's switch can have the same address: no fallback.
        assert drivers.device_hosts() is None and drivers.device_ca() == "/site-ca"
        assert drivers.permitted("192.0.2.5")
        assert not drivers.permitted("192.0.2.200")
    finally:
        drivers.PLACE.reset(token)


def test_a_connector_that_carries_the_traffic_leads(client):
    first = prepare(client)
    second = client.post("/connectors", json=dict(PAIR, name="branch-2")).json()
    connectors.authenticate("a", first["code"])
    connectors.authenticate("b", second["code"])
    with db.engine.begin() as c:
        db.run(c, "UPDATE site_connectors SET connected_at=0")
        t = db.now()
        assert connectors.active(c, "default", SITE, t) == first["id"]
        # The first one is outdated: it cannot carry the server's connections.
        connectors.relay_heartbeat(c, second["id"])
        assert connectors.active(c, "default", SITE, t) == second["id"]
        connectors.relay_heartbeat(c, first["id"])
        assert connectors.active(c, "default", SITE, t) == first["id"]
