"""Remote console for switches at connector sites (console_relay.py, connector.py)."""

import asyncio
import contextlib
import json
from contextlib import asynccontextmanager

import asyncssh
import pytest

import connector
import connector_hub as hub
import connectors
import console_relay
import db
import gateway
from test_app import device
from test_connectors import EMPTY, prepare

KEY = asyncssh.generate_private_key("ssh-ed25519")
LINE = (
    f"{device['address']} ssh-ed25519 "
    + KEY.export_public_key("openssh").decode().split()[1]
)


def paired(client):
    pairing = prepare(client)
    identity = connectors.authenticate("cert1", pairing["code"])
    uid = next(
        d["id"]
        for d in client.get("/inventory").json()["devices"]
        if d["address"] == device["address"]
    )
    # Configure-mode console is a device write (Settings, Device writes).
    assert client.post(
        "/settings/device-writes", json={"name": "console", "enabled": True}
    ).is_success
    return identity, uid


def site_answers(identity, monkeypatch):
    """The connector's next exchanges: claim the key request, then report the key."""
    original = console_relay.wait_result

    async def wait(rid, timeout=console_relay.LIFETIME):
        jobs = hub.exchange(identity, dict(EMPTY))
        job = jobs["console"]
        assert job == {
            "id": rid,
            "kind": "key",
            "address": device["address"],
            "legacy": True,
        }
        hub.exchange(identity, dict(EMPTY, console=[{"id": rid, "key": LINE}]))
        return await original(rid, 2)

    monkeypatch.setattr(console_relay, "wait_result", wait)


def test_host_key_is_read_by_the_site_connector(client, monkeypatch):
    identity, uid = paired(client)
    status = client.get(f"/devices/{uid}/access").json()
    assert status["setup"] is None and status["access"] is None
    site_answers(identity, monkeypatch)
    key = client.post(f"/devices/{uid}/console-setup/key", json={}).json()
    assert key == {
        "fingerprint": KEY.get_fingerprint("sha256"),
        "algorithm": "ssh-ed25519",
    }
    done = client.post(
        f"/devices/{uid}/console-setup", json={"fingerprint": key["fingerprint"]}
    )
    assert done.is_success
    with db.engine.connect() as c:
        assert db.run(c, "SELECT host_key FROM console_access").scalar() == LINE
    assert client.get(f"/devices/{uid}/access").json()["access"] == "configure"


def test_unanswered_key_request_times_out(client, monkeypatch):
    _, uid = paired(client)

    async def nothing(rid, timeout=0):
        return None

    monkeypatch.setattr(console_relay, "wait_result", nothing)
    reply = client.post(f"/devices/{uid}/console-setup/key", json={})
    assert reply.status_code == 504 and "site connector" in reply.json()["detail"]


def test_requests_stay_with_their_site_and_networks(client):
    identity, _ = paired(client)
    with db.engine.begin() as c:
        console_relay.request(
            c, "default", "elsewhere", "key", {"address": "192.0.2.20"}
        )
        outside, _ = console_relay.request(
            c, "default", device["site"], "key", {"address": "192.0.2.200"}
        )
    # Another site's request is not offered; an address outside the site's networks is refused.
    assert "console" not in hub.exchange(identity, dict(EMPTY))
    with db.engine.connect() as c:
        result = db.run(
            c, "SELECT result FROM console_relays WHERE id=:i", i=outside
        ).scalar()
    assert json.loads(result) == {"error": "outside"}


def test_session_token_is_checked_and_used_once(client):
    identity, _ = paired(client)
    with db.engine.begin() as c:
        rid, token = console_relay.request(
            c,
            "default",
            device["site"],
            "session",
            {
                "address": device["address"],
                "username": "netops",
                "password": "console-only",
                "host_key": LINE,
            },
        )
    job = hub.exchange(identity, dict(EMPTY))["console"]
    assert job["token"] == token and job["host_key"] == LINE
    with db.engine.begin() as c:
        remote = console_relay.connector(c, "cert1")
        with pytest.raises(PermissionError):
            console_relay.verify(c, rid, "wrong", remote["id"])
        with pytest.raises(PermissionError):
            console_relay.verify(c, rid, token, "another-connector")
        console_relay.verify(c, rid, token, remote["id"])
        with pytest.raises(PermissionError):
            console_relay.verify(c, rid, token, remote["id"])
    with db.engine.connect() as c:
        stored = db.run(c, "SELECT request FROM console_relays WHERE id=:i", i=rid)
        assert "console-only" not in stored.scalar()


class Link:
    """A websockets-style connection made of two queues."""

    def __init__(self, inbox, outbox):
        self.inbox, self.outbox = inbox, outbox

    async def recv(self):
        frame = await self.inbox.get()
        if frame is None:
            raise ConnectionError()
        return frame

    async def send(self, frame):
        await self.outbox.put(frame)


def test_terminal_is_relayed_through_the_site(client, monkeypatch):
    identity, uid = paired(client)
    site_answers(identity, monkeypatch)
    fingerprint = KEY.get_fingerprint("sha256")
    client.post(f"/devices/{uid}/console-setup", json={"fingerprint": fingerprint})
    seen = []

    def expect(rid):
        # Stand in for the connector: answer "ready", echo a prompt for each input.
        future = asyncio.get_running_loop().create_future()
        to_site, to_api = asyncio.Queue(), asyncio.Queue()

        async def site():
            jobs = await asyncio.to_thread(hub.exchange, identity, dict(EMPTY))
            seen.append(jobs["console"])
            await to_api.put(json.dumps({"ready": True}))
            while True:
                frame = json.loads(await to_site.get())
                seen.append(frame)
                if "data" in frame:
                    await to_api.put(json.dumps({"data": "switch# "}))

        task = asyncio.ensure_future(site())
        future.set_result((Link(to_api, to_site), asyncio.Event()))
        future.add_done_callback(lambda _: None)
        expect.task = task
        return future

    monkeypatch.setattr(console_relay, "expect", expect)
    ticket = client.post(f"/devices/{uid}/console", json={"purpose": "configure"})
    ws = f"wss://test/devices/{uid}/console"
    with client.websocket_connect(ws, headers={"origin": "https://test"}) as stream:
        stream.send_json(ticket.json())
        assert stream.receive_json()["ready"] is True
        stream.send_json({"data": "show clock\r"})
        assert stream.receive_json()["data"] == "switch# "
    job = seen[0]
    assert job["kind"] == "session" and job["host_key"] == LINE
    # The monitoring login, without its certificate pin.
    assert job["username"] == device["username"]
    assert {"data": "show clock\r"} in seen


def test_hub_hands_the_stream_to_the_waiting_terminal(client, monkeypatch):
    identity, _ = paired(client)
    with db.engine.begin() as c:
        rid, token = console_relay.request(
            c,
            "default",
            device["site"],
            "session",
            {
                "address": device["address"],
                "username": "u",
                "password": "p",
                "host_key": LINE,
            },
        )
    hub.exchange(identity, dict(EMPTY))
    monkeypatch.setattr(console_relay, "LOCAL", True)
    sent = []

    class Site:
        async def send(self, frame):
            sent.append(frame)

    async def scenario():
        waiting = console_relay.expect(rid)
        stream = asyncio.create_task(
            hub.console_stream(Site(), b"cert1-der", f"console:{rid}:{token}")
        )
        link, finished = await asyncio.wait_for(waiting, 5)
        assert isinstance(link, Site) and sent == ["console"]
        finished.set()
        await asyncio.wait_for(stream, 5)

    monkeypatch.setattr(
        console_relay, "connector", lambda c, f: {"id": console_relay_owner(rid)}
    )
    asyncio.run(scenario())


def console_relay_owner(rid):
    with db.engine.connect() as c:
        return db.run(
            c, "SELECT claimed_by FROM console_relays WHERE id=:i", i=rid
        ).scalar()


# ------------------------------------------------------------- connector side


class Server(asyncssh.SSHServer):
    def begin_auth(self, username):
        return True

    def password_auth_supported(self):
        return True

    def validate_password(self, username, password):
        return (username, password) == ("netops", "console-only")


async def shell(process):
    process.stdout.write("switch# ")
    async for line in process.stdin:
        process.stdout.write(f"echo {line.strip()}\r\nswitch# ")


def test_connector_runs_ssh_with_the_pinned_key(monkeypatch):
    monkeypatch.setattr(connector, "permitted", lambda address, networks=None: True)
    # Kept outside the scenario: each run points the same real function at its own
    # server (wrapping the previous run's wrapper would dial a closed port).
    real = connector.drivers.ssh_connect

    async def scenario(pin, password="console-only"):
        server = await asyncssh.listen(
            "127.0.0.1",
            0,
            server_host_keys=[KEY],
            server_factory=Server,
            process_factory=shell,
        )
        port = server.sockets[0].getsockname()[1]
        to_site, from_site = asyncio.Queue(), asyncio.Queue()
        await to_site.put("console")

        @asynccontextmanager
        async def outbound(host, port_, context, folder=None):
            yield Link(to_site, from_site)

        monkeypatch.setattr(connector, "outbound", outbound)
        monkeypatch.setattr(
            connector.drivers,
            "ssh_connect",
            lambda address, **kw: real(address, **{**kw, "port": port}),
        )
        job = {
            "id": "r1",
            "kind": "session",
            "address": "127.0.0.1",
            "username": "netops",
            "password": password,
            "host_key": pin,
            "token": "t" * 43,
        }
        session = asyncio.create_task(
            connector.console_session("hub", 443, None, None, job)
        )
        try:
            assert (
                await asyncio.wait_for(from_site.get(), 5) == "console:r1:" + "t" * 43
            )
            first = json.loads(await asyncio.wait_for(from_site.get(), 10))
            if first.get("closed") or first.get("error"):
                return first
            assert first == {"ready": True}
            await to_site.put(json.dumps({"data": "show clock\n"}))
            output = ""
            while "echo show clock" not in output:
                output += json.loads(await asyncio.wait_for(from_site.get(), 5))["data"]
            await to_site.put(None)
            await asyncio.wait_for(session, 5)
            return output
        finally:
            session.cancel()
            server.close()

    blob = KEY.export_public_key("openssh").decode().split()[1]
    assert "echo show clock" in asyncio.run(scenario(f"127.0.0.1 ssh-ed25519 {blob}"))
    # A different pinned key: the login is never sent, and the site says why with
    # a fixed code before the stream closes.
    other = asyncssh.generate_private_key("ssh-ed25519")
    wrong = other.export_public_key("openssh").decode().split()[1]
    assert asyncio.run(scenario(f"127.0.0.1 ssh-ed25519 {wrong}")) == {
        "error": "host_key",
        "kind": "HostKeyNotVerifiable",
    }
    # A refused login is told apart from a changed key.
    refused = asyncio.run(scenario(f"127.0.0.1 ssh-ed25519 {blob}", "wrong"))
    assert refused == {"error": "login", "kind": "PermissionDenied"}


def test_terminal_says_why_the_site_could_not_open_a_session(client, monkeypatch):
    import drivers

    identity, uid = paired(client)
    site_answers(identity, monkeypatch)
    fingerprint = KEY.get_fingerprint("sha256")
    client.post(f"/devices/{uid}/console-setup", json={"fingerprint": fingerprint})

    def answers(*frames):
        def expect(rid):
            future = asyncio.get_running_loop().create_future()
            to_site, to_api = asyncio.Queue(), asyncio.Queue()
            for frame in frames:
                to_api.put_nowait(json.dumps(frame))
            future.set_result((Link(to_api, to_site), asyncio.Event()))
            return future

        monkeypatch.setattr(console_relay, "expect", expect)
        ticket = client.post(f"/devices/{uid}/console", json={"purpose": "configure"})
        ws = f"wss://test/devices/{uid}/console"
        with client.websocket_connect(ws, headers={"origin": "https://test"}) as stream:
            stream.send_json(ticket.json())
            return stream.receive_json()

    assert answers({"error": "login"}) == {"error": drivers.SSH_FAILURES["login"]}
    # An unknown code or an older connector that only closes: the general reason.
    assert answers({"error": "<b>device text</b>"}) == {
        "error": drivers.SSH_FAILURES["site"]
    }
    assert answers({"closed": True}) == {"error": drivers.SSH_FAILURES["site"]}


def test_connector_reports_host_keys(monkeypatch):
    monkeypatch.setattr(connector, "permitted", lambda address, networks=None: True)

    async def host_key(address, port=22):
        return KEY

    monkeypatch.setattr(connector.drivers, "host_key", host_key)
    connector.CONSOLE_RESULTS.clear()
    asyncio.run(connector.console_key({"id": "k1", "address": device["address"]}))
    assert connector.CONSOLE_RESULTS == [{"id": "k1", "key": LINE}]
    connector.CONSOLE_RESULTS.clear()
    monkeypatch.setattr(connector, "permitted", lambda address, networks=None: False)
    asyncio.run(connector.console_key({"id": "k2", "address": "203.0.113.9"}))
    assert connector.CONSOLE_RESULTS == [{"id": "k2", "error": "unreadable"}]
    connector.CONSOLE_RESULTS.clear()
    assert gateway.remote({"remote": 1})


class Prompted(Server):
    """A switch whose login is keyboard-interactive only (TACACS+, Arista, Junos)."""

    def password_auth_supported(self):
        return False

    def kbdint_auth_supported(self):
        return True

    def get_kbdint_challenge(self, username, lang, submethods):
        return "", "", "", [("Password: ", False)]

    def validate_kbdint_response(self, username, responses):
        return (username, list(responses)) == ("netops", ["console-only"])


def test_connector_opens_ssh_while_the_hub_link_opens(monkeypatch):
    """The SSH login and the hub connection run side by side, so the terminal is
    ready after the slower of the two, not after both. A link the hub refuses
    closes the SSH session that was already opening."""
    monkeypatch.setattr(connector, "permitted", lambda address, networks=None: True)
    real = connector.drivers.ssh_connect
    DELAY = 0.8

    async def scenario(accepted):
        server = await asyncssh.listen(
            "127.0.0.1",
            0,
            server_host_keys=[KEY],
            server_factory=Server,
            process_factory=shell,
        )
        port = server.sockets[0].getsockname()[1]
        to_site, from_site = asyncio.Queue(), asyncio.Queue()
        await to_site.put("console" if accepted else "refused")
        calls = []

        @asynccontextmanager
        async def outbound(host, port_, context, folder=None):
            await asyncio.sleep(DELAY)  # TLS and the channel through Cloudflare
            yield Link(to_site, from_site)

        @asynccontextmanager
        async def slow_ssh(address, **kw):
            calls.append(asyncio.get_running_loop().time())
            await asyncio.sleep(DELAY)  # the switch's key exchange and login
            async with real(address, **{**kw, "port": port}) as session:
                yield session

        monkeypatch.setattr(connector, "outbound", outbound)
        monkeypatch.setattr(connector.drivers, "ssh_connect", slow_ssh)
        blob = KEY.export_public_key("openssh").decode().split()[1]
        job = {
            "id": "r1",
            "kind": "session",
            "address": "127.0.0.1",
            "username": "netops",
            "password": "console-only",
            "host_key": f"127.0.0.1 ssh-ed25519 {blob}",
            "token": "t" * 43,
        }
        began = asyncio.get_running_loop().time()
        session = asyncio.create_task(
            connector.console_session("hub", 443, None, None, job)
        )
        try:
            await asyncio.wait_for(from_site.get(), 5)  # the console hello
            if not accepted:
                await asyncio.wait_for(session, 5)
                return calls, None
            ready = json.loads(await asyncio.wait_for(from_site.get(), 10))
            took = asyncio.get_running_loop().time() - began
            assert ready == {"ready": True}
            await to_site.put(None)
            await asyncio.wait_for(session, 5)
            return calls, took
        finally:
            session.cancel()
            server.close()

    calls, took = asyncio.run(scenario(True))
    # One delay plus the real login, well under the two delays in a row.
    assert took < 2 * DELAY - 0.2, took
    calls, took = asyncio.run(scenario(False))
    assert took is None and len(calls) == 1


def test_console_shell_opens_old_and_prompting_switches(monkeypatch):
    import drivers

    real = drivers.ssh_connect
    rsa = asyncssh.generate_private_key("ssh-rsa", key_size=2048)

    async def scenario(legacy=True, **server):
        listener = await asyncssh.listen(
            "127.0.0.1", 0, process_factory=shell, **server
        )
        port = listener.sockets[0].getsockname()[1]
        monkeypatch.setattr(
            drivers,
            "ssh_connect",
            lambda address, **kw: real(address, **{**kw, "port": port}),
        )
        try:
            key = await drivers.console_key(
                "127.0.0.1",
                legacy,
                lambda address, legacy=False: drivers.host_key(address, port, legacy),
            )
            pin = asyncssh.import_known_hosts(
                drivers.known_hosts_line("127.0.0.1", key) + "\n"
            )
            async with drivers.console_shell(
                "127.0.0.1", "netops", "console-only", pin, legacy
            ) as (proc, old):
                return old, await asyncio.wait_for(proc.stdout.read(8), 5)
        finally:
            listener.close()

    # Cisco IOS 15 and older: SHA-1 key exchange and MAC, CBC, ssh-rsa signatures.
    old_ios = {
        "server_host_keys": [rsa],
        "server_factory": Server,
        "kex_algs": ["diffie-hellman-group14-sha1"],
        "encryption_algs": ["aes128-cbc"],
        "mac_algs": ["hmac-sha1"],
        "signature_algs": ["ssh-rsa"],
    }
    assert asyncio.run(scenario(**old_ios)) == (True, "switch# ")
    # With the fallback turned off the modern policy still refuses it.
    with pytest.raises(asyncssh.KeyExchangeFailed):
        asyncio.run(scenario(False, **old_ios))
    # A current switch never uses the old set, also when its login is a prompt.
    current = {"server_host_keys": [KEY], "server_factory": Prompted}
    assert asyncio.run(scenario(**current)) == (False, "switch# ")


def test_console_answers_a_login_the_shell_asks_for(monkeypatch):
    """Cisco Business lets SSH in without a login and asks in the shell instead."""
    import drivers

    real = drivers.ssh_connect

    class Open(asyncssh.SSHServer):
        def begin_auth(self, username):
            return False

    async def scenario(first, accepts=True):
        typed = []

        async def shell(process):
            async def line(question):
                process.stdout.write(question)
                text = ""
                while not text.endswith("\n"):
                    char = await process.stdin.read(1)
                    if not char:
                        raise EOFError
                    text += char
                typed.append(text)
                return text

            if first:
                process.stdout.write(first)
            name = await line("\r\nUser Name:")
            process.stdout.write(name.strip() + "\r\n")
            await line("Password:")
            process.stdout.write("\r\nswitch#" if accepts else "\r\nUser Name:")
            await process.stdin.read(1)

        listener = await asyncssh.listen(
            "127.0.0.1",
            0,
            server_host_keys=[KEY],
            server_factory=Open,
            process_factory=shell,
            line_editor=False,
        )
        port = listener.sockets[0].getsockname()[1]
        monkeypatch.setattr(
            drivers,
            "ssh_connect",
            lambda address, **kw: real(address, **{**kw, "port": port}),
        )
        try:
            async with drivers.console_shell(
                "127.0.0.1", "netops", "console-only", None
            ) as (proc, _):
                seen = ""
                with contextlib.suppress(TimeoutError):
                    while not seen.endswith("switch#"):
                        seen += await asyncio.wait_for(proc.stdout.read(8192), 1)
                return typed, seen
        finally:
            listener.close()

    typed, seen = asyncio.run(scenario(""))
    assert typed == ["netops\n", "console-only\n"]
    assert seen.endswith("switch#") and "console-only" not in seen
    # Refused: the question shows on the screen and nothing is sent again.
    typed, seen = asyncio.run(scenario("", accepts=False))
    assert len(typed) == 2 and seen.endswith("User Name:")
    # The same words later in the output are not a login.
    typed, seen = asyncio.run(
        scenario("A long line of ordinary output from the switch\r\n")
    )
    assert typed == []
