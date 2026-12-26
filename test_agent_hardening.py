"""The DHCP/DNS agent when things go wrong (2026-12-23): a server that cannot be
read, a connector that restarts or moves, a link that breaks, a service that is
stopped in the middle of a read. Addresses are documentation ranges only."""

import asyncio
import json
import os
import socket
import ssl
import sys
import threading
import time

import pytest

import client_identity as ci
import db
import dhcp_role
from conftest import site_exchange
from test_client_identity import FakeServer, Site
from test_connector_updates import modules  # noqa: F401
from test_connectors import EMPTY, SITE
from test_windows_roles import connector, host, pairing, quick  # noqa: F401

PIN = "ab" * 32
CONFIG = {
    "addresses": ["127.0.0.1"],
    "fingerprint": None,
    "id": "a1",
    "secret": "s3cret",
    "name": "dc01",
    "site": SITE,
}


def hashed(secret="s3cret"):
    import hashlib

    return hashlib.sha256(secret.encode()).hexdigest()


# ------------------------------------------------------------------ reading the server


class Server(FakeServer):
    """A server whose DHCP and DNS answers a test can break."""

    def __init__(self):
        super().__init__()
        self.calls, self.dhcp, self.dns = [], None, None

    def __call__(self, script):
        kind = "dhcp" if "DhcpServer" in script else "dns"
        self.calls.append(kind)
        broken = self.dhcp if kind == "dhcp" else self.dns
        if isinstance(broken, Exception):
            raise broken
        if broken is not None:
            return broken
        if kind == "dhcp":
            return {
                "dhcp": True,
                "role": True,
                "scopes": ["192.0.2.0"],
                "leases": self.leases,
                "details": [
                    {
                        "scope": "192.0.2.0",
                        "mask": "255.255.255.128",
                        "first": "192.0.2.10",
                        "last": "192.0.2.100",
                        "free": 80,
                        "used": 11,
                        **(
                            {
                                "reservations": [
                                    {"ip": "192.0.2.20", "mac": "aabbccddee20"}
                                ]
                            }
                            if "$deep = $true" in script
                            else {}
                        ),
                    }
                ],
            }
        return {"dns": True, "role": True, "names": self.names}


def collector(tmp_path, server, clock):
    return dhcp_role.Collector(
        tmp_path, run=server, clock=lambda: clock[0], classes=lambda *_: {}
    )


def test_a_read_that_fails_reports_nothing_as_gone(tmp_path):
    clock, server = [1_000_000.0], Server()
    agent = collector(tmp_path, server, clock)
    first = agent.reports()
    assert first[0]["complete"] and first[1]["details"][0]["reservations"]
    agent.commit()
    for broken in (
        RuntimeError("PowerShell could not read DHCP or DNS: access denied"),
        {
            "role": True,
            "stopped": True,
            "problem": "The DHCP Server service is not running on this computer.",
        },
        ["not", "an", "object"],
    ):
        server.dhcp = broken
        clock[0] += 120
        out = agent.reports()
        # One report: the problem. No scope list that says "these are all", no
        # scope without its reservations, no lease.
        assert len(out) == 1 and "complete" not in out[0] and out[0]["problem"]
        agent.commit()
    # Reading works again: nothing changed on the server, so nothing is sent again,
    # and the reservations read an hour ago are still there.
    server.dhcp = None
    clock[0] += 120
    out = agent.reports()
    assert len(out) == 1 and out[0]["problem"] is None and out[0]["complete"]
    assert agent.staged["deep"]["192.0.2.0"]["reservations"][0]["ip"] == "192.0.2.20"
    assert set(agent.staged["hashes"]) == {"aabbccddee10", "aabbccddee11"}


def test_a_dns_problem_stays_until_dns_is_read_again(tmp_path):
    clock, server = [1_000_000.0], Server()
    server.dns = {
        "role": True,
        "dns": False,
        "problem": "Could not read DNS zones: denied",
    }
    agent = collector(tmp_path, server, clock)
    assert "DNS zones" in agent.reports()[0]["problem"]
    agent.commit()
    # Two minutes later DNS is not read, and the problem is not forgotten.
    clock[0] += 120
    assert "DNS zones" in agent.reports()[0]["problem"]
    agent.commit()
    assert server.calls == ["dhcp", "dns", "dhcp"]
    # It is tried again after ten minutes, not only after an hour.
    server.dns = None
    clock[0] += 600
    out = agent.reports()
    assert out[0]["problem"] is None and server.calls[-1] == "dns"
    agent.commit()
    # And survives a restart of the service.
    server.dns = RuntimeError("Reading DHCP or DNS took longer than 300 seconds.")
    clock[0] += 3600
    agent.reports()
    agent.commit()
    clock[0] += 120
    again = collector(tmp_path, server, clock)
    assert "longer than 300" in again.reports()[0]["problem"]


def test_a_dhcp_server_without_dns_is_not_asked_every_run(tmp_path):
    clock, server = [1_000_000.0], Server()
    server.dns = {"role": False, "dns": False, "names": []}
    agent = collector(tmp_path, server, clock)
    for _ in range(4):
        assert agent.reports()[0]["problem"] is None
        agent.commit()
        clock[0] += 120
    assert server.calls.count("dns") == 1
    # A computer with neither role says so, in every report.
    server.dhcp = {"role": False, "dhcp": False}
    clock[0] += 3600
    for _ in range(2):
        assert "Neither the DHCP Server nor" in agent.reports()[0]["problem"]
        agent.commit()
        clock[0] += 120


def test_disk_that_refuses_does_not_stop_the_agent(tmp_path):
    clock, server = [1_000_000.0], Server()
    blocked = tmp_path / "file"
    blocked.write_text("")
    agent = collector(blocked / "state", server, clock)
    agent.reports()
    agent.commit()  # nowhere to write: kept in memory
    clock[0] += 120
    assert [len(r["leases"]) for r in agent.reports()] == [0]


@pytest.fixture
def shell(tmp_path, monkeypatch):
    """A stand-in for powershell.exe: a shell script at the path the agent runs."""
    if sys.platform == "win32":
        pytest.skip("needs a POSIX shell")
    exe = os.path.join(str(tmp_path), r"System32\WindowsPowerShell\v1.0\powershell.exe")
    monkeypatch.setenv("SystemRoot", str(tmp_path))

    def write(body):
        with open(exe, "w") as out:
            out.write("#!/bin/sh\n" + body + "\n")
        os.chmod(exe, 0o755)

    return write


def test_stopping_the_service_ends_a_long_read(shell):
    shell("cat >/dev/null; exec sleep 30")
    stop = threading.Event()
    threading.Timer(0.3, stop.set).start()
    started = time.monotonic()
    with pytest.raises(dhcp_role.Stopped):
        dhcp_role.powershell("x", stop=stop)
    assert time.monotonic() - started < 5
    with pytest.raises(RuntimeError, match="longer than 1 seconds"):
        dhcp_role.powershell("x", timeout=1)
    assert time.monotonic() - started < 10
    shell("""cat >/dev/null; echo 'WARNING: noise'; echo '{"dhcp":false}'""")
    assert dhcp_role.powershell("x") == {"dhcp": False}
    for body, words in (
        ("cat >/dev/null; echo '[1,2]'", "could not be read"),
        ("cat >/dev/null; echo 'not json'", "could not be read"),
        ("cat >/dev/null; echo 'Access is denied' >&2; exit 1", "Access is denied"),
    ):
        shell(body)
        with pytest.raises(RuntimeError, match=words):
            dhcp_role.powershell("x")


def test_a_stopped_read_is_not_sent(tmp_path):
    stop = threading.Event()

    def run(script):
        stop.set()
        raise dhcp_role.Stopped()

    agent = dhcp_role.Collector(tmp_path, run=run, stop=stop, classes=lambda *_: {})
    with pytest.raises(dhcp_role.Stopped):
        agent.reports()


def audit(mac, vendor, event=10):
    return f"{event},12/23/26,10:00:00,Assign,192.0.2.50,desk,{mac},,1,0,,,,,{vendor},,,,0\n"


def test_the_audit_log_is_read_as_it_grows(tmp_path):
    now = time.mktime((2026, 12, 23, 12, 0, 0, 0, 0, -1))
    today = tmp_path / f"DhcpSrvLog-{time.strftime('%a', time.localtime(now))}.log"
    today.write_text("header\n" + audit("AABBCCDDEE10", "MSFT 5.0"))
    log = dhcp_role.AuditLog()
    assert log(str(tmp_path), now) == {
        "aabbccddee10": {"vendor_class": "MSFT 5.0", "user_class": None}
    }
    read = dict(log.read)
    # A line that is still being written waits for its end.
    with today.open("a") as out:
        out.write(audit("AABBCCDDEE11", "android-dhcp-14").rstrip("\n"))
    assert len(log(str(tmp_path), now + 120)) == 1 and log.read == read
    with today.open("a") as out:
        out.write("\n" + audit("AABBCCDDEE12", "udhcp 1.36.1", 11))
    assert set(log(str(tmp_path), now + 240)) == {
        "aabbccddee10",
        "aabbccddee11",
        "aabbccddee12",
    }
    # Only the new bytes were read: the first client is not read a second time.
    log.found.clear()
    assert log(str(tmp_path), now + 360) == {}
    # A week later the same name is a new, longer file: read from its start.
    today.write_text("header\n" + audit("AABBCCDDEE13", "MSFT 5.0") * 40)
    assert set(log(str(tmp_path), now + 7 * 86400)) == {"aabbccddee13"}
    # Memory is bounded on a server with very many clients.
    small = dhcp_role.AuditLog(limit=8)
    today.write_text("".join(audit(f"AABBCCDD{i:04X}", "MSFT 5.0") for i in range(30)))
    assert len(small(str(tmp_path), now + 7 * 86400)) <= 8
    assert "aabbccdd001d" in small.found  # the newest stay
    assert dhcp_role.audit_classes(str(tmp_path / "missing"), now) == {}


# ------------------------------------------------------------------ the link


def certificate(tmp_path, name="link"):
    import site_receiver

    cert, key = tmp_path / f"{name}-cert.pem", tmp_path / f"{name}-key.pem"
    site_receiver.make_certificate(cert, key)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    return context, dhcp_role.fingerprint(ssl.PEM_cert_to_DER_cert(cert.read_text()))


def agents(secret="s3cret", link=None):
    return {
        "agents": {
            "digest": "d1",
            "list": [{"id": "a1", "hash": hashed(secret)}],
            "link": link,
        }
    }


def linked(tmp_path, monkeypatch, scenario, **options):
    """Run scenario(listener, config) against a real Listener on loopback."""
    context, pin = certificate(tmp_path)

    async def main():
        listener = dhcp_role.Listener(context, **options)
        await listener.start("127.0.0.1", 0)
        monkeypatch.setattr(dhcp_role, "PORT", listener.port)
        try:
            return await scenario(listener, dict(CONFIG, fingerprint=pin))
        finally:
            listener.close()

    return asyncio.run(main())


def once(config, tmp_path, server=None):
    agent = dhcp_role.Collector(
        tmp_path / "agent", run=server or Server(), classes=lambda *_: {}
    )
    return asyncio.to_thread(dhcp_role.run_once, config, agent)


def test_a_restarted_connector_still_knows_its_agents(tmp_path, monkeypatch):
    state = tmp_path / "connector-state"

    async def before(listener, config):
        # Just started, nothing from Stratum yet: "wait", not "removed".
        status = await once(config, tmp_path)
        assert (
            status["state"] == "starting"
            and "has not reached Stratum" in status["problem"]
        )
        listener.apply(agents())
        assert (await once(config, tmp_path))["state"] == "ok"

    linked(tmp_path, monkeypatch, before, state=state)
    saved = json.loads((state / dhcp_role.AGENTS_FILE).read_text())
    assert saved["agents"] == {"a1": hashed()} and "s3cret" not in json.dumps(saved)

    async def after(listener, config):
        # The connector started again and Stratum is out of reach: the agent still
        # reports, and what it sent waits for the hub.
        assert listener.digest == "d1"
        status = await once(config, tmp_path)
        assert status["ok"] and len(listener.reports) >= 1
        # A removed agent is told so, not that it should wait.
        gone = await once(dict(config, secret="old"), tmp_path)
        assert gone["state"] == "rejected" and not gone["ok"]

    linked(tmp_path, monkeypatch, after, state=state)
    # A damaged file is only a connector that has to ask Stratum again.
    (state / dhcp_role.AGENTS_FILE).write_text("{broken")
    assert not dhcp_role.Listener(None, state=state).known


def test_an_agent_outside_the_site_networks_is_told_why(tmp_path, monkeypatch):
    async def scenario(listener, config):
        listener.apply(agents())
        # Another address of this computer than the one the agent connects to.
        monkeypatch.setattr(
            socket,
            "create_connection",
            lambda address, timeout=None, real=socket.create_connection: real(
                address, timeout, ("127.0.0.2", 0)
            ),
        )
        status = await once(config, tmp_path)
        assert status["state"] == "refused" and "127.0.0.2" in status["problem"]
        assert "management networks" in status["problem"]
        assert listener.counts["refused"] >= 1 and not listener.reports

    linked(tmp_path, monkeypatch, scenario, accept=lambda address: False)


def test_garbage_on_the_port_is_a_sentence_not_a_crash(tmp_path, monkeypatch):
    context, pin = certificate(tmp_path)

    async def scenario():
        async def answer(reader, writer):
            await reader.readline()
            writer.write(answer.text)
            await writer.drain()
            writer.close()

        server = await asyncio.start_server(answer, "127.0.0.1", 0, ssl=context)
        monkeypatch.setattr(dhcp_role, "PORT", server.sockets[0].getsockname()[1])
        config = dict(CONFIG, fingerprint=pin)
        found = []
        for text in (b"HTTP/1.1 400 Bad Request\r\n\r\n", b"[1,2,3]\n", b"", b'"ok"\n'):
            answer.text = text
            found.append(await once(config, tmp_path))
        server.close()
        # Nobody listens any more, and a certificate that is not the pinned one.
        found.append(await once(config, tmp_path))
        return found

    found = asyncio.run(scenario())
    assert [s["ok"] for s in found] == [False] * 5
    assert "could not be read" in found[0]["problem"]
    assert "closed the connection" in found[2]["problem"]
    assert "Could not reach the site connector" in found[4]["problem"]
    assert {s["state"] for s in found} == {"unreachable"}


def test_a_changed_certificate_is_named(tmp_path, monkeypatch):
    async def scenario(listener, config):
        listener.apply(agents())
        status = await once(dict(config, fingerprint="0" * 64), tmp_path)
        assert status["state"] == "certificate" and not status["ok"]
        # Each pin of a site with two connectors is accepted.
        both = dict(config, fingerprints=["0" * 64, config["fingerprint"]])
        assert (await once(both, tmp_path))["ok"]

    linked(tmp_path, monkeypatch, scenario)


def test_a_link_that_breaks_sends_everything_again(tmp_path, monkeypatch):
    async def scenario(listener, config):
        listener.apply(agents())
        server = Server()
        agent = dhcp_role.Collector(
            tmp_path / "agent", run=server, classes=lambda *_: {}
        )
        real = dhcp_role.Link.send
        sent = []

        def flaky(self, message):
            sent.append(message["t"])
            if sent.count("report") == 2:
                self.sock.close()  # the cable, in the middle of the reports
                raise dhcp_role.AgentError("The connection was lost while sending.")
            return real(self, message)

        monkeypatch.setattr(dhcp_role.Link, "send", flaky)
        broken = await asyncio.to_thread(dhcp_role.run_once, config, agent)
        assert not broken["ok"] and broken["state"] == "unreachable"
        monkeypatch.setattr(dhcp_role.Link, "send", real)
        again = await asyncio.to_thread(dhcp_role.run_once, config, agent)
        assert again["ok"] and again["leases"] == 2 and again["names"] == 2

    linked(tmp_path, monkeypatch, scenario)


def test_the_agent_asks_the_connector_before_it_reads_the_server(tmp_path, monkeypatch):
    monkeypatch.setattr(dhcp_role.Link, "__init__", quick(dhcp_role.Link.__init__))
    server = Server()
    agent = dhcp_role.Collector(tmp_path, run=server, classes=lambda *_: {})
    status = dhcp_role.run_once(dict(CONFIG, addresses=["127.0.0.1"]), agent, None)
    assert not status["ok"] and server.calls == []
    # A pairing file from another version, or a damaged one, is "not paired".
    for text in ("{", "[]", '{"secret": 5}', '{"secret": "czNjcmV0", "id": "a1"}'):
        (tmp_path / "dhcp-agent.json").write_text(text)
        assert dhcp_role.load_config(tmp_path) is None


def test_the_agent_follows_where_stratum_says_the_connectors_are(tmp_path):
    config = dict(CONFIG, addresses=["192.0.2.30", "127.0.0.1"], fingerprint=PIN)
    dhcp_role.save_config(tmp_path, config)
    told = {
        "a": ["192.0.2.31", "192.0.2.40", "127.0.0.9", "nonsense"],
        "p": ["cd" * 32, "x"],
    }
    assert dhcp_role.follow(config, {"connectors": told}, "192.0.2.30", tmp_path)
    # The address in use first, then the others; loopback kept; pins added to.
    assert config["addresses"] == [
        "192.0.2.30",
        "192.0.2.31",
        "192.0.2.40",
        "127.0.0.1",
    ]
    assert dhcp_role.pins(config) == [PIN, "cd" * 32]
    assert dhcp_role.load_config(tmp_path)["addresses"] == config["addresses"]
    assert not dhcp_role.follow(config, {"connectors": told}, "192.0.2.30", tmp_path)
    for nothing in (None, {}, {"a": []}, {"a": "192.0.2.9"}, {"a": [None]}, "x"):
        assert not dhcp_role.follow(config, {"connectors": nothing}, "192.0.2.30", None)
    # An address that left the site is dropped once another one works.
    assert dhcp_role.follow(
        config, {"connectors": {"a": ["192.0.2.40"]}}, "192.0.2.40", None
    )
    assert config["addresses"] == ["192.0.2.40", "127.0.0.1"]


def test_setup_codes_carry_every_connector_certificate():
    one = dhcp_role.read_setup_code(
        dhcp_role.setup_code("c", ["192.0.2.30"], PIN, SITE, None, [PIN])
    )
    assert one["f"] == PIN and "p" not in one
    two = dhcp_role.read_setup_code(
        dhcp_role.setup_code("c", ["192.0.2.30"], None, SITE, None, ["cd" * 32, PIN])
    )
    assert two["f"] is None and two["p"] == [PIN, "cd" * 32]


# ------------------------------------------------------------------ the connector's queue


def test_only_what_the_hub_took_leaves_the_queue():
    listener = dhcp_role.Listener(None)
    for i in range(dhcp_role.QUEUE):
        listener.reports.append({"id": "a1", "n": i})
    sent = listener.outgoing()
    assert (
        len(sent["reports"])
        == dhcp_role.REPORTS_PER_EXCHANGE
        == ci.REPORTS_PER_EXCHANGE
    )
    # While the exchange runs the queue overflows and drops its oldest reports.
    for i in range(50):
        listener.reports.popleft()
        listener.reports.append({"id": "a1", "n": 1000 + i})
    listener.delivered(sent)
    left = [r["n"] for r in listener.reports]
    assert left == [*range(200, 400), *range(1000, 1050)]
    # A lost exchange delivers nothing: the same reports go again.
    assert listener.outgoing()["reports"][0]["n"] == 200


def test_a_pairing_goes_again_when_its_exchange_was_lost():
    async def scenario():
        listener = dhcp_role.Listener(None)
        waiting = asyncio.create_task(listener.pair({"code": "AB12"}, "192.0.2.9"))
        await asyncio.sleep(0)
        first = listener.outgoing()
        assert len(first["pair"]) == 1
        # The exchange failed: delivered() is never called.
        second = listener.outgoing()
        assert second["pair"] == first["pair"]
        listener.delivered(second)
        assert "pair" not in listener.outgoing()
        listener.apply(
            {
                "paired": [
                    {"nonce": first["pair"][0]["nonce"], "id": "a1", "secret": "s"}
                ]
            }
        )
        assert (await waiting)["t"] == "paired"
        # No more pairings at once than the connector can hold for the hub.
        listener.pairs = {str(i): {} for i in range(dhcp_role.PAIRINGS)}
        assert (await listener.pair({"code": "AB12"}, "192.0.2.9"))["code"] == "busy"

    asyncio.run(scenario())


def test_the_connector_keeps_trying_for_its_agent_port(tmp_path, monkeypatch):
    import connector

    holder = socket.socket()
    holder.bind(("0.0.0.0", 0))
    holder.listen()
    port = holder.getsockname()[1]
    monkeypatch.setenv("CONNECTOR_AGENT_PORT", str(port))
    monkeypatch.setenv("CONNECTOR_STATE", str(tmp_path / "intake"))
    monkeypatch.setitem(connector.STATE, "path", tmp_path)

    async def scenario():
        real = connector.agent_port
        monkeypatch.setattr(
            connector, "agent_port", lambda listener, port: real(listener, port, 0.05)
        )
        listener = await connector.agent_listener(None, None)
        # Another program holds the port: no agent link yet, but the connector runs.
        assert listener is not None and listener.server is None
        assert not listener.status()["listening"]
        holder.close()
        for _ in range(100):
            if listener.server is not None:
                break
            await asyncio.sleep(0.05)
        assert listener.port == port and listener.status()["listening"]
        listener.close()

    asyncio.run(scenario())


# ------------------------------------------------------------------ the hub


def test_stratum_tells_agents_where_the_connectors_are(client, monkeypatch, tmp_path):
    site = Site(client, monkeypatch, tmp_path)
    pin = dhcp_role.fingerprint(ssl.PEM_cert_to_DER_cert(site.pem))
    added = client.post("/dhcp-servers", json={"site": SITE, "name": "dc01"}).json()
    pair = {"nonce": "n1", "code": added["code"], "host": "DC01", "agent": "2.2.0"}
    answer = site.exchange({"dhcp": {"pair": [pair]}})["dhcp"]["agents"]
    assert answer["link"] == {"a": ["192.0.2.30"], "p": [pin], "q": [added["id"]]}
    assert "dhcp" not in site.exchange({"dhcp": {"digest": answer["digest"]}})
    # The connector gets another address: the list goes out again, with it.
    message = dict(EMPTY, lan="192.0.2.77", dhcp={"digest": answer["digest"]})
    site_exchange(site.session, message)
    moved = site_exchange(site.session, message)["dhcp"]["agents"]
    assert moved["link"]["a"] == ["192.0.2.77"] and moved["digest"] != answer["digest"]


def test_alert_for_an_agent_that_stops_or_cannot_read(client, monkeypatch, tmp_path):
    import alerts

    site = Site(client, monkeypatch, tmp_path)
    added = client.post("/dhcp-servers", json={"site": SITE, "name": "dc01"}).json()
    pair = {"nonce": "n1", "code": added["code"], "host": "DC01", "agent": "2.2.0"}
    site.exchange({"dhcp": {"pair": [pair]}})
    assert client.post(
        "/alerts", json={"site": SITE, "kind": "agent", "channels": ["email"]}
    ).is_success

    def messages():
        with db.engine.begin() as c:
            db.run(c, "UPDATE alert_rules SET due=0")
        alerts.evaluate()
        return [
            e["message"]
            for e in client.get("/alerts").json()["events"]
            if e["kind"] == "agent"
        ]

    def report(problem=None):
        head = {"id": added["id"], "agent": "2.2.0", "scopes": [], "problem": problem}
        site.exchange({"dhcp": {"reports": [head]}})

    report()
    assert messages() == []  # just paired and reporting
    report("The DHCP Server service is not running on this computer.")
    said = messages()
    assert said == [
        "DHCP/DNS agent dc01 · The DHCP Server service is not running on this computer."
    ]

    def new():
        # Events of one second have no order among themselves.
        found = [m for m in messages() if m not in said]
        said.extend(found)
        return found

    report()
    assert new() == ["DHCP/DNS agent dc01 · reads its server again"]
    with db.engine.begin() as c:
        db.run(c, "UPDATE dhcp_servers SET last_seen=last_seen-3000,paired=paired-3000")
    assert "has not reported for 50 minutes" in new()[0]
    assert client.get("/dhcp-servers").json()["servers"][0]["state"] == "quiet"
    report()
    assert new() == ["DHCP/DNS agent dc01 · reporting again"]
    assert new() == [] and len(said) == 4  # and nothing is said twice


# ------------------------------------------------------------------ the Windows service


def test_the_tray_has_words_for_every_agent_state(host):  # noqa: F811
    import site_status

    for word in (
        *host.service.AGENT_STATES.values(),
        "agent-retrying",
        "agent-unpaired",
    ):
        assert word in site_status.STATES
    assert set(host.service.AGENT_EVENTS) <= set(site_status.STATES)
    state = host.service.agent_state
    assert state({"ok": True, "state": "ok"}) == "agent"
    assert state({"ok": True, "state": "problem"}) == "agent-problem"
    assert state({"ok": False, "state": "rejected"}) == "agent-rejected"
    assert state({"ok": False, "state": "refused"}) == "agent-refused"
    assert state({"ok": False, "state": "certificate"}) == "agent-certificate"
    # A release older or newer than the app: still one of the words.
    assert state({"ok": True}) == "agent" and state({"ok": False}) == "agent-waiting"
    assert state({"ok": False, "state": "something new"}) == "agent-waiting"
    assert host.service.AgentService.failed == "agent-retrying"
    assert host.service.SiteService.failed == "retrying"


def test_the_agent_service_says_what_changed(host, monkeypatch):  # noqa: F811
    import connector_runtime

    connector(host)
    host.service.save_agent(host.agent, "code", pairing(), host.site)
    stop = threading.Event()
    answers = [
        {"ok": True, "state": "ok", "at": 1},
        {"ok": True, "state": "ok", "at": 2},
        {
            "ok": False,
            "state": "unreachable",
            "problem": "Could not reach 192.0.2.30",
            "at": 3,
        },
        {
            "ok": False,
            "state": "unreachable",
            "problem": "Could not reach 192.0.2.30",
            "at": 4,
        },
        {"ok": False, "state": "rejected", "problem": "Stratum does not know", "at": 5},
        {"ok": True, "state": "problem", "problem": "The DHCP Server service", "at": 6},
        {"ok": True, "state": "ok", "at": 7},
    ]
    collectors = []

    def run_once(config, collector, release, install):
        collectors.append(collector)
        answer = answers.pop(0)
        if not answers:
            stop.set()
        return answer

    words = []
    monkeypatch.setattr(dhcp_role, "run_once", run_once)
    monkeypatch.setattr(host.service, "state", lambda root, word: words.append(word))
    monkeypatch.setitem(sys.modules, "dhcp_role", dhcp_role)
    monkeypatch.setattr(
        connector_runtime.Runtime, "activate", lambda self, version: None
    )
    log = host.service.servicemanager
    host.service.agent_work(host.agent, stop, every=0.01)
    assert words == [
        "agent",
        "agent",
        "agent-waiting",
        "agent-waiting",
        "agent-rejected",
        "agent-problem",
        "agent",
    ]
    # One line in the Application log per change, in fixed words: no address.
    warned = [call.args[0] for call in log.LogWarningMsg.call_args_list]
    assert len(warned) == 3 and not any("192.0.2" in text for text in warned)
    assert "cannot reach the site connector" in warned[0]
    assert log.LogInfoMsg.call_count == 1
    # Stopping the service reaches a read of the server.
    assert collectors[0].stop is stop
    assert json.loads((host.agent / "dhcp-agent-status.json").read_text())["at"] == 7
    assert not (host.agent / "dhcp-agent-status.json.tmp").exists()


def test_an_installed_agent_updates_itself_through_its_connector(
    client,
    host,  # noqa: F811
    monkeypatch,
    tmp_path,
    modules,  # noqa: F811
):
    """What happens to agents in the field after the server is upgraded: the
    connector hands the agent Stratum's signed release, the agent checks the
    signature, runs the new code and reports with it. Nobody touches the server."""
    import base64
    import hashlib
    import zlib

    import connector_release
    import connector_runtime
    from test_connector_updates import resign

    site = Site(client, monkeypatch, tmp_path)
    added = client.post("/dhcp-servers", json={"site": SITE, "name": "dc01"}).json()
    setup = dhcp_role.read_setup_code(added["setup"])
    connector(host)
    seen, back = [], []

    async def scenario():
        listener = dhcp_role.Listener(site.context)
        await listener.start("127.0.0.1", 0)
        monkeypatch.setattr(dhcp_role, "PORT", listener.port)
        # The service loads the agent's code afresh, with the real port: send
        # whatever goes there to this test's connector.
        monkeypatch.setattr(
            socket,
            "create_connection",
            lambda address, timeout=None, real=socket.create_connection: real(
                (address[0], listener.port), timeout
            ),
        )
        # A newer agent than the installed one, signed by this Stratum server.
        offer = connector_release.current(2)
        files = dict(offer["files"])
        source = zlib.decompress(base64.b64decode(files["dhcp_role.py"]))
        newer = source + b'\nVERSION = "9.9.9"\n'
        files["dhcp_role.py"] = base64.b64encode(zlib.compress(newer)).decode()
        hashes = dict(offer["manifest"]["files"])
        hashes["dhcp_role.py"] = hashlib.sha256(newer).hexdigest()
        manifest = dict(
            offer["manifest"], files=hashes, version=connector_runtime.digest(hashes)
        )
        bundle = resign(dict(offer, files=files), manifest)
        listener.release = lambda: (manifest["version"], bundle)
        code = dhcp_role.setup_code(
            added["code"], ["127.0.0.1"], setup["f"], SITE, setup.get("k")
        )
        stop = threading.Event()
        done = asyncio.Event()

        async def relay():
            while not done.is_set():
                site.exchange(listener=listener)
                await asyncio.sleep(0.05)

        loop = asyncio.create_task(relay())
        try:
            await asyncio.to_thread(
                host.service.save_agent, host.agent, code, None, host.site
            )
            worker = asyncio.create_task(
                asyncio.to_thread(host.service.agent_work, host.agent, stop, 0.05)
            )
            for _ in range(400):
                row = client.get("/dhcp-servers").json()["servers"][0]
                seen.append(row["agent"])
                if row["agent"] == "9.9.9":
                    break
                await asyncio.sleep(0.05)
            # Stratum goes back to the release it had: the agent follows, because
            # an update is "another release", never "a larger number".
            listener.release = lambda: (offer["manifest"]["version"], offer)
            for _ in range(400):
                row = client.get("/dhcp-servers").json()["servers"][0]
                back.append((row["agent"], row["update"], row["version"]))
                if row["agent"] == dhcp_role.VERSION and row["update"] == "current":
                    break
                await asyncio.sleep(0.05)
            stop.set()
            await worker
        finally:
            stop.set()
            done.set()
            await loop
            listener.close()
        return manifest["version"]

    version = asyncio.run(scenario())
    # It reported with the installed code first, then with the release.
    assert seen[-1] == "9.9.9" and dhcp_role.VERSION in seen
    # After the way back it runs Stratum's own release again, and the list names
    # it by the Stratum version, as up to date.
    assert back[-1] == (dhcp_role.VERSION, "current", connector_release.label())
    assert ("9.9.9", "updating", None) in back
    updates = host.agent / "updates"
    current = json.loads((updates / "current.json").read_text())
    assert current == {"version": connector_release.version(2), "previous": version}
    assert not (updates / "trial.json").exists()
    # The pairing and the connector's own files were not touched.
    assert dhcp_role.load_config(host.agent)["id"] == added["id"]


def test_agents_are_named_by_the_stratum_version_they_run(
    client, monkeypatch, tmp_path
):
    import connector_release

    site = Site(client, monkeypatch, tmp_path)
    added = client.post("/dhcp-servers", json={"site": SITE, "name": "dc01"}).json()
    pair = {"nonce": "n1", "code": added["code"], "host": "DC01", "agent": "2.1.0"}
    site.exchange({"dhcp": {"pair": [pair]}})

    def row(release):
        seen = {added["id"]: {"agent": "2.1.0", "release": release, "at": 1}}
        site.exchange({"dhcp": {"agents_seen": seen}})
        answer = client.get("/dhcp-servers").json()
        assert answer["release"] == connector_release.label()
        return answer["servers"][0]

    # Nothing known yet about an agent whose connector runs older code.
    assert client.get("/dhcp-servers").json()["servers"][0]["update"] is None
    # The installer's own code, then an older release: both are on their way.
    assert row("installed")["update"] == "updating"
    assert row("ab" * 32)["update"] == "updating" and row("ab" * 32)["version"] is None
    # The release this Stratum offers: the same name the server and connectors carry.
    current = row(connector_release.version(2))
    assert current["update"] == "current"
    assert current["version"] == connector_release.label()
    # Anything else a connector sends is not kept.
    assert row("<script>")["update"] == "current"


def test_a_connector_on_its_installed_code_gets_the_release_for_its_agents(
    client, monkeypatch, tmp_path
):
    """A Docker connector whose image is current has no release folder. Its agents
    still have to update, so the hub gives it the signed release to hand on."""
    import connector_release

    site = Site(client, monkeypatch, tmp_path)
    added = client.post("/dhcp-servers", json={"site": SITE, "name": "dc01"}).json()
    listener = dhcp_role.Listener(None, release=lambda: None)
    # No agents yet: nothing is asked for.
    assert "release" not in listener.outgoing()
    pair = {"nonce": "n1", "code": added["code"], "host": "DC01", "agent": "2.1.0"}
    listener.apply(site.exchange({"dhcp": {"pair": [pair]}})["dhcp"])
    assert listener.outgoing()["release"] is None
    site.exchange(listener=listener)
    version, bundle = listener.offer()
    assert version == connector_release.version(2) == bundle["manifest"]["version"]
    assert set(bundle) >= {"manifest", "signature", "key", "files"}
    # Asked once: the next exchange names what it holds and gets nothing more.
    sent = listener.outgoing()
    assert sent["release"] == version
    assert "release" not in (
        site_exchange(site.session, dict(EMPTY, dhcp=sent)).get("dhcp") or {}
    )
    # A connector with a release of its own hands that one on.
    listener.release = lambda: ("cd" * 32, {"manifest": {}})
    assert listener.offer()[0] == "cd" * 32
