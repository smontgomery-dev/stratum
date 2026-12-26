"""The connection test that names the step that fails, against a small SNMP agent."""

import asyncio
import json
import shutil
import subprocess
from pathlib import Path

import httpx
import pytest

import drivers
import remote_results
import site_relay
from test_app import login
from test_connectors import SITE
from test_fortinet import GATE, TOKEN, RestGate
from test_site_relay import Lab, until
from test_snmp_query import CREDS, credentials, serve

OPEN = drivers.Query.open
ROOT = Path(__file__).resolve().parent
SECRET = f"{CREDS['auth_password']}\n{CREDS['priv_password']}"


async def no_ports(self, address, api_port):
    return []


def check(
    monkeypatch, platform="fortigate", secret=SECRET, user="stratum", gate=None, **how
):
    """One whole test against the agent, or against a closed or silent port."""
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    monkeypatch.setattr(drivers.SnmpSteps, "reach", no_ports)
    real = OPEN
    closed, silent = how.pop("closed", False), how.pop("silent", False)
    change, ignored = how.pop("change", {}), how.pop("ignored", False)

    async def main():
        how.setdefault("credentials", credentials())
        transport, agent, port = await serve(**how)
        agent.data.update(change)
        if change.get("empty"):
            agent.data.clear()
        if closed:
            transport.close()
            await asyncio.sleep(0)
        if ignored:
            # A FortiGate reports its engine to anyone, and says nothing more to a
            # user it does not know.
            answer = agent.datagram_received

            def discovery_only(data, addr):
                if b"stratum" not in data:
                    answer(data, addr)

            agent.datagram_received = discovery_only
        if silent:
            agent.datagram_received = lambda data, addr: None

        async def opener(address, _port, **login):
            assert address == GATE
            return await real("127.0.0.1", port, **login)

        monkeypatch.setattr(drivers.Query, "open", opener)
        try:
            monitor = drivers.ConnectionMonitor(
                platform, gate and httpx.MockTransport(gate)
            )
            return await monitor.collect(GATE, user, secret)
        finally:
            transport.close()

    result = json.loads(json.dumps(asyncio.run(main())))
    # What a site connector sends has to pass the hub's own check.
    return remote_results.Check.model_validate(result).model_dump(exclude_unset=True)


def states(result):
    return {s["step"]: s["state"] for s in result["steps"]}


def detail(result, step):
    return next(s["detail"] for s in result["steps"] if s["step"] == step)


def test_every_step_works(monkeypatch):
    found = check(monkeypatch, secret=f"{SECRET}\n{TOKEN}", gate=RestGate())
    assert found["status"] == "online" and "reason" not in found
    assert found["hostname"] == "edge-fw" and found["model"] == "FGT_60F"
    assert states(found) == dict.fromkeys(
        ("reach", "snmp", "signin", "api", "token", "members"), "ok"
    )
    assert "FortiAP" in detail(found, "members")
    assert TOKEN not in json.dumps(found) and SECRET[:17] not in json.dumps(found)


def test_silent_snmp_does_not_hide_a_token_that_works(monkeypatch):
    found = check(
        monkeypatch, secret=f"{SECRET}\n{TOKEN}", gate=RestGate(), silent=True
    )
    assert found["status"] == "partial"
    assert states(found) == {
        "reach": "warn",
        "snmp": "fail",
        "signin": "skip",
        "api": "ok",
        "token": "ok",
        "members": "ok",
    }
    assert "trusted hosts" in detail(found, "snmp")
    assert found["reason"] == detail(found, "snmp")


@pytest.mark.parametrize(
    "how,snmp,signin,words",
    [
        ({"closed": True}, "fail", "skip", "SNMP port closed"),
        (
            {"secret": "not-the-password\nprivacy-password"},
            "ok",
            "fail",
            "authentication",
        ),
        ({"secret": "authentication-pw\nnot-the-password"}, "ok", "fail", "AES-128"),
        ({"ignored": True}, "ok", "fail", "ignores this sign-in"),
        ({"user": "someone"}, "ok", "fail", "Unknown SNMPv3 user"),
        ({"change": {"empty": True}}, "ok", "fail", "read nothing"),
        ({"user": "stratum;auth=none"}, "skip", "fail", "not complete"),
        (
            {"user": "v2c", "secret": "wrong", "community": "right"},
            "fail",
            "skip",
            "community",
        ),
        ({"platform": "sonicwall"}, "ok", "warn", "platform chosen"),
    ],
)
def test_the_step_that_fails_is_named(monkeypatch, how, snmp, signin, words):
    found = check(monkeypatch, **how)
    got = states(found)
    assert (got["snmp"], got["signin"]) == (snmp, signin)
    assert words in " ".join(s["detail"] for s in found["steps"])
    assert found["status"] == ("online" if signin == "warn" else "error")


def test_a_refused_token_and_an_untrusted_certificate(monkeypatch):
    wrong = check(
        monkeypatch, secret=f"{SECRET}\nwrong", gate=lambda _: httpx.Response(401)
    )
    assert states(wrong)["api"] == "ok" and states(wrong)["token"] == "fail"
    assert "trusted hosts" in detail(wrong, "token")
    assert wrong["status"] == "partial"  # SNMP works.

    async def problem(*_):
        return {"state": "untrusted", "fingerprint": "ab" * 32}

    def refuse(request):
        raise httpx.ConnectError("certificate")

    monkeypatch.setattr(drivers, "api_problem", problem)
    found = check(monkeypatch, secret=f"{SECRET}\n{TOKEN}", gate=refuse)
    assert states(found)["api"] == "fail" and states(found)["token"] == "skip"
    assert found["fingerprint"] == "ab" * 32


def test_a_token_without_wifi_rights(monkeypatch):
    gate = RestGate()
    gate.closed = {"monitor/wifi/managed_ap"}
    found = check(monkeypatch, secret=f"{SECRET}\n{TOKEN}", gate=gate)
    assert states(found)["token"] == "ok" and states(found)["members"] == "warn"
    assert "WiFi & Switch" in detail(found, "members")


def test_which_ports_answer(monkeypatch):
    async def main():
        server = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        steps = drivers.SnmpSteps("asa")
        steps.PORTS = ()
        try:
            opened = await steps.reach("127.0.0.1", port)
        finally:
            server.close()
        refused = await steps.reach("127.0.0.1", port)
        return port, opened, refused

    port, opened, refused = asyncio.run(main())
    assert opened == [port] and refused == [port]  # A refusal is an answer.
    steps = drivers.SnmpSteps("asa")
    assert steps.path("192.0.2.9", None, False)["state"] == "fail"
    assert steps.path("192.0.2.9", [], False)["state"] == "warn"
    assert steps.path("192.0.2.9", None, True)["state"] == "ok"


def test_what_was_read_stays_when_the_device_stops_answering(monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")

    async def main():
        transport, agent, port = await serve(credentials=credentials())
        real, answer = drivers.Query.open, agent.datagram_received

        def limited(data, addr):
            if len(agent.seen) < 3:
                answer(data, addr)

        agent.datagram_received = limited

        async def opener(address, _port, **login):
            session = await real("127.0.0.1", port, **login)
            session.timeout = 0.05
            return session

        try:
            driver = drivers.SnmpFirewall(opener)
            return await drivers.observe(
                "fortigate", GATE, ["stratum", SECRET], False, driver
            )
        finally:
            transport.close()

    result = asyncio.run(main())
    assert result["status"] == "partial" and result["hostname"] == "edge-fw"
    assert "stopped answering" in result["reason"] and result["ports"] is None


def test_an_enrolled_firewall_through_a_real_connector(client, monkeypatch, tmp_path):
    """The server signs in, and every packet goes through the connector of the site."""
    import connection_checks
    import db

    lab = Lab(client, monkeypatch, tmp_path)
    made = client.post(
        "/devices",
        json={
            "name": "edge",
            "address": "192.0.2.30",
            "site": SITE,
            "platform": "fortigate",
            "username": "stratum",
            "password": SECRET,
        },
    )
    assert made.is_success, made.text
    path = f"/devices/{made.json()['id']}/check"
    # Nobody has connected yet: the first step already says so.
    monkeypatch.setattr(connection_checks, "WAIT_FOR_WORKER", 0)
    waiting = client.post(path, json={})
    assert waiting.status_code == 504 and "no Stratum Sensor paired" in waiting.text
    monkeypatch.setattr(connection_checks, "WAIT_FOR_WORKER", 7)

    def related():
        return any(site.wire for site in site_relay.SITES.values())

    async def exercise():
        transport, agent, port = await serve(credentials=credentials())
        lab.ports[161] = port
        try:
            async with lab.running():
                await until(related)
                good = await asyncio.to_thread(client.post, path, json={})
                agent.datagram_received = lambda data, addr: None
                silent = await asyncio.to_thread(client.post, path, json={})
                transport.close()
                closed = await asyncio.to_thread(client.post, path, json={})
        finally:
            transport.close()
        return good, silent, closed

    good, silent, closed = asyncio.run(exercise())
    assert good.is_success, good.text
    good, silent, closed = good.json(), silent.json(), closed.json()
    assert good["status"] == "online" and states(good)["signin"] == "ok", good
    assert good["polled_from"]["connector"] == "branch-1"
    assert states(silent)["snmp"] == "fail" and states(silent)["signin"] == "skip"
    assert "22, 80, 443" in detail(silent, "reach")
    assert "closed" in detail(closed, "snmp")
    said = lab.said()
    for secret in SECRET.split("\n"):
        assert secret.encode() not in said
    # The connector is gone, and the test names it.
    with db.engine.begin() as c:
        db.run(c, "UPDATE site_connectors SET last_seen=1")
    monkeypatch.setattr(connection_checks, "WAIT_FOR_WORKER", 0)
    gone = client.post(path, json={})
    assert gone.status_code == 504 and "branch-1 is offline" in gone.text
    assert client.post("/devices/nothing/check", json={}).status_code == 404
    login(client, "viewer")
    assert client.post(path, json={}).status_code == 403


def test_the_steps_on_the_page():
    node = shutil.which("node")
    if not node:
        pytest.skip("Node is not installed")
    page = (ROOT / "app.js").read_text(encoding="utf-8")
    code = page[page.index("const testStepNames") : page.index("// Test an enrolled")]
    result = {
        "polled_from": {"connector": "<b>c</b>", "address": "192.0.2.5"},
        "steps": [{"step": "snmp", "state": "fail", "detail": "<i>No answer"}],
    }
    script = (
        "const icon=n=>`[${n}]`,escapeText=s=>String(s).replaceAll('<','&lt;');"
        + code
        + f"console.log(testSteps({json.dumps(result)}))"
    )
    html = subprocess.run(
        [node, "-e", script], capture_output=True, text=True, check=True
    ).stdout
    assert "&lt;b>c" in html and "&lt;i>No answer" in html and "[close]" in html
