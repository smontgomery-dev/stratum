"""A FortiGate that Stratum sets up when it is added (fortigate_setup.py).

The FortiGate is a simulation built from Fortinet's documentation of its API. Nothing here
was captured from a device."""

import asyncio
import json
from urllib.parse import unquote

import httpx
import pytest

import drivers
import fortigate_setup as setup
import snmp_trap as snmp
from test_app import login
from test_approvals import people, require
from test_connectors import SITE
from test_fortinet import GATE, TOKEN
from test_receiver_ports import paired, report
from test_site_relay import Lab, until
from test_snmp_query import serve

OPEN = drivers.Query.open
RELAY = {"address": "192.0.2.5", "port": 514}
ACCOUNT = ("stratum", "authentication-one\nprivacy-password-2\n" + TOKEN)


class Fresh:
    """The parts of the FortiOS configuration that the setup reads and writes."""

    def __init__(self, address=GATE):
        self.users, self.agent = {}, {"status": "disable"}
        self.links = {
            "wan1": {
                "ip": "198.51.100.2 255.255.255.0",
                "allowaccess": "ping",
                "role": "wan",
            },
            "lan/1": {
                "ip": f"{address} 255.255.255.0",
                "allowaccess": "ping https",
                "role": "lan",
            },
        }
        self.logs = {s: {"status": "disable", "server": "", "port": 514} for s in setup.SLOTS}  # fmt: skip
        self.sent, self.closed, self.refused, self.ignored = [], set(), set(), set()
        self.code = 200
        self.on_user = lambda body: None

    def state(self):
        return json.loads(json.dumps([self.users, self.agent, self.links, self.logs]))

    def read(self, path):
        if path == "cmdb/system.snmp/user":
            hidden = ("auth-pwd", "priv-pwd")
            return [{k: "ENC XXXX" if k in hidden else v for k, v in u.items()} for u in self.users.values()]  # fmt: skip
        if path == "cmdb/system.snmp/sysinfo":
            return self.agent
        if path == "cmdb/system/interface":
            return [{"name": n, "vdom": "root", **v} for n, v in self.links.items()]
        if path == "monitor/user/banned":
            return []
        if path == "monitor/system/status":
            return {"model_name": "FortiGate", "model_number": "60F", "hostname": "edge-fw"}  # fmt: skip
        slot = path.removeprefix("cmdb/").removesuffix("/setting")
        return self.logs.get(slot)

    def write(self, method, path, body):
        if path.startswith("cmdb/system.snmp/user"):
            name = path.removeprefix("cmdb/system.snmp/user").strip("/")
            if method == "DELETE":
                return self.users.pop(name)
            if method == "POST":
                self.users[body["name"]] = body
            else:
                self.users[name].update(body)
            return self.on_user(body)
        if path == "cmdb/system.snmp/sysinfo":
            return self.agent.update(body)
        if path.startswith("cmdb/system/interface/"):
            return self.links[path.removeprefix("cmdb/system/interface/")].update(body)
        return self.logs[path.split("/")[1]].update(body)

    def __call__(self, request):
        path = unquote(request.url.path).removeprefix("/api/v2/")
        if self.code != 200:
            return httpx.Response(self.code)
        assert request.headers["authorization"] == "Bearer " + TOKEN
        if request.method != "GET":
            body = json.loads(request.content or b"null")
            self.sent.append((request.method, path, body))
            if any(path.startswith(p) for p in self.refused):
                return httpx.Response(403)
            if not any(path.startswith(p) for p in self.ignored):
                self.write(request.method, path, body)
            return httpx.Response(200, json={"status": "success"})
        found = self.read(path)
        if path in self.closed:
            return httpx.Response(403)
        if found is None:
            return httpx.Response(404)
        reply = {"results": found, "vdom": "root", "status": "success", "serial": "FGT60FTK00000000", "version": "v7.4.4"}  # fmt: skip
        every = request.url.params.get("vdom") == "*"
        return httpx.Response(200, json=[reply] if every else reply)


def go(monkeypatch, gate, op="read", snmp_works=True, account=ACCOUNT, **task):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    monkeypatch.setattr(setup, "WAITS", (0, 0))

    async def main():
        transport, agent, port = await serve(credentials=None)
        if not snmp_works:
            agent.datagram_received = lambda *_: None
        else:
            gate.on_user = lambda b: setattr(agent, "credentials", signs_in(b))

        async def opener(address, _port, **sign_in):
            q = await OPEN("127.0.0.1", port, **sign_in)
            q.timeout = 0.05 if not snmp_works else q.timeout
            return q

        job = {"op": op, "syslog": RELAY, "approve": "", "partial": False, **task}
        try:
            return await setup.run(GATE, account, job, httpx.MockTransport(gate), opener)  # fmt: skip
        finally:
            transport.close()

    return json.loads(json.dumps(asyncio.run(main())))


def signs_in(body):
    """What the SNMP agent accepts from now on."""
    return snmp.Credentials.load(
        {
            "username": body.get("name", "stratum"),
            "auth": body["auth-proto"],
            "auth_password": body["auth-pwd"],
            "priv": body["priv-proto"],
            "priv_password": body["priv-pwd"],
        }
    )


def states(found):
    return {x["part"]: x["state"] for x in found["setup"]}


def detail(found, part):
    return next(x["detail"] for x in found["setup"] if x["part"] == part)


def test_the_review_writes_nothing_and_the_setup_does_what_it_said(monkeypatch):
    gate = Fresh()
    found = go(monkeypatch, gate)
    assert found["status"] == "online" and found["hostname"] == "edge-fw"
    assert states(found) == {
        "user": "change",
        "agent": "change",
        "access": "change",
        "syslog": "change",
        "quarantine": "ready",
    }
    assert "lan/1" in detail(found, "access") and "WAN" not in detail(found, "access")
    assert not gate.sent
    done = go(monkeypatch, gate, "apply", approve=setup.digest(found["setup"]))
    assert done["status"] == "online", done
    assert set(states(done).values()) == {"done", "ready"}
    assert states(done)["snmp"] == "done"
    assert gate.users["stratum"]["security-level"] == "auth-priv"
    assert gate.agent == {"status": "enable"}
    assert gate.links["lan/1"]["allowaccess"] == "ping https snmp"
    assert gate.links["wan1"]["allowaccess"] == "ping"
    log = gate.logs["log.syslogd"]
    assert (log["status"], log["server"], log["port"]) == ("enable", "192.0.2.5", 514)
    assert log["source-ip"] == GATE
    for secret in ACCOUNT[1].split("\n"):
        assert secret not in json.dumps([found, done])
    # A second look finds everything in place, except the passwords.
    again = go(monkeypatch, gate)
    assert states(again)["user"] == "change" and "Replace" in detail(again, "user")
    assert {states(again)[k] for k in ("agent", "access", "syslog")} == {"ready"}


def test_nothing_that_is_in_use_is_overwritten(monkeypatch):
    gate = Fresh()
    used = {"status": "enable", "server": "192.0.2.77", "port": 514}
    gate.logs["log.syslogd"] = dict(used)
    found = go(monkeypatch, gate)
    assert "syslog server 2" in detail(found, "syslog")
    go(monkeypatch, gate, "apply", approve=setup.digest(found["setup"]))
    assert gate.logs["log.syslogd"] == used
    assert gate.logs["log.syslogd2"]["server"] == "192.0.2.5"
    gate.logs = {s: dict(used) for s in setup.SLOTS}
    full = go(monkeypatch, gate)
    assert full["status"] == "error" and "All four" in full["reason"]


def test_the_review_warns_and_skips(monkeypatch):
    gate = Fresh()
    gate.links["lan/1"]["role"] = "wan"
    gate.closed = {"monitor/user/banned"}
    found = go(monkeypatch, gate, syslog=None)
    assert "internet" in detail(found, "access")
    assert states(found)["syslog"] == "skip" and states(found)["quarantine"] == "fail"
    assert "User & Authentication" in detail(found, "quarantine")
    del gate.links["lan/1"]
    assert states(go(monkeypatch, gate))["access"] == "skip"


@pytest.mark.parametrize(
    "path,part",
    [
        ("cmdb/system.snmp/user", "System"),
        ("cmdb/system/interface", "Network"),
        ("cmdb/log.syslogd/setting", "Log & Report"),
    ],
)
def test_a_missing_right_is_named(monkeypatch, path, part):
    gate = Fresh()
    gate.closed = {path}
    found = go(monkeypatch, gate)
    assert found["status"] == "error" and f"Read/Write on {part}" in found["reason"]


@pytest.mark.parametrize(
    "how",
    ["refused", "ignored", "refused-first", "silent"],
)
def test_a_setup_that_fails_leaves_nothing_behind(monkeypatch, how):
    gate = Fresh()
    before, approve = gate.state(), setup.digest(go(monkeypatch, gate)["setup"])
    if how == "refused":
        gate.refused = {"cmdb/log.syslogd"}
    if how == "refused-first":
        gate.refused = {"cmdb/system.snmp/user"}
    if how == "ignored":
        gate.ignored = {"cmdb/system/interface"}
    found = go(monkeypatch, gate, "apply", how != "silent", approve=approve)
    assert found["status"] == "error" and "setup" not in found
    now = gate.state()
    now[3]["log.syslogd"] = {k: now[3]["log.syslogd"][k] for k in before[3]["log.syslogd"]}  # fmt: skip
    assert now == before
    assert ("took its changes back" in found["reason"]) == (how != "refused-first")
    if how == "silent":
        assert found["reason"].startswith("SNMP does not work yet.")
        # The page looks for these words (fortigate_setup.js).


def test_a_way_back_that_fails_is_said(monkeypatch):
    gate = Fresh()
    approve = setup.digest(go(monkeypatch, gate)["setup"])
    real = gate.write

    def write(method, path, body):
        real(method, path, body)
        if "syslogd" in path:
            gate.code = 401

    gate.write = write
    found = go(monkeypatch, gate, "apply", approve=approve)
    assert "stopped accepting the API key" in found["reason"]
    assert "could not take all of its changes back" in found["reason"]


def test_added_anyway_without_snmp(monkeypatch):
    gate = Fresh()
    approve = setup.digest(go(monkeypatch, gate)["setup"])
    found = go(monkeypatch, gate, "apply", False, approve=approve, partial=True)
    assert found["status"] == "online" and states(found)["snmp"] == "fail"
    assert states(found)["syslog"] == "done" and gate.users


def test_a_firewall_that_changed_since_the_review_is_not_touched(monkeypatch):
    gate = Fresh()
    approve = setup.digest(go(monkeypatch, gate)["setup"])
    gate.logs["log.syslogd"].update(status="enable", server="192.0.2.77")
    found = go(monkeypatch, gate, "apply", approve=approve)
    assert "changed since" in found["reason"] and not gate.sent


def test_a_wrong_key_and_an_address_outside(monkeypatch):
    gate = Fresh()
    gate.code = 401
    assert "refuses the API key" in go(monkeypatch, gate)["reason"]
    monkeypatch.setenv("MANAGEMENT_CIDRS", "10.0.0.0/8")
    found = asyncio.run(setup.run(GATE, ACCOUNT, {"op": "read"}))
    assert "outside the permitted" in found["reason"]


def test_the_commands():
    text = setup.commands(["192.0.2.5", "192.0.2.6"])
    assert "set ipv4-trusthost 192.0.2.5 255.255.255.255" in text
    assert "edit 2" in text and "set admin none" in text
    assert text.rstrip().endswith("execute api-user generate-key stratum")
    assert "trusthost" not in setup.commands([])
    whole = setup.commands([], True)
    assert whole.startswith("config global") and "scope global" in whole
    for made in (text, whole):
        lines = [x.strip() for x in made.splitlines()]
        opened = sum(x.startswith("config ") for x in lines)
        assert opened == lines.count("end")
        assert sum(x.startswith("edit ") for x in lines) == lines.count("next")


ASK = {"site": SITE, "address": GATE, "token": TOKEN, "port": 443}
START = {**ASK, "name": "edge", "approve": "a" * 64}


def test_what_the_page_is_told(client):
    login(client)
    bare = client.get("/fortigate-setup", params={"site": SITE}).json()
    assert bare["relay"] is None and not bare["relays"] and not bare["blocked"]
    _, identity = paired(client)
    report(identity)
    found = client.get("/fortigate-setup", params={"site": SITE}).json()
    assert found["relay"]["address"] == "192.0.2.5" and found["relay"]["port"] == 514
    assert "ipv4-trusthost 192.0.2.5" in found["commands"]
    assert found["quarantine"] == {"allowed": True, "on": False, "can_turn_on": True}


def test_who_may_and_when(client, monkeypatch):
    login(client)
    for wrong in ({"token": "short"}, {"pin": "x"}, {"more": 1}, {"token": "a b" * 9}):
        r = client.post("/fortigate-setup/check", json=ASK | wrong)
        assert r.status_code == 422, wrong
    people("second")
    require(client)
    r = client.post("/fortigate-setup", json=START)
    assert r.status_code == 409 and "second administrator" in r.text
    assert "second administrator" in client.get("/fortigate-setup?site=x").json()["blocked"]  # fmt: skip
    login(client, "viewer")
    assert client.get("/fortigate-setup", params={"site": SITE}).status_code == 403
    assert client.post("/fortigate-setup/check", json=ASK).status_code == 403
    assert client.post("/fortigate-setup", json=START).status_code == 403


def test_turned_off_with_the_other_device_writes(client):
    login(client)
    off = client.post("/settings/device-writes", json={"name": "ports", "enabled": False})  # fmt: skip
    assert off.is_success, off.text
    r = client.post("/fortigate-setup/check", json=ASK)
    assert r.status_code == 409 and "by hand" in r.text


def test_an_older_relay_is_named(client, monkeypatch):
    async def old(*_, **__):
        return {"status": "partial", "reason": "x", "steps": []}

    monkeypatch.setattr(setup.connection_checks, "run_check", old)
    login(client)
    for path, body in (("/check", ASK), ("", START)):
        found = client.post("/fortigate-setup" + path, json=body).json()
        assert found["status"] == "error" and "too old" in found["reason"]
    assert not client.get("/inventory").json()["devices"]


def test_the_whole_way_through_a_real_relay(client, monkeypatch, tmp_path):
    """TLS with a certificate to confirm, the API, SNMP and the new firewall, all through
    the Stratum Relay of the site."""
    import db
    import site_relay

    lab = Lab(client, monkeypatch, tmp_path)
    lab.gate = gate = Fresh("192.0.2.30")
    monkeypatch.setattr(setup, "WAITS", (0, 0.2))
    relay = {"name": "branch-1", "address": "192.0.2.5", "syslog": {"port": 514}}
    monkeypatch.setattr(setup, "receiver", lambda *_: (relay, [relay]))
    ask = ASK | {"address": "192.0.2.30"}

    async def exercise():
        transport, agent, port = await serve(credentials=None)
        gate.on_user = lambda b: setattr(agent, "credentials", signs_in(b))
        lab.ports[161] = port

        def post(path, body):
            return asyncio.to_thread(client.post, "/fortigate-setup" + path, json=body)

        try:
            async with lab.running():
                await until(lambda: any(s.wire for s in site_relay.SITES.values()))
                first = (await post("/check", ask)).json()
                pinned = ask | {"pin": first["fingerprint"]}
                found = (await post("/check", pinned)).json()
                assert not gate.sent, found
                body = {**pinned, "name": "edge", "approve": found["approve"], "quarantine": True}  # fmt: skip
                return first, found, await post("", body)
        finally:
            transport.close()

    first, found, made = asyncio.run(exercise())
    assert "certificate" in first["reason"]
    assert found["polled_from"]["connector"] == "branch-1"
    assert made.is_success, made.text
    made = made.json()
    assert states(made)["snmp"] == "done", made
    with db.engine.connect() as c:
        kept = db.run(c, "SELECT secret,platform FROM devices WHERE id=:i", i=made["id"]).one()  # fmt: skip
        assert db.run(c, "SELECT address FROM firewalls").scalar_one() == "192.0.2.30"
        noted = db.run(c, "SELECT count(*) FROM audit WHERE action='FortiGate set up by Stratum'").scalar_one()  # fmt: skip
        import firewall_access

        assert firewall_access.of(c, made["id"])["quarantine"]
    username, password = json.loads(db.vault().decrypt(kept.secret.encode()))
    user = gate.users["stratum"]
    assert password.split("\n") == [user["auth-pwd"], user["priv-pwd"], TOKEN]
    assert username == "stratum;pin=" + first["fingerprint"]
    assert noted == 1 and user["auth-pwd"] not in json.dumps(made)
    said = lab.said()
    for secret in password.split("\n"):
        assert secret.encode() not in said
    again = client.post("/fortigate-setup", json=START | {"address": "192.0.2.30"})
    assert again.status_code == 409
