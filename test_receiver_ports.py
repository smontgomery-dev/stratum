"""The console's syslog and trap port setting: who may change it, how it travels,
which setting wins, and what generated commands say. Loopback sockets only."""

import asyncio
import json
import re
import shutil
import socket
import subprocess
from pathlib import Path

import pytest

import site_receiver
from test_app import login
from test_connectors import EMPTY, PAIR, SITE, prepare

HERE = Path(__file__).resolve().parent
DIGEST = "a" * 64


def paired(client, lan="192.0.2.5", kind="windows"):
    import connector_hub as hub
    import connectors
    import db

    pairing = prepare(client)
    identity = connectors.authenticate("cert1", pairing["code"])
    hub.exchange(identity, EMPTY | {"lan": lan})
    with db.engine.begin() as c:
        db.run(
            c,
            "UPDATE site_connectors SET runtime_kind=:k WHERE id=:i",
            k=kind,
            i=pairing["id"],
        )
    return pairing["id"], identity


def report(identity, **status):
    """One exchange that carries a listener report. Returns the hub's settings."""
    import connector_hub as hub

    base = {
        "listening": {"udp": 514, "snmp": 162},
        "ports": {"udp": 514, "snmp": 162},
        "local": {"udp": 514, "snmp": 162},
        "wanted": {},
        "missed": {},
        "fixed": False,
        "windows_firewall": {},
    }
    message = EMPTY | {"intake": {**base, **status}, "lan": "192.0.2.5"}
    return hub.exchange(identity, message | {"config": None})["config"]


def ports(client, uid):
    listed = client.get("/connectors/ports?site=" + SITE).json()["connectors"]
    return next(c for c in listed if c["id"] == uid)


def test_unset_until_someone_sets_it(client):
    uid, identity = paired(client)
    # A connector installed on 5514 keeps it: the hub sends no port at all.
    own = {"udp": 5514, "snmp": 162}
    assert "ports" not in report(identity, listening=own, ports=own, local=own)
    item = ports(client, uid)["syslog"]
    assert (item["port"], item["requested"], item["state"]) == (5514, None, "own")
    assert item["ready"]


def test_change_is_delivered_confirmed_audited_and_cleared(client):
    uid, identity = paired(client)
    path = f"/connectors/{uid}/ports"
    report(identity)
    before = client.post(path, json={"syslog": 5514}).json()["syslog"]
    assert before["state"] == "pending" and not before["ready"]
    assert (before["port"], before["requested"], before["before"]) == (514, 5514, 514)
    # The trap port was not named, so it stays unset.
    config = report(identity)
    assert config["ports"] == {"udp": 5514}
    assert ports(client, uid)["syslog"]["state"] == "pending"
    moved = {"udp": 5514, "snmp": 162}
    report(identity, listening=moved, ports=moved, wanted={"udp": 5514})
    item = ports(client, uid)["syslog"]
    assert (item["port"], item["state"], item["ready"]) == (5514, "applied", True)
    assert "connector ports: syslog 5514" in client.get("/audit").text
    client.post(path, json={"syslog": None})
    assert "ports" not in report(identity, listening=moved, ports=moved)
    assert ports(client, uid)["syslog"]["requested"] is None


def test_conflict_keeps_the_old_port_and_names_the_program(client):
    uid, identity = paired(client)
    client.post(f"/connectors/{uid}/ports", json={"syslog": 5514})
    text = "UDP 5514 is in use by collectoragent.exe"
    report(identity, wanted={"udp": 5514}, missed={"udp": {"port": 5514, "text": text}})
    item = ports(client, uid)["syslog"]
    assert item["state"] == "failed" and not item["ready"] and item["actual"] == 514
    assert text in item["text"] and "still listens on UDP 514" in item["text"]


def test_taken_standard_port_without_a_setting(client):
    uid, identity = paired(client)
    text = "UDP 514 is in use by collectoragent.exe"
    report(identity, listening={"snmp": 162}, failed={"udp": text})
    item = ports(client, uid)["syslog"]
    assert item["state"] == "failed" and text in item["text"]


def test_offline_old_docker_and_blocked_connectors(client):
    import db

    uid, identity = paired(client)
    path = f"/connectors/{uid}/ports"
    client.post(path, json={"syslog": 5999})
    # Connectors before this version have no "wanted" in their report.
    import connector_hub as hub

    hub.exchange(identity, EMPTY | {"intake": {"listening": {"udp": 514}}})
    assert ports(client, uid)["syslog"]["state"] == "unsupported"
    here = {"udp": 5999, "snmp": 162}
    report(
        identity,
        listening=here,
        ports=here,
        wanted={"udp": 5999},
        windows_firewall={"udp": False, "snmp": True},
    )
    item = ports(client, uid)
    assert item["syslog"]["state"] == "blocked" and not item["syslog"]["ready"]
    assert item["step"]["command"].endswith("new localport=5999,162")
    assert "netsh advfirewall firewall set rule" in item["step"]["command"]
    # Docker: only the host can publish another port. Never shown as applied.
    report(identity, fixed=True)
    item = ports(client, uid)
    assert item["syslog"]["state"] == "host" and not item["syslog"]["ready"]
    assert item["step"]["command"] == (
        "sudo STRATUM_SYSLOG_PORT=5999 STRATUM_TRAP_PORT=162"
        " sh /opt/stratum-site/install.sh"
    )
    report(identity, fixed=True, listening=here, ports=here)
    assert ports(client, uid)["syslog"]["state"] == "applied"
    report(identity)
    with db.engine.begin() as c:
        db.run(c, "UPDATE site_connectors SET last_seen=1 WHERE id=:i", i=uid)
    assert ports(client, uid)["syslog"]["state"] == "offline"


def test_a_reported_command_never_reaches_the_console(client):
    uid, identity = paired(client)
    client.post(f"/connectors/{uid}/ports", json={"syslog": 5999})
    evil = '5999"; shutdown'
    report(identity, fixed=True, ports={"udp": evil, "snmp": evil}, step=evil)
    assert "shutdown" not in json.dumps(ports(client, uid)["step"])


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"syslog": 0},
        {"syslog": 65536},
        {"syslog": "5514"},
        {"syslog": True},
        {"syslog": 6514},
        {"traps": 6516},
        {"syslog": 162},  # the trap listener's port
        {"syslog": 5514, "traps": 5514},
        {"syslog": 5514, "tls": 7000},
    ],
)
def test_server_refuses_unusable_ports(client, body):
    uid, identity = paired(client)
    report(identity)
    assert client.post(f"/connectors/{uid}/ports", json=body).status_code == 422
    assert "ports" not in report(identity)


def test_ports_can_trade_places(client):
    uid, identity = paired(client)
    report(identity)
    answer = client.post(f"/connectors/{uid}/ports", json={"syslog": 162, "traps": 514})
    assert answer.is_success


def test_viewers_cannot_change_it(client):
    import db

    uid, identity = paired(client)
    report(identity)
    path = f"/connectors/{uid}/ports"
    login(client, "viewer")
    assert client.get("/connectors/ports").status_code == 403
    assert client.post(path, json={"syslog": 5514}).status_code == 403
    client.post("/logout")
    assert client.get("/connectors/ports").status_code == 401
    assert client.post(path, json={"syslog": 5514}).status_code == 401
    with db.engine.begin() as c:
        row = db.run(c, "SELECT syslog_port FROM site_connectors").first()
    assert row.syslog_port is None


def test_organization_administrator_changes_ports_and_tenants_are_apart(client):
    from fastapi import HTTPException

    import receiver_ports as rp

    uid, identity = paired(client)
    report(identity)
    user = {
        "name": "ann",
        "tenant": "default",
        "scope": "",
        "role": "admin",
        "platform_admin": False,
    }
    seen = rp.view(user, SITE)
    assert seen["can_change"] is True and seen["connectors"][0]["id"] == uid
    data = rp.Ports(syslog=5514)
    assert rp.save(user, uid, data)
    # A site administrator reads the ports of that site and changes nothing.
    local = dict(user, scope=SITE)
    assert rp.view(local)["can_change"] is False
    with pytest.raises(HTTPException) as refused:
        rp.save(local, uid, data)
    assert refused.value.status_code == 403
    # Another organization's platform session neither sees nor changes it.
    other = dict(user, tenant="other", platform_admin=True)
    assert rp.view(other)["connectors"] == []
    with pytest.raises(HTTPException) as missing:
        rp.save(other, uid, data)
    assert missing.value.status_code == 404
    # A site administrator sees only that site.
    assert rp.view(dict(user, scope="elsewhere"))["connectors"] == []
    with pytest.raises(HTTPException):
        rp.view(dict(user, scope="elsewhere"), SITE)


def test_senders_are_named_and_those_left_behind(client):
    import db

    uid, identity = paired(client)
    report(identity)
    t = db.now()
    with db.engine.begin() as c:
        device = db.run(c, "SELECT id,name FROM devices WHERE site=:s", s=SITE).first()
        for number, (source, via, stamp) in enumerate(
            [
                (device.id, uid, t - 60),
                (None, uid, t - 50),
                (device.id, "another", t - 5),
                (device.id, uid, t - 30 * 86400),
            ]
        ):
            db.run(
                c,
                """INSERT INTO syslog_messages(id,tenant,site,device,stamp,source,severity,
                kind,message,transport,via) VALUES(:i,'default',:s,:d,:t,'192.0.2.77',6,
                'info','x','udp',:v)""",
                i=f"m{number}",
                s=SITE,
                d=source,
                t=stamp,
                v=via,
            )
    item = ports(client, uid)["syslog"]
    assert item["sender_count"] == 2
    assert set(item["senders"]) == {device.name, "192.0.2.77"} and not item["behind"]
    client.post(f"/connectors/{uid}/ports", json={"syslog": 5514})
    moved = {"udp": 5514, "snmp": 162}
    report(identity, listening=moved, ports=moved, wanted={"udp": 5514})
    assert set(ports(client, uid)["syslog"]["behind"]) == {device.name, "192.0.2.77"}


def test_generated_commands_use_the_connectors_ports(client):
    import db
    import offboard
    import receiver_ports as rp
    import wizard_reference as reference

    _, identity = paired(client)
    here = {"udp": 5514, "snmp": 5162}
    report(identity, listening=here, ports=here, local=here)
    with db.engine.connect() as c:
        table = rp.by_address(c, "default", SITE)
    assert table == {"192.0.2.5": {"syslog": 5514, "traps": 5162}}
    fields = {
        "ntp": "192.0.2.9",
        "protocols": "LLDP only",
        "snmp": "SNMPv3 read-only",
        "vrf": "mgmt",
    }
    expected = {
        "iosxe": ("vrf mgmt transport udp port 5514", "priv stratum udp-port 5162"),
        "nxos": ("6 port 5514 use-vrf mgmt", "priv stratum udp-port 5162"),
        "eos": ("host 192.0.2.5 5514 protocol udp", "priv stratum udp-port 5162"),
        "junos": ("host 192.0.2.5 port 5514", "target-address STRATUM port 5162"),
        "os10": ("192.0.2.5 udp 5514", "priv stratum udp-port 5162"),
        "aoscx": ("logging 192.0.2.5 udp 5514 vrf mgmt", "stratum port 5162 vrf mgmt"),
        "aoss": ("logging 192.0.2.5 udp 5514", None),
        "sonic": ("192.0.2.5 --port 5514 --vrf mgmt", None),
    }
    moved = reference.setup_intent(fields, ["192.0.2.5"], table)
    plain = reference.setup_intent(fields, ["192.0.2.5"])
    for platform, words in expected.items():
        lines, notes = reference.setup(platform, moved)
        text = "\n".join(lines)
        assert all(w in text for w in words if w), (platform, text)
        assert not re.search(
            r"\b(514|162)\b", text + " ".join(notes).replace("only send to UDP 514", "")
        ), platform
        standard = "\n".join(reference.setup(platform, plain)[0])
        assert "514" not in standard and "162" not in standard, platform
    # The NTP and syslog wizard knows a connector by its address.
    log = {"ntp": "192.0.2.9", "syslog": "192.0.2.5", "vrf": ""}
    assert reference.management_intent(log, table)["port"] == 5514
    log["syslog"] = "192.0.2.200"
    assert reference.management_intent(log, table)["port"] == 514
    gone = "\n".join(offboard.undo("iosxe", ["192.0.2.5"], ports=table)[0])
    assert "no logging host 192.0.2.5 transport udp port 5514" in gone
    assert "priv stratum udp-port 5162" in gone


@pytest.mark.skipif(not shutil.which("node"), reason="node is not available")
def test_firewall_steps_name_the_port_for_every_make():
    """setupHint from firewall.js, run on its own."""
    import firewall_logs

    source = (HERE / "firewall.js").read_text("utf-8")
    start = source.index("  function setupHint(")
    body = source[start : source.index("  // The syslog step:")]
    script = (
        "const esc=x=>String(x);"
        + body
        + "const out={};for(const v of "
        + json.dumps(firewall_logs.VENDORS)
        + ")out[v]=[setupHint(v,{address:'192.0.2.5',port:5514}),setupHint(v)];"
        "console.log(JSON.stringify(out))"
    )
    done = subprocess.run(
        ["node", "-e", script], capture_output=True, text=True, check=True, timeout=30
    )
    for vendor, (moved, standard) in json.loads(done.stdout).items():
        assert "192.0.2.5" in moved and "5514" in moved, vendor
        assert not re.search(r"(?<!\d)514\b", moved), vendor
        assert "5514" not in standard, vendor


# ------------------------------------------------------------------ the connector


@pytest.fixture
def loopback(monkeypatch):
    monkeypatch.delenv("CONNECTOR_PUBLISHED", raising=False)
    monkeypatch.delenv("CONNECTOR_KIND", raising=False)
    monkeypatch.delenv("CONNECTOR_STATE", raising=False)
    monkeypatch.delenv("CONNECTOR_INTAKE_PORTS", raising=False)


def free(count):
    held = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(count)]
    for s in held:
        s.bind(("127.0.0.1", 0))
    numbers = [s.getsockname()[1] for s in held]
    for s in held:
        s.close()
    return numbers


async def arrives(box, port):
    before = len(box.buffer)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for _ in range(20):
            s.sendto(b"<14>hello", ("127.0.0.1", port))
            await asyncio.sleep(0.02)
            if len(box.buffer) > before:
                return True
    return False


async def started(udp, snmp, wanted=None):
    box = site_receiver.Intake(accept=lambda _: True)
    box.request_ports(wanted)
    return await box.start({"udp", "snmp"}, "127.0.0.1", {"udp": udp, "snmp": snmp})


async def settle(box):
    if box.moving:
        await asyncio.wait_for(box.moving, 10)


def test_connector_moves_and_returns_without_a_restart(loopback):
    async def check():
        a, b, new = free(3)
        box = await started(a, b)
        try:
            assert await arrives(box, a)
            assert box.request_ports({"udp": new})
            await settle(box)
            assert box.changed  # told to the hub at the next exchange
            status = box.status()
            assert status["listening"] == {"udp": new, "snmp": b}
            assert status["wanted"] == {"udp": new} and not status["missed"]
            assert status["local"] == {"udp": a, "snmp": b} and not box.changed
            assert await arrives(box, new)
            # The old port is free again for another program.
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.bind(("127.0.0.1", a))
            box.request_ports(None)
            await settle(box)
            assert box.status()["listening"]["udp"] == a and await arrives(box, a)
            box.request_ports({"udp": b, "snmp": a})  # trade places
            await settle(box)
            assert box.status()["listening"] == {"udp": b, "snmp": a}
        finally:
            box.close()

    asyncio.run(check())


def test_connector_keeps_the_old_port_when_the_new_one_is_taken(loopback, monkeypatch):
    monkeypatch.setattr(site_receiver, "RETRY", 0.1)

    async def check():
        a, b = free(2)
        other = site_receiver.datagram_socket("127.0.0.1", 0)
        taken = other.getsockname()[1]
        box = await started(a, b)
        try:
            box.request_ports({"udp": taken})
            await settle(box)
            status = box.status()
            assert status["listening"]["udp"] == a and "udp" not in status["failed"]
            assert status["missed"]["udp"]["port"] == taken
            assert f"UDP {taken} is in use" in status["missed"]["udp"]["text"]
            assert await arrives(box, a)
            other.close()  # the other program lets go: it moves by itself
            for _ in range(100):
                await asyncio.sleep(0.05)
                if box.listening.get("udp") == taken:
                    break
            assert box.status()["missed"] == {} and await arrives(box, taken)
        finally:
            other.close()
            box.close()

    asyncio.run(check())


def test_restart_uses_the_console_port_and_falls_back(loopback):
    async def check():
        a, b, new = free(3)
        box = await started(a, b, {"udp": new})
        assert box.status()["listening"] == {"udp": new, "snmp": b}
        box.close()
        await asyncio.sleep(0.05)
        other = site_receiver.datagram_socket("127.0.0.1", new)
        box = await started(a, b, {"udp": new})
        assert box.status()["listening"]["udp"] == a and "udp" in box.missed
        box.close()
        other.close()

    asyncio.run(check())


def test_connector_refuses_a_clash_with_its_own_port(loopback):
    async def check():
        a, b = free(2)
        box = await started(a, b)
        box.request_ports({"udp": b})
        await settle(box)
        assert box.status()["listening"] == {"udp": a, "snmp": b}
        assert "connector itself" in box.missed["udp"]["text"]
        box.close()

    asyncio.run(check())


@pytest.mark.parametrize(
    "bad",
    ["5514", [5514], {"udp": "5514"}, {"udp": 0}, {"udp": 70000}, {"udp": 6514}]
    + [{"udp": True}, {"udp": 5514, "snmp": 5514}],
)
def test_connector_checks_the_ports_itself(loopback, bad):
    box = site_receiver.Intake()
    assert box.request_ports(bad) is False and box.wanted == {}


def test_docker_never_claims_a_port_it_cannot_change(loopback, monkeypatch):
    monkeypatch.setenv("CONNECTOR_PUBLISHED", "udp=0.0.0.0:514,tls=,snmp=0.0.0.0:162")

    async def check():
        a, b, new = free(3)
        box = await started(a, b)
        box.request_ports({"udp": new})
        await settle(box)
        status = box.status()
        assert status["fixed"] and status["ports"] == {"udp": 514, "snmp": 162}
        assert box.listening["udp"] == a
        box.close()

    asyncio.run(check())


def test_port_is_kept_over_a_restart_and_an_older_file_is_fetched_again(
    loopback, tmp_path, monkeypatch
):
    import connector

    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/25")
    monkeypatch.setitem(connector.STATE, "path", tmp_path)
    for key, value in list(connector.CONFIG.items()):
        monkeypatch.setitem(connector.CONFIG, key, value)
    good = {"digest": DIGEST, "networks": "192.0.2.0/25", "firewalls": []}
    assert connector.apply_config(good | {"ports": {"udp": 5514}})
    connector.CONFIG.update(digest=None, ports=None)
    connector.load_config()
    assert connector.CONFIG["ports"] == {"udp": 5514}
    assert connector.CONFIG["digest"] == DIGEST
    # An older version applied these settings and dropped the port: ask again.
    (tmp_path / connector.CONFIG_FILE).write_text(json.dumps(good))
    connector.load_config()
    assert connector.CONFIG["ports"] is None and connector.CONFIG["digest"] is None


def test_windows_firewall_rules_are_read_correctly():
    allows = site_receiver.firewall_allows
    app = r"C:\Program Files\Stratum\StratumConnector.exe"
    rule = f"v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=17|LPort=514|LPort=162|App={app}|Name=x|"
    assert allows(514, app.upper(), [rule]) and allows(162, app, [rule])
    assert not allows(5514, app, [rule]) and not allows(514, r"C:\other.exe", [rule])
    for old, new in (("TRUE", "FALSE"), ("Dir=In", "Dir=Out"), ("=17", "=6")):
        assert not allows(514, app, [rule.replace(old, new)])
    wide = rule.replace("LPort=514|LPort=162|", "")
    assert allows(5999, app, [wide])
    assert allows(5555, app, [rule.replace("LPort=514", "LPort=5500-5600")])
    # Windows adds a block rule when someone answers its question with Cancel.
    assert not allows(514, app, [rule, wide.replace("Allow", "Block")])
    # A rule an administrator added for the port alone, not one for some service.
    port_only = rule.replace(f"App={app}|", "")
    assert allows(514, app, [port_only]) and not allows(515, app, [port_only])
    assert not allows(514, app, [port_only + "Svc=dnscache|"])
    assert not allows(514, app, [port_only.replace("LPort=514|LPort=162|", "")])
    rules = site_receiver.windows_rules()  # reads only
    assert rules is None or all(isinstance(r, str) for r in rules)


def test_installer_and_server_agree_on_the_open_ports():
    import ast

    import receiver_ports

    tree = ast.parse((HERE / "windows" / "site_firewall.py").read_text("utf-8"))
    values = {
        node.targets[0].id: node.value
        for node in tree.body
        if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)
    }
    alternates = ast.literal_eval(values["ALTERNATES"])
    listed = sorted(p for group in alternates.values() for p in group)
    assert listed == list(receiver_ports.OPENED)
    assert ast.literal_eval(values["RESERVED"]) == receiver_ports.RESERVED
    assert site_receiver.RESERVED == receiver_ports.RESERVED
    assert PAIR["site"] == SITE
