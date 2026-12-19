"""Routing over SSH trusts a host key confirmed in Stratum, with no known_hosts file."""

import asyncio
import json
from contextlib import asynccontextmanager

import asyncssh
import pytest

import routing
from test_app import device, login

KEY = (
    asyncssh.generate_private_key("ssh-ed25519")
    .export_public_key("openssh")
    .decode()
    .strip()
)
OTHER = (
    asyncssh.generate_private_key("ssh-ed25519")
    .export_public_key("openssh")
    .decode()
    .strip()
)


def test_routing_is_on_unless_turned_off(monkeypatch):
    monkeypatch.delenv("STRATUM_ROUTING", raising=False)
    assert routing.enabled()
    for value in ("0", "off", "false"):
        monkeypatch.setenv("STRATUM_ROUTING", value)
        assert not routing.enabled()
    monkeypatch.setenv("STRATUM_ROUTING", "1")
    assert routing.enabled()


@pytest.mark.parametrize("bits", [2048, 3072, 4096])
def test_rsa_host_keys_cross_the_connector_boundary(bits):
    """Switches often present RSA 3072 or 4096 keys, longer than the 512
    characters other report strings are held to. A site must still report one."""
    import drivers
    import remote_results

    line = drivers.ssh_key_line(
        asyncssh.generate_private_key("ssh-rsa", key_size=bits)
        .export_public_key("openssh")
        .decode()
    )
    assert line and (bits == 2048 or len(line) > 512)
    for platform in ("iosxe", "nxos"):
        result = remote_results.normalize(
            {"status": "online", "ssh_key": line}, platform
        )
        assert result["ssh_key"] == line
    check = remote_results.Check.model_validate({"status": "online", "ssh_key": line})
    assert check.ssh_key == line
    with pytest.raises(ValueError):
        remote_results.normalize(
            {"status": "online", "ssh_key": "ssh-rsa " + "A" * 5000}, "iosxe"
        )


def test_key_line_parsing():
    import drivers

    kind, blob = KEY.split()[:2]
    assert drivers.ssh_key_line(KEY) == f"{kind} {blob}"
    assert drivers.ssh_key_line(f"192.0.2.20 {kind} {blob}") == f"{kind} {blob}"
    assert drivers.ssh_key_line("ssh-ed25519 not base64!") is None
    assert drivers.ssh_key_line(None) is None
    assert drivers.ssh_trust("garbage") is None
    trusted = drivers.ssh_trust(KEY)
    assert len(trusted[0]) == 1 and trusted[1:] == ([], [])
    assert drivers.ssh_fingerprint(KEY).startswith("SHA256:")


def monitor_calls(monkeypatch, *, refuse=False):
    import drivers

    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    monkeypatch.delenv("DEVICE_KNOWN_HOSTS", raising=False)
    seen = {"connect": [], "offer": 0}

    async def offer(address, port=22, timeout=6):
        seen["offer"] += 1
        return drivers.ssh_key_line(KEY)

    @asynccontextmanager
    async def connect(address, **kwargs):
        seen["connect"].append(kwargs["known_hosts"])
        if refuse:
            raise asyncssh.HostKeyNotVerifiable("changed")

        @asynccontextmanager
        async def process(command, **opts):
            async def read(size):
                return ""

            class Out:
                pass

            proc = Out()
            proc.stdout = Out()
            proc.stdout.read = read
            proc.wait_closed = lambda: asyncio.sleep(0)
            proc.exit_status = 1
            yield proc

        class Session:
            create_process = staticmethod(process)

        yield Session()

    monkeypatch.setattr(drivers, "ssh_offer", offer)
    monkeypatch.setattr(drivers.asyncssh, "connect", connect)
    return seen


def test_monitor_uses_the_confirmed_key(monkeypatch):
    import drivers

    seen = monitor_calls(monkeypatch)
    args = (device["address"], device["username"], device["password"])
    # No confirmed key and no known_hosts file: nothing is sent, the key is offered.
    xe = drivers.RoutingMonitor("iosxe", "26.2")
    assert all(v is None for v in asyncio.run(xe.collect(*args)).values())
    assert not seen["connect"] and seen["offer"] == 1
    assert xe.offer == drivers.ssh_key_line(KEY)
    # A confirmed key is the only key trusted.
    xe = drivers.RoutingMonitor("iosxe", "26.2", host_key="192.0.2.20 " + KEY)
    asyncio.run(xe.collect(*args))
    (trusted,) = seen["connect"]
    assert [k.export_public_key("openssh").decode().split()[1] for k in trusted[0]] == [
        KEY.split()[1]
    ]
    assert xe.offer is None


def test_monitor_offers_a_changed_key(monkeypatch):
    import drivers

    seen = monitor_calls(monkeypatch, refuse=True)
    xe = drivers.RoutingMonitor("iosxe", "17.12.1", host_key=OTHER)
    asyncio.run(xe.collect(device["address"], device["username"], device["password"]))
    assert len(seen["connect"]) == 1 and xe.offer == drivers.ssh_key_line(KEY)


def add_xe(client, offered=KEY):
    import db

    login(client)
    uid = client.post("/devices", json=dict(device, platform="iosxe")).json()["id"]
    with db.engine.begin() as c:
        db.run(
            c,
            "UPDATE devices SET latest=:p,due=999999999999 WHERE id=:i",
            p=json.dumps({"status": "online", "release": "26.2", "ssh_key": offered}),
            i=uid,
        )
    return uid


def test_trust_ssh_key_for_routing(client):
    import db
    import drivers

    uid = add_xe(client)
    view = client.get(f"/devices/{uid}/routing").json()
    assert view["supported"] and view["enabled"] is False  # tests run with routing off
    assert view["ssh"] == {
        "fingerprint": drivers.ssh_fingerprint(KEY),
        "algorithm": "ssh-ed25519",
        "changed": False,
    }
    path = f"/devices/{uid}/ssh-key"
    wrong = drivers.ssh_fingerprint(OTHER)
    assert client.post(path, json={"fingerprint": wrong}).status_code == 409
    assert client.post(
        path, json={"fingerprint": view["ssh"]["fingerprint"]}
    ).is_success
    with db.engine.connect() as c:
        assert routing.host_key(c, uid) == drivers.ssh_key_line(KEY)
        assert db.run(c, "SELECT due FROM devices WHERE id=:i", i=uid).scalar_one() == 0
        assert "trust SSH key" in db.run(c, "SELECT action FROM audit").scalars().all()
    # A later offer of another key reads as changed.
    with db.engine.begin() as c:
        db.run(
            c,
            "UPDATE devices SET latest=:p WHERE id=:i",
            p=json.dumps({"status": "online", "release": "26.2", "ssh_key": OTHER}),
            i=uid,
        )
    assert client.get(f"/devices/{uid}/routing").json()["ssh"]["changed"] is True


def test_viewer_cannot_trust_and_terminal_key_is_reused(client):
    import db
    import drivers

    uid = add_xe(client)
    with db.engine.begin() as c:
        db.run(
            c,
            """INSERT INTO console_access(device,host_key,secret,access,actor,stamp)
            VALUES(:d,:k,NULL,'observe','admin',1)""",
            d=uid,
            k="192.0.2.20 " + KEY,
        )
        assert drivers.ssh_key_line(routing.host_key(c, uid)) == drivers.ssh_key_line(
            KEY
        )
    client.post("/logout")
    login(client, "viewer")
    response = client.post(
        f"/devices/{uid}/ssh-key", json={"fingerprint": drivers.ssh_fingerprint(KEY)}
    )
    assert response.status_code in (401, 403)


def test_connector_job_and_result_carry_the_key(client):
    import db
    import drivers
    import remote_results

    sample = {
        "status": "online",
        "release": "26.2",
        "ssh_key": drivers.ssh_key_line(KEY),
    }
    assert remote_results.normalize(sample, "iosxe")["ssh_key"] == sample["ssh_key"]
    with pytest.raises(ValueError):
        remote_results.normalize(dict(sample, ssh_key="ssh-ed25519 $(reboot)"), "iosxe")
    uid = add_xe(client)
    with db.engine.begin() as c:
        db.run(
            c, "UPDATE devices SET ssh_key=:k WHERE id=:i", k=sample["ssh_key"], i=uid
        )
        assert drivers.ssh_key_line(routing.host_key(c, uid)) == sample["ssh_key"]


def test_connector_follows_the_server(monkeypatch):
    import connector

    seen = {}

    async def observe(platform, address, account, with_routing, **kwargs):
        seen.update(routing=with_routing, **kwargs)
        return {"status": "online"}

    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    # A site's own STRATUM_ROUTING=0 (the Windows default) no longer blocks it.
    monkeypatch.setenv("STRATUM_ROUTING", "0")
    monkeypatch.setattr(connector, "observe", observe)
    job = {
        "address": "192.0.2.20",
        "username": "monitor",
        "password": "fixture-secret",
        "platform": "iosxe",
        "routing": True,
        "host_key": KEY,
    }
    assert asyncio.run(connector.execute("poll", job))["status"] == "online"
    assert seen == {"routing": True, "host_key": KEY}
    job.pop("host_key")
    job["routing"] = False
    asyncio.run(connector.execute("poll", job))
    assert seen == {"routing": False, "host_key": None}


def test_ssh_policy_names_only_algorithms_this_host_can_run(monkeypatch):
    # A Windows connector service has no libnettle on its PATH, so asyncssh has no
    # UMAC there and refused every login session that named it.
    import asyncssh.mac

    import drivers

    real = asyncssh.mac.get_mac_algs()
    assert any("umac" in name for name in drivers.MODERN_SSH["mac_algs"])
    monkeypatch.setattr(
        asyncssh.mac, "get_mac_algs", lambda: [a for a in real if b"umac" not in a]
    )
    policy = drivers.ssh_algorithms()
    assert policy["mac_algs"] and not any("umac" in name for name in policy["mac_algs"])
    assert policy["kex_algs"] and policy["encryption_algs"]
    assert policy["server_host_key_algs"] == drivers.MODERN_SSH["server_host_key_algs"]
