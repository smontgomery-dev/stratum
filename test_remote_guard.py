"""Outbound connector and isolated ChangeGuard lab. No device network I/O."""

import asyncio
import base64
import json

import pytest

import connector
import connector_hub as hub
import connector_lab
import connector_runtime
import connectors
import db
import guard_device
import guard_worker
import site_guard
import site_jobs
import test_changeguard
from conftest import site_exchange
from test_changeguard import queue, request
from test_connector_updates import report
from test_connectors import PAIR

lab = test_changeguard.lab


@pytest.fixture
def branch(lab, client, monkeypatch, tmp_path):
    uid, clock, grants, sw = lab
    monkeypatch.setenv("STRATUM_REMOTE_CHANGEGUARD", "1")
    monkeypatch.setenv("CONNECTOR_UPDATES", "0")
    monkeypatch.setattr(site_guard, "now", lambda: clock[0])
    monkeypatch.setattr(connectors, "now", lambda: clock[0])
    monkeypatch.setattr(site_guard.asyncssh, "connect", sw.connect)
    with db.engine.begin() as c:
        db.run(c, "UPDATE sites SET networks='192.0.2.0/25' WHERE name='sandbox'")
        db.run(c, "UPDATE organizations SET networks='192.0.2.0/24'")
    pair = client.post("/connectors", json=PAIR).json()
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET due=:due", due=clock[0] + 3600)
    root = tmp_path / "pki"
    connector_lab.generate(root, "127.0.0.1", 1)
    folder = root / "site"
    (folder / "release.pub").write_bytes(base64.b64encode(b"x" * 32))
    (folder / "known_hosts").write_text("fixture")
    (folder / "guard-grants.json").write_text(json.dumps(grants))
    return uid, clock, sw, pair, folder


def exchange(identity, uid, result=None, **kwargs):
    msg = {
        "poll": "busy",
        "check": "busy",
        "guard_targets": [uid],
        "guard": result,
        "version": report(),
    }
    msg.update(kwargs)
    return site_exchange(identity, msg).get("guard")


def execute(session, job):
    wire = json.dumps(job)
    for value in (
        "password",
        "username",
        "known_hosts",
        "router bgp",
        "route-map FROM_FW",
        "unused",
    ):
        assert value not in wire
    return asyncio.run(session.start(json.loads(wire)))


@pytest.mark.parametrize(
    "fault",
    [
        "confirm",
        "timeout",
        "disconnect",
        "drift",
        "cancel",
        "grant",
        "tampered",
        "skew",
        "reconnect",
        "offline",
        "expired_lease",
    ],
)
def test_remote_delivery(client, branch, fault):
    uid, clock, sw, pair, folder = branch
    first = connectors.authenticate("one", pair["code"])
    assert not exchange(first, uid)
    session = site_guard.Session(folder)
    if fault == "confirm":
        path_to_grant = folder / "guard-grants.json"
        grant = json.loads(path_to_grant.read_text())
        grant[uid]["until"] = clock[0] + 95
        path_to_grant.write_text(json.dumps(grant))
    path = queue(client, uid)
    assert client.get(path).json()["remote"]
    assert guard_worker.reserve() is None
    other = client.post("/connectors", json=dict(PAIR, name="backup")).json()
    second = connectors.authenticate("two", other["code"])
    assert not exchange(second, uid)
    check = exchange(first, uid)
    assert check["run"]["state"] == "preflight"
    assert not exchange(first, uid)
    if fault == "skew":
        clock[0] += 6
    if fault == "grant":
        (folder / "guard-grants.json").unlink()
    if fault == "tampered":
        check["fields"]["remote_as"] = "65530"
    result = execute(session, check)
    assert not exchange(second, uid, result)
    if fault in ("grant", "tampered", "skew"):
        assert not result["ok"] and not sw.commands
        assert not exchange(first, uid, result)
        assert client.get(path).json()["state"] == "rejected"
        return
    assert result["ok"] and guard_device.XE_START not in sw.commands
    if fault == "cancel":
        assert client.post(path + "/rollback", json={}).is_success
        assert not exchange(first, uid, result)
        assert client.get(path).json()["state"] == "cancelled"
        return
    apply = exchange(first, uid, result)
    assert apply["run"]["state"] == "applying"
    assert not exchange(first, uid, result)
    if fault == "drift":
        sw.running += "hostname changed\n"
    if fault == "expired_lease":
        work = session.start(apply)
        session.pulse(None)
        assert not asyncio.run(work)["ok"] and guard_device.XE_START not in sw.commands
        return
    staged = execute(session, apply)
    assert staged["ok"] == (fault != "drift")
    assert not execute(session, apply)["ok"]
    if fault == "disconnect":
        assert client.post("/connectors/" + pair["id"] + "/revoke", json={}).is_success
        with pytest.raises(PermissionError):
            exchange(first, uid, staged)
        assert not exchange(second, uid, staged)
    else:
        assert not exchange(first, uid, staged)
    if fault == "drift":
        assert guard_device.XE_START not in sw.commands
        assert client.get(path).json()["state"] == "reverting"
        return
    assert sw.end and sw.commands.count(guard_device.XE_START) == 1
    if fault == "reconnect":
        assert client.post(path + "/confirm", json={}).is_success
        renewed = connectors.authenticate("one", "")
        commit = exchange(renewed, uid)
        refused = execute(site_guard.Session(folder), commit)
        assert not refused["ok"] and not exchange(renewed, uid, refused)
        assert (
            client.get(path).json()["state"] == "reverting"
            and guard_device.XE_COMMIT not in sw.commands
        )
        return
    if fault == "offline":
        clock[0] += 150
        assert client.get(path).json()["state"] == "reverting"
        assert client.get(path).json()["state"] == "uncertain"
        with db.engine.begin() as c:
            assert db.run(c, "SELECT count(*) FROM guard_locks").scalar() == 1
        assert client.post(path + "/verify", json={}).is_success
        recovery = exchange(second, uid, guard_targets=[], guard_recovery=[uid])
        assert not exchange(second, uid, execute(site_guard.Session(folder), recovery))
        assert client.get(path).json()["state"] == "rolled_back"
        return
    if fault == "confirm":
        assert client.post(path + "/confirm", json={}).is_success
        assert not exchange(second, uid)
        # The grant can finish this session even after it stops accepting new sessions.
        clock[0] += 6
        targets, recovery = session.available()
        assert not targets and uid in recovery
        commit = exchange(first, uid, guard_targets=targets, guard_recovery=recovery)
        confirmed = execute(session, commit)
        assert confirmed["ok"]
        assert not exchange(first, uid, confirmed)
        assert client.get(path).json()["state"] == "confirmed"
        assert sw.commands.count(guard_device.XE_COMMIT) == 1
        return
    clock[0] += 61
    assert client.get(path).json()["state"] == "reverting"
    assert client.post(path + "/confirm", json={}).status_code == 409
    assert guard_worker.reserve() is None
    clock[0] += 30
    verify = exchange(second, uid)
    assert verify["run"]["state"] == "verifying"
    assert not exchange(second, uid, execute(site_guard.Session(folder), verify))
    assert client.get(path).json()["state"] == "rolled_back"
    assert guard_device.XE_COMMIT not in sw.commands and sw.running == sw.baseline


def test_remote_defaults(client, branch, monkeypatch):
    uid, _clock, sw, pair, _folder = branch
    identity = connectors.authenticate("fixture", pair["code"])

    def preview():
        return client.post("/change-plans", json=request([uid])).json()

    assert preview()["apply_blocked"]
    assert not exchange(identity, uid, version=report(mode="trial"))
    assert preview()["apply_blocked"]
    assert not exchange(identity, uid)
    plan = preview()
    assert plan["delivery"]["id"] == pair["id"] and not plan["apply_blocked"]
    monkeypatch.delenv("STRATUM_REMOTE_CHANGEGUARD")
    assert preview()["apply_blocked"]
    assert (
        client.post(
            "/changeguard", json=dict(request([uid]), approve=plan["digest"])
        ).status_code
        == 409
    )
    assert not sw.commands


def test_local_grant_availability(branch):
    uid, clock, _sw, _pair, folder = branch
    session = site_guard.Session(folder)
    assert session.available() == ([uid], [uid])
    clock[0] += 301
    assert session.available() == ([], [uid])
    path = folder / "guard-grants.json"
    path.write_text('{"bad id":{},"draft":{"password":""}}')
    assert session.available() == ([], [])
    path.write_text("{")
    assert session.available() == ([], [])


def test_remote_loopback(client, branch, monkeypatch):
    uid, _clock, sw, pair, folder = branch
    (folder / "pairing-code").write_text(pair["code"])
    monkeypatch.setattr(connector, "PERIOD", 0.04)

    async def fixture_poll(kind, job):
        return {"status": "error", "reason": "Fixture only"}

    monkeypatch.setattr(site_jobs, "execute", fixture_poll)
    runtime = connector_runtime.Runtime(
        folder / "updates", pinned=folder / "release.pub"
    )

    async def exercise():
        async def wait(check):
            async with asyncio.timeout(15):
                while not check():
                    await asyncio.sleep(0.05)

        async with hub.listener("127.0.0.1", 0, folder.parent / "hub") as server:
            agent = asyncio.create_task(
                connector.run(
                    "127.0.0.1",
                    folder,
                    port=server.sockets[0].getsockname()[1],
                    runtime=runtime,
                )
            )
            try:
                await wait(
                    lambda: (
                        not client.post("/change-plans", json=request([uid])).json()[
                            "apply_blocked"
                        ]
                    )
                )
                path = queue(client, uid)
                await wait(lambda: client.get(path).json()["state"] == "pending")
                assert client.post(path + "/confirm", json={}).is_success
                await wait(lambda: client.get(path).json()["state"] == "confirmed")
                assert sw.commands.count(guard_device.XE_COMMIT) == 1
            finally:
                agent.cancel()
                await asyncio.gather(agent, return_exceptions=True)

    asyncio.run(exercise())


def test_remote_description_requires_approval(client, branch):
    uid, clock, sw, pair, folder = branch
    path = folder / "guard-grants.json"
    grant = json.loads(path.read_text())
    grant[uid]["workflows"] = ["description"]
    path.write_text(json.dumps(grant))
    first = connectors.authenticate("one", pair["code"])
    assert not exchange(first, uid)
    session = site_guard.Session(folder)
    intent = {
        "kind": "description",
        "site": "sandbox",
        "members": {uid: ["Gi1"]},
        "fields": {"description": "Reception"},
    }
    plan = client.post("/change-plans", json=intent).json()
    assert plan["devices"][0]["lines"] == ["interface Gi1", " description Reception"]
    assert not exchange(first, uid) and not sw.commands
    job = client.post("/changeguard", json=dict(intent, approve=plan["digest"])).json()
    route = "/changeguard/" + job["id"]
    preflight = exchange(first, uid)
    apply = exchange(first, uid, execute(session, preflight))
    assert not exchange(first, uid, execute(session, apply))
    assert sw.end == clock[0] + 60 and "description Reception" in sw.running
    assert client.post(route + "/confirm", json={}).is_success
    confirm = exchange(first, uid)
    assert not exchange(first, uid, execute(session, confirm))
    assert client.get(route).json()["state"] == "confirmed"


def test_nexus_description_check():
    from wizard_commands import compile_lines

    lines = compile_lines(
        "description", "nxos", {"description": "Phone"}, ["Eth1/1"], {}
    )
    assert lines == ["interface Ethernet1/1", " description Phone"]
    guard_device.matches_delta(
        "interface Ethernet1/1\n  description Phone", {"lines": lines}
    )


def test_remote_native_vlan(client, branch):
    uid, clock, sw, pair, folder = branch
    sw.running = sw.baseline = (
        sw.baseline + "interface GigabitEthernet2\n switchport mode trunk\n"
    )
    path = folder / "guard-grants.json"
    grant = json.loads(path.read_text())
    grant[uid]["workflows"] = ["port_vlan"]
    path.write_text(json.dumps(grant))
    first = connectors.authenticate("one", pair["code"])
    assert not exchange(first, uid)
    session = site_guard.Session(folder)
    intent = {
        "kind": "port_vlan",
        "site": "sandbox",
        "members": {uid: ["Gi2"]},
        "fields": {"mode": "trunk", "native": "45", "tagged": ""},
    }
    plan = client.post("/change-plans", json=intent).json()
    assert not sw.commands
    job = client.post("/changeguard", json=dict(intent, approve=plan["digest"])).json()
    route = "/changeguard/" + job["id"]
    preflight = exchange(first, uid)
    apply = exchange(first, uid, execute(session, preflight))
    assert not exchange(first, uid, execute(session, apply))
    assert sw.end == clock[0] + 60 and "switchport trunk native vlan 45" in sw.running
    assert client.post(route + "/confirm", json={}).is_success
    assert not exchange(first, uid, execute(session, exchange(first, uid)))
    assert client.get(route).json()["state"] == "confirmed"
