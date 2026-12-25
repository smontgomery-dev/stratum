"""Read-only enrollment checks. No connections to real equipment."""

import asyncio
import json
from contextlib import asynccontextmanager
from types import SimpleNamespace

import httpx
import pytest

from test_app import device, login
from test_platforms import rest_fixtures

PATH = "/devices/test-connection"
CHECK = {k: v for k, v in device.items() if k != "name"} | {"platform": "nxos"}


def test_worker_check(client, monkeypatch):
    import connection_checks as checks
    import db
    from drivers import ConnectionMonitor

    login(client)
    calls = []

    def responder(request):
        cmd = json.loads(request.content)["ins_api"]["input"]
        calls.append(cmd)
        assert request.url.host == device["address"]
        assert request.headers["authorization"].startswith("Basic ")
        if len(calls) == 2:
            return httpx.Response(401, text="do not expose fixture-secret")
        body = {
            "chassis_id": "N9K-lab",
            "proc_board_id": "SIM-23",
            "kickstart_ver_str": "10.3(4)",
            "host_name": "fixture-secret",
            "junk": "private metadata",
        }
        return httpx.Response(
            200,
            json={"ins_api": {"outputs": {"output": {"code": "200", "body": body}}}},
        )

    monkeypatch.setattr(
        checks,
        "ConnectionMonitor",
        lambda p: ConnectionMonitor(p, httpx.MockTransport(responder)),
    )
    original = checks.schedule

    def schedule(*args):
        uid = original(*args)
        with db.engine.connect() as c:
            sealed = db.run(
                c, "SELECT request_body FROM connection_checks"
            ).scalar_one()
            assert "fixture-secret" not in sealed and "192.0.2.20" not in sealed
        monkeypatch.setenv("COLLECTOR", "wrong-pool")
        assert not asyncio.run(checks.once())
        monkeypatch.setenv("COLLECTOR", "local")
        assert asyncio.run(checks.once())
        assert not asyncio.run(checks.once())
        with db.engine.connect() as c:
            row = db.run(c, "SELECT request_body,result FROM connection_checks").one()
            assert row.request_body is None and "fixture-secret" not in row.result
        return uid

    monkeypatch.setattr(checks, "schedule", schedule)
    response = client.post(PATH, json=CHECK)
    assert response.json() == {
        "status": "online",
        "model": "N9K-lab",
        "serial": "SIM-23",
        "release": "10.3(4)",
        "hostname": None,
        "polled_from": {"connector": None, "address": None},
    }
    failure = client.post(PATH, json=CHECK)
    assert (
        failure.json()["status"] == "error" and "Authentication failed" in failure.text
    )
    assert calls == ["show version", "show version"]
    assert not client.get("/inventory").json()["devices"]
    with db.engine.connect() as c:
        for table in ("sites", "samples", "connection_checks", "devices"):
            assert db.run(c, "SELECT count(*) FROM " + table).scalar_one() == 0
    audit = client.get("/audit").text
    assert "test connection" in audit
    for private in ("fixture-secret", "SIM-23", "private metadata"):
        assert private not in audit + failure.text
    assert client.post("/devices", json=device).is_success
    assert client.post(PATH, json=CHECK).status_code == 409


def test_scoped_connection(client, monkeypatch):
    import connection_checks as checks
    import db

    login(client, "viewer")
    assert client.post(PATH, json=CHECK).status_code == 403
    login(client)
    assert client.post(PATH, json={**CHECK, "address": "127.0.0.1"}).status_code == 422
    assert client.post(PATH, json={**CHECK, "platform": "c9800"}).status_code == 422
    assert (
        client.post(
            PATH, json=CHECK, headers={"X-Stratum-Organization": "wrong"}
        ).status_code
        == 403
    )
    assert client.post(PATH, json=CHECK, headers={"X-Stratum": ""}).status_code == 403
    assert client.post(
        "/organizations/current", json={"name": "Test", "networks": "192.0.2.0/24"}
    ).is_success
    assert client.post(
        "/sites", json={"name": "West", "networks": "192.0.2.0/25"}
    ).is_success
    assert client.post(
        "/members",
        json={
            "username": "west",
            "password": "only-for-testing",
            "site": "West",
            "role": "admin",
        },
    ).is_success
    login(client, "west")
    assert client.post(PATH, json=CHECK).status_code == 403
    assert (
        client.post(
            PATH, json={**CHECK, "site": "West", "address": "192.0.2.191"}
        ).status_code
        == 422
    )
    monkeypatch.setattr(checks, "WAIT_FOR_WORKER", 0)
    assert client.post(PATH, json={**CHECK, "site": "West"}).status_code == 504
    with db.engine.connect() as c:
        assert db.run(c, "SELECT count(*) FROM connection_checks").scalar_one() == 0


@pytest.mark.parametrize(
    "key,model,serial,release",
    [
        ("eos", "DCS-LAB", "E-1", "4.32"),
        ("iosxe", "C9300", "SIM-77", "17.12"),
        ("sonic", "LAB-48", "LAB-725", "SONiC-lab"),
        ("ios", "WS-C2960", "SIM-34", "15.2(7)E"),
    ],
)
def test_monitor_profiles(monkeypatch, tmp_path, key, model, serial, release):
    import drivers

    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    monkeypatch.delenv("DEVICE_CA", raising=False)
    monkeypatch.delenv("NX_CA", raising=False)
    pins = tmp_path / "known_hosts"
    pins.touch()
    monkeypatch.setenv("DEVICE_KNOWN_HOSTS", str(pins))

    def respond(request):
        if key == "eos":
            assert json.loads(request.content)["params"]["cmds"] == ["show version"]
            return httpx.Response(
                200,
                json={
                    "id": 1,
                    "result": [
                        {"modelName": model, "serialNumber": serial, "version": release}
                    ],
                },
            )
        path = request.url.path.removeprefix("/restconf/data/")
        assert "interfaces" not in path
        return httpx.Response(200, json=rest_fixtures()[path])

    @asynccontextmanager
    async def fake_ssh(host, **options):
        assert options["known_hosts"] == str(pins)

        async def run(command, **kwargs):
            assert command == "show version"
            return SimpleNamespace(
                stdout=f"Cisco IOS Software, C2960 Software, Version {release}, RELEASE\nModel number : {model}\nSystem serial number : {serial}"
            )

        yield SimpleNamespace(run=run)

    monkeypatch.setattr(drivers.asyncssh, "connect", fake_ssh)
    driver = drivers.ConnectionMonitor(key, httpx.MockTransport(respond))
    data = asyncio.run(driver.collect(device["address"], "tester", "fixture-secret"))
    assert data["status"] == "online"
    assert (data["model"], data["serial"], data["release"]) == (model, serial, release)


def test_partial_identity(monkeypatch):
    from drivers import ConnectionMonitor

    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    monkeypatch.delenv("DEVICE_CA", raising=False)
    monkeypatch.delenv("NX_CA", raising=False)

    def reply(request):
        if request.url.path.endswith("/hostname"):
            return httpx.Response(200, json={"openconfig-system:hostname": "edge-lab"})
        return httpx.Response(404)

    monitor = ConnectionMonitor("sonic", httpx.MockTransport(reply))
    report = asyncio.run(monitor.collect(device["address"], "tester", "fixture-secret"))
    assert report["status"] == "partial" and report["hostname"] == "edge-lab"
    assert report["model"] is report["serial"] is report["release"] is None


def test_networks_are_read_as_people_type_them(client):
    login(client)
    assert client.post(
        "/organizations/current", json={"name": "Test", "networks": "192.0.2.0/24"}
    ).is_success
    # An address inside the network, spaces instead of commas, and a repeat.
    typed = "192.0.2.10/26 192.0.2.64/26,  192.0.2.0/26"
    assert client.post("/sites", json={"name": "West", "networks": typed}).is_success
    import db

    with db.engine.connect() as c:
        stored = db.run(c, "SELECT networks FROM sites WHERE name='West'").scalar()
    assert stored == "192.0.2.0/26, 192.0.2.64/26"
    # The entry that is wrong is named.
    bad = client.post(
        "/sites", json={"name": "East", "networks": "192.0.2.128/26, ten"}
    )
    assert bad.status_code == 422
    assert bad.json()["detail"].startswith("ten is not an IPv4 network")
