"""Sanitized fixtures. No DNS or live switch traffic."""

import asyncio
import json

import httpx
import pytest

from test_app import device, login

TENANT = "X-Stratum-Organization"
TEST_PASS = "only-for-testing"


def test_classic_ios(client, monkeypatch, tmp_path):
    from types import SimpleNamespace

    import drivers
    import poll

    calls = []
    login(client)
    client.post("/devices", json=dict(device, platform="ios")).raise_for_status()
    monkeypatch.delenv("DEVICE_KNOWN_HOSTS", raising=False)
    driver = drivers.ClassicCatalyst()
    blocked = asyncio.run(driver.collect(device["address"], "mock", "fixture-secret"))
    assert blocked["status"] == "error"
    hosts = tmp_path / "known_hosts"
    hosts.touch()
    monkeypatch.setenv("DEVICE_KNOWN_HOSTS", str(hosts))

    class FakeSession:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def run(self, command, **options):
            calls.append(command)
            outputs = {
                "show version": "Cisco IOS Software, C2960 Software, Version 15.2(7)E, RELEASE\nlab uptime is 1 day\nModel number : WS-C2960\nSystem serial number : DEMO",
                "show interfaces status": "Port      Name               Status       Vlan       Duplex  Speed Type\nGi1/0/1   Server lab         connected    12         a-full  a-1000 10/100/1000BaseTX",
            }
            return SimpleNamespace(stdout=outputs[command])

    def open_session(address, **options):
        assert address == device["address"] and options["known_hosts"] == str(hosts)
        assert options["port"] == 22 and options["config"] is None
        return FakeSession()

    monkeypatch.setattr(drivers.asyncssh, "connect", open_session)
    assert asyncio.run(poll.once())
    latest = client.get("/inventory").json()["devices"][0]["latest"]
    # The last one is the first of the cable readings; it fails here without harm.
    assert calls == [
        "show version",
        "show interfaces status",
        "show interfaces counters errors",
    ]
    assert (
        latest["release"] == "15.2(7)E"
        and latest["ports"][0]["description"] == "Server lab"
    )
    assert latest["ports"][0]["state"] == "connected"
    with pytest.raises(ValueError):
        driver.interfaces("--More--")


@pytest.mark.parametrize("client", ["legacy"], indirect=True)
def test_upgrade(client):
    import db

    db.init()
    login(client, "legacy")
    result = client.get("/inventory").json()
    assert result["user"]["tenant"] == "default"
    assert result["devices"][0]["platform"] == "nxos"
    assert result["sites"][0]["name"] == "Campus"
    assert client.get("/devices/old/history").json() == [{}]
    with db.engine.connect() as c:
        assert (
            db.vault().decrypt(
                db.run(c, "SELECT secret FROM devices").scalar_one().encode()
            )
            == b"[]"
        )


def rest_fixtures():
    return {
        "Cisco-IOS-XE-poe-oper:poe-oper-data/poe-module": {
            "Cisco-IOS-XE-poe-oper:poe-module": [
                {"module": 1, "available-power": "740.0", "used-power": "412.5"}
            ]
        },
        "Cisco-IOS-XE-native:native/hostname": {
            "Cisco-IOS-XE-native:hostname": "campus-lab"
        },
        "Cisco-IOS-XE-native:native/version": {"Cisco-IOS-XE-native:version": "17.12"},
        "Cisco-IOS-XE-device-hardware-oper:device-hardware-data/device-hardware/device-inventory": {
            "Cisco-IOS-XE-device-hardware-oper:device-inventory": [
                {
                    "hw-type": "hw-type-chassis",
                    "part-number": "C9300",
                    "serial-number": "SIM-77",
                }
            ]
        },
        "Cisco-IOS-XE-device-hardware-oper:device-hardware-data/device-hardware/device-system-data": {
            "Cisco-IOS-XE-device-hardware-oper:device-system-data": {
                "current-time": "2026-12-19T04:00:00+00:00",
                "boot-time": "2026-12-12T04:00:00+00:00",
            }
        },
        "Cisco-IOS-XE-interfaces-oper:interfaces": {
            "Cisco-IOS-XE-interfaces-oper:interfaces": {
                "interface": [
                    {
                        "name": "GigabitEthernet1/0/1",
                        "oper-status": "if-oper-state-ready",
                        "speed": "1000000000",
                        "description": "Lab",
                    }
                ]
            }
        },
        "openconfig-system:system/config/hostname": {
            "openconfig-system:hostname": "sonic-lab"
        },
        "openconfig-system:system/state/software-version": {
            "openconfig-system:software-version": "SONiC-lab"
        },
        "openconfig-platform:components/component": {
            "openconfig-platform:component": [
                {
                    "state": {
                        "type": "openconfig-platform-types:CHASSIS",
                        "part-no": "LAB-48",
                        "serial-no": "LAB-725",
                    }
                },
                {"state": {"type": "FAN", "serial-no": "FAN-1"}},
            ]
        },
        "openconfig-interfaces:interfaces": {
            "openconfig-interfaces:interfaces": {
                "interface": [
                    {
                        "name": "Ethernet0",
                        "state": {"oper-status": "UP", "description": "Lab"},
                        "openconfig-if-ethernet:ethernet": {
                            "state": {
                                "port-speed": "openconfig-if-ethernet:SPEED_100GB"
                            }
                        },
                    }
                ]
            }
        },
    }


@pytest.mark.parametrize(
    "platform,rate", [("eos", "10G"), ("iosxe", "1G"), ("sonic", "100G")]
)
def test_driver(client, monkeypatch, platform, rate):
    import poll

    login(client)
    uid = client.post("/devices", json=dict(device, platform=platform)).json()["id"]
    calls = []
    partial = False

    def reply(request):
        assert request.url.host == "192.0.2.20" and request.url.scheme == "https"
        if platform == "eos":
            assert request.method == "POST" and request.url.path == "/command-api"
            payload = json.loads(request.content)
            assert payload["method"] == "runCmds" and payload["params"]["version"] == 1
            (command,) = payload["params"]["cmds"]
            calls.append(command)
            response = {
                "show version": {
                    "modelName": "DCS-LAB",
                    "version": "4.30",
                    "serialNumber": "SIM-1",
                },
                "show interfaces status": {
                    "interfaceStatuses": {
                        "Ethernet1": {
                            "linkStatus": "connected",
                            "bandwidth": 10000000000,
                            "description": "Lab",
                            "vlanInformation": {"vlanId": 20},
                        }
                    }
                },
            }[command]
            if partial and command == "show interfaces status":
                return httpx.Response(200, json={"error": {"message": "unavailable"}})
            return httpx.Response(200, json={"id": 1, "result": [response]})
        assert (
            request.method == "GET"
            and request.headers["accept"] == "application/yang-data+json"
        )
        path = request.url.path.removeprefix("/restconf/data/")
        calls.append(path)
        if partial and "interfaces" in path:
            return httpx.Response(404)
        if path not in rest_fixtures():
            return httpx.Response(404)
        return httpx.Response(200, json=rest_fixtures()[path])

    implementation = poll.DRIVERS[platform]
    monkeypatch.setitem(
        poll.DRIVERS, platform, lambda: implementation(httpx.MockTransport(reply))
    )
    assert asyncio.run(poll.once())
    d = client.get("/inventory").json()["devices"][0]
    assert d["platform"] == platform and d["latest"]["status"] == "online"
    p = d["latest"]["ports"][0]
    assert (
        p["speed"] == rate and p["description"] == "Lab" and p["state"] == "connected"
    )
    # With the reads of cables and optics: three, two and one (drivers.LinkMonitor).
    assert len(calls) == {"eos": 5, "iosxe": 14, "sonic": 6}[platform]
    assert (
        d["latest"]["model"]
        == {"eos": "DCS-LAB", "iosxe": "C9300", "sonic": "LAB-48"}[platform]
    )
    assert d["latest"].get("poe") == (
        [{"unit": "1", "used": 412.5, "budget": 740.0}] if platform == "iosxe" else None
    )
    # IOS XE reads uptime from device-system-data on the device clock.
    assert d["latest"]["uptime_seconds"] == (7 * 86400 if platform == "iosxe" else None)
    partial = True
    client.post(f"/devices/{uid}/refresh")
    assert asyncio.run(poll.once())
    value = client.get("/inventory").json()["devices"][0]["latest"]
    assert value["status"] == "partial" and value["ports"] is None


def junos(value):
    return [{"data": value}]


def junos_fixtures(members=1):
    software = {
        "host-name": junos("campus-ex-01"),
        "product-model": junos("ex4300-48p"),
        "junos-version": junos("23.4R2-S3"),
    }
    if members == 1:
        version = {"software-information": [software]}
    else:
        version = {
            "multi-routing-engine-results": [
                {
                    "multi-routing-engine-item": [
                        {
                            "re-name": junos(f"fpc{i}"),
                            "software-information": [software],
                        }
                        for i in range(members)
                    ]
                }
            ]
        }
    return {
        "get-software-information": version,
        "get-system-uptime-information": {
            "system-uptime-information": [
                {
                    "system-booted-time": [
                        {
                            "time-length": [
                                {
                                    "data": "1w0d 00:00",
                                    "attributes": {"junos:seconds": "604800"},
                                }
                            ]
                        }
                    ]
                }
            ]
        },
        "get-chassis-inventory": {
            "chassis-inventory": [
                {
                    "chassis": [
                        {
                            "name": junos("Chassis"),
                            "serial-number": junos("SIM-JN-01"),
                            "description": junos("EX4300-48P"),
                        }
                    ]
                }
            ]
        },
        "get-interface-information": {
            "interface-information": [
                {
                    "physical-interface": [
                        {
                            "name": junos("\nge-0/0/0\n"),
                            "admin-status": junos("up"),
                            "oper-status": junos("up"),
                            "description": junos("Lab"),
                            "speed": junos("1000mbps"),
                        },
                        {
                            "name": junos("ge-0/0/1"),
                            "admin-status": junos("down"),
                            "oper-status": junos("down"),
                            "speed": junos("Auto"),
                        },
                        {
                            "name": junos("xe-0/2/0"),
                            "admin-status": junos("up"),
                            "oper-status": junos("down"),
                            "speed": junos("10Gbps"),
                        },
                        # Internal interfaces never reach samples.
                        {"name": junos("lo0"), "oper-status": junos("up")},
                        {"name": junos("vme"), "oper-status": junos("up")},
                    ]
                }
            ]
        },
    }


def test_junos_driver(client, monkeypatch):
    import drivers
    import poll

    login(client)
    uid = client.post("/devices", json=dict(device, platform="junos")).json()["id"]
    calls = []
    partial = False

    def reply(request):
        assert request.url.host == "192.0.2.20" and request.url.scheme == "https"
        assert request.url.port == 3443 and request.method == "GET"
        assert request.headers["accept"] == "application/json"
        name = request.url.path.removeprefix("/rpc/")
        calls.append(name)
        if partial and name == "get-interface-information":
            return httpx.Response(403)
        if name not in junos_fixtures():
            return httpx.Response(403)
        return httpx.Response(200, json=junos_fixtures()[name])

    monkeypatch.setitem(
        poll.DRIVERS, "junos", lambda: drivers.Junos(httpx.MockTransport(reply))
    )
    assert asyncio.run(poll.once())
    d = client.get("/inventory").json()["devices"][0]
    latest = d["latest"]
    assert d["platform"] == "junos" and latest["status"] == "online"
    assert latest["uptime_seconds"] == 604800
    assert (
        latest["hostname"],
        latest["model"],
        latest["serial"],
        latest["release"],
    ) == (
        "campus-ex-01",
        "EX4300-48P",
        "SIM-JN-01",
        "23.4R2-S3",
    )
    assert calls == [
        "get-software-information",
        "get-system-uptime-information",
        "get-chassis-inventory",
        "get-interface-information",
        "get-lldp-neighbors-information",
        "get-ethernet-switching-table-information",
        "get-arp-table-information",
    ]
    assert latest["ports"] == [
        {
            "port": "ge-0/0/0",
            "state": "connected",
            "speed": "1G",
            "description": "Lab",
            "vlan": None,
        },
        {
            "port": "ge-0/0/1",
            "state": "disabled",
            "speed": None,
            "description": None,
            "vlan": None,
        },
        {
            "port": "xe-0/2/0",
            "state": "down",
            "speed": "10G",
            "description": None,
            "vlan": None,
        },
    ]
    partial = True
    client.post(f"/devices/{uid}/refresh")
    assert asyncio.run(poll.once())
    value = client.get("/inventory").json()["devices"][0]["latest"]
    assert value["status"] == "partial" and value["ports"] is None


def test_junos_identity(monkeypatch):
    import drivers

    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")

    def transport(members, inventory=200):
        def reply(request):
            name = request.url.path.removeprefix("/rpc/")
            if name == "get-chassis-inventory" and inventory != 200:
                return httpx.Response(inventory)
            return httpx.Response(200, json=junos_fixtures(members)[name])

        return httpx.MockTransport(reply)

    check = drivers.ConnectionMonitor("junos", transport(1))
    result = asyncio.run(check.collect("192.0.2.20", "mock", TEST_PASS))
    assert result == {
        "model": "EX4300-48P",
        "serial": "SIM-JN-01",
        "release": "23.4R2-S3",
        "hostname": "campus-ex-01",
        "status": "online",
    }
    # A Virtual Chassis reports one software block per member. Keep shared values only.
    stack = drivers.ConnectionMonitor("junos", transport(2, inventory=403))
    result = asyncio.run(stack.collect("192.0.2.20", "mock", TEST_PASS))
    assert result["model"] is None and result["serial"] is None
    assert result["release"] == "23.4R2-S3" and result["status"] == "partial"
    denied = drivers.ConnectionMonitor(
        "junos", httpx.MockTransport(lambda request: httpx.Response(401))
    )
    result = asyncio.run(denied.collect("192.0.2.20", "mock", TEST_PASS))
    assert result["status"] == "error" and "Authentication" in result["reason"]
    assert drivers.junos_speed("100mbps") == "100M"
    assert drivers.junos_speed("40Gbps") == "40G"
    assert drivers.junos_speed("Unlimited") is None


def os10_fixtures(state_tree=True):
    # Sanitized, synthetic OS10 RESTCONF replies. Names follow ietf-interfaces.
    rows = [
        {
            "name": "ethernet1/1/1",
            "admin-status": "up",
            "oper-status": "up",
            "speed": "25000000000",
            "description": "Uplink",
        },
        {"name": "ethernet1/1/2", "admin-status": "down", "oper-status": "down"},
        {
            "name": "ethernet1/1/49:1",
            "admin-status": "up",
            "oper-status": "down",
            "speed": 100000000000,
        },
        {"name": "port-channel10", "admin-status": "up", "oper-status": "up"},
        {"name": "mgmt1/1/1", "admin-status": "up", "oper-status": "up"},
        {"name": "vlan1", "admin-status": "up", "oper-status": "up"},
    ]
    config = [{"name": r["name"], "enabled": r["admin-status"] == "up"} for r in rows]
    return {
        "dell-system-software:system-sw-state/sw-version": {
            "dell-system-software:sw-version": {
                "sw-version": "10.5.6.2",
                "sw-name": "Dell SmartFabric OS10 Enterprise",
                "sw-platform": "S5248F-ON",
            }
        },
        "dell-system:system/hostname": {"dell-system:hostname": "dc1-leaf-dell-01"},
        "ietf-interfaces:interfaces-state": (
            {"ietf-interfaces:interfaces-state": {"interface": rows}}
            if state_tree
            else None
        ),
        "ietf-interfaces:interfaces": {
            "ietf-interfaces:interfaces": {
                "interface": config
                if state_tree
                else [{**r, "enabled": r["admin-status"] == "up"} for r in rows]
            }
        },
    }


def test_os10_driver(client, monkeypatch):
    import drivers
    import poll

    login(client)
    uid = client.post("/devices", json=dict(device, platform="os10")).json()["id"]
    calls = []
    mode = {"state_tree": True, "denied": False}

    def reply(request):
        assert request.url.host == "192.0.2.20" and request.url.scheme == "https"
        assert request.url.port is None and request.method == "GET"
        assert request.headers["accept"] == "application/json"
        path = request.url.path.removeprefix("/restconf/data/")
        calls.append(path)
        if mode["denied"] and path.startswith("ietf-interfaces"):
            return httpx.Response(403)
        body = os10_fixtures(mode["state_tree"])[path]
        return httpx.Response(200, json=body) if body else httpx.Response(404)

    monkeypatch.setitem(
        poll.DRIVERS, "os10", lambda: drivers.DellOS10(httpx.MockTransport(reply))
    )
    assert asyncio.run(poll.once())
    d = client.get("/inventory").json()["devices"][0]
    latest = d["latest"]
    assert d["platform"] == "os10" and latest["status"] == "online"
    assert (
        latest["hostname"],
        latest["model"],
        latest["serial"],
        latest["release"],
    ) == (
        "dc1-leaf-dell-01",
        "S5248F-ON",
        None,
        "10.5.6.2",
    )
    assert calls == [
        "dell-system-software:system-sw-state/sw-version",
        "dell-system:system/hostname",
        "ietf-interfaces:interfaces-state",
        "ietf-interfaces:interfaces-state",  # error counters (drivers.LinkMonitor)
    ]
    assert [(p["port"], p["state"], p["speed"]) for p in latest["ports"]] == [
        ("ethernet1/1/1", "connected", "25G"),
        ("ethernet1/1/2", "disabled", None),
        ("ethernet1/1/49:1", "down", "100G"),
        ("port-channel10", "connected", None),
    ]
    assert latest["ports"][0]["description"] == "Uplink"
    # NMDA servers return oper-status in the interfaces tree only.
    mode["state_tree"] = False
    calls.clear()
    client.post(f"/devices/{uid}/refresh")
    assert asyncio.run(poll.once())
    value = client.get("/inventory").json()["devices"][0]["latest"]
    assert value["status"] == "online" and len(value["ports"]) == 4
    assert calls[-2:] == [
        "ietf-interfaces:interfaces-state",
        "ietf-interfaces:interfaces",
    ]
    mode["denied"] = True
    client.post(f"/devices/{uid}/refresh")
    assert asyncio.run(poll.once())
    value = client.get("/inventory").json()["devices"][0]["latest"]
    assert value["status"] == "partial" and value["ports"] is None


def test_os10_identity(monkeypatch):
    import drivers

    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")

    def transport(hostname=200):
        def reply(request):
            path = request.url.path.removeprefix("/restconf/data/")
            if path == "dell-system:system/hostname" and hostname != 200:
                return httpx.Response(hostname)
            return httpx.Response(200, json=os10_fixtures()[path])

        return httpx.MockTransport(reply)

    result = asyncio.run(
        drivers.ConnectionMonitor("os10", transport()).collect(
            "192.0.2.20", "mock", TEST_PASS
        )
    )
    # The service tag is not in the version reply, so the check is partial.
    assert result == {
        "model": "S5248F-ON",
        "serial": None,
        "release": "10.5.6.2",
        "hostname": "dc1-leaf-dell-01",
        "status": "partial",
    }
    result = asyncio.run(
        drivers.ConnectionMonitor("os10", transport(403)).collect(
            "192.0.2.20", "mock", TEST_PASS
        )
    )
    assert result["hostname"] is None and result["release"] == "10.5.6.2"
    denied = drivers.ConnectionMonitor(
        "os10", httpx.MockTransport(lambda request: httpx.Response(401))
    )
    result = asyncio.run(denied.collect("192.0.2.20", "mock", TEST_PASS))
    assert result["status"] == "error" and "Authentication" in result["reason"]
    missing = drivers.ConnectionMonitor(
        "os10", httpx.MockTransport(lambda request: httpx.Response(404))
    )
    result = asyncio.run(missing.collect("192.0.2.20", "mock", TEST_PASS))
    assert result["status"] == "error" and "endpoint" in result["reason"]


def test_tenant_boundaries(client, monkeypatch):
    import poll

    monkeypatch.setenv("COLLECTOR", "local")
    login(client)
    first = client.post("/devices", json=device).json()["id"]
    poll.record(poll.claim(), {"status": "online", "serial": "private"})
    org = {"name": "Second", "networks": "192.0.2.0/24"}
    assert client.post("/organizations", json=org).status_code == 409
    tenant = client.post("/organizations", json=dict(org, collector="east")).json()[
        "id"
    ]
    client.headers[TENANT] = tenant
    assert not client.get("/inventory").json()["devices"]
    second = client.post("/devices", json=dict(device, platform="eos")).json()["id"]
    assert not poll.claim()
    monkeypatch.setenv("COLLECTOR", "east")
    job = poll.claim()
    assert job["id"] == second and job["platform"] == "eos"
    poll.record(job, {"status": "partial"})
    assert client.post(
        "/members",
        json={"username": "regional", "role": "admin", "password": TEST_PASS},
    ).is_success
    login(client, "regional")
    inventory = client.get("/inventory").json()
    assert [d["id"] for d in inventory["devices"]] == [second]
    assert len(inventory["user"]["organizations"]) == 1
    assert client.get(f"/devices/{first}/history").json() == []
    assert client.post(f"/devices/{first}/refresh").status_code == 409
    assert (
        client.post(f"/devices/{first}/site", json={"name": "sandbox"}).status_code
        == 404
    )
    assert not sum(b["online"] for b in client.get("/activity").json()["buckets"])
    assert first not in client.get("/audit").text
    # An organization administrator sees only their own organization's accounts.
    assert client.get("/members").json() == [
        {
            "username": "regional",
            "access": "full",
            "sites": [],
            "tags": [],
            "role": "admin",
            "site": None,
        }
    ]
    assert client.post("/organizations", json=org).status_code == 403
    client.headers[TENANT] = "default"
    for path in ("inventory", "activity", "audit", f"devices/{first}/history"):
        assert client.get("/" + path).status_code == 403
    del client.headers[TENANT]
    assert client.get("/inventory").json()["user"]["tenant"] == tenant
    login(client)
    client.headers[TENANT] = tenant
    assert client.post("/members/revoke?username=regional").is_success
    assert (
        client.post(
            "/login", json={"username": "regional", "password": TEST_PASS}
        ).status_code
        == 401
    )


def test_site_access(client):
    import poll

    login(client)
    assert client.post(
        "/organizations/current", json={"name": "HQ", "networks": "192.0.2.0/24"}
    ).is_success
    assert client.post(
        "/sites", json={"name": "West", "networks": "192.0.2.0/25"}
    ).is_success
    assert (
        client.post(
            "/sites", json={"name": "Bad", "networks": "192.0.2.0/26"}
        ).status_code
        == 409
    )
    other = client.post(
        "/devices", json=dict(device, site="East", address="192.0.2.140")
    ).json()["id"]
    poll.record(poll.claim(), {"status": "online"})
    member = {
        "username": "site-admin",
        "site": "West",
        "role": "admin",
        "password": TEST_PASS,
    }
    assert client.post("/members", json=member).is_success
    assert client.post("/sites/remove", json={"name": "West"}).status_code == 409
    assert client.post(
        "/sites?original=West", json={"name": "North", "networks": "192.0.2.0/25"}
    ).is_success
    login(client, "site-admin")
    result = client.get("/inventory").json()
    assert not result["devices"] and [s["name"] for s in result["sites"]] == ["North"]
    assert client.post("/devices", json=dict(device, site="East")).status_code == 403
    assert (
        client.post(
            "/devices", json=dict(device, site="North", address="192.0.2.250")
        ).status_code
        == 422
    )
    assert client.post(
        "/devices", json=dict(device, name="test", site="North")
    ).is_success
    assert client.post("/sites", json={"name": "secret"}).status_code == 403
    assert client.get(f"/devices/{other}/history").json() == []
    assert client.post(f"/devices/{other}/refresh").status_code == 409
    assert other not in client.get("/audit").text
    assert not sum(
        b["online"] for b in client.get("/activity?site=East").json()["buckets"]
    )
    login(client)
    assert client.post("/sites", json={"name": "Spare"}).is_success
    assert client.post(f"/devices/{other}/site", json={"name": "Spare"}).is_success
    assert client.post("/sites/remove", json={"name": "East"}).is_success
    assert (
        client.post("/devices", json=dict(device, platform="other")).status_code == 422
    )
