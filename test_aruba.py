"""HPE Aruba AOS-CX and AOS-S. Sanitized, synthetic replies through MockTransport only."""

import asyncio
import base64
import json
import re

import httpx

from remote_results import normalize
from test_app import device, login

TEST_PASS = "only-for-testing"
MAC = "aa:bb:cc:00:00:01"
PEER = "aa:bb:cc:00:00:99"


def cx_fixtures():
    # Shapes follow the AOS-CX v10.08 schema: collections keyed by name, URIs as references.
    uri = "/rest/v10.08/system/interfaces/"
    return {
        "/system": {
            "hostname": "campus-cx-01",
            "platform_name": "6300",
            "software_version": "FL.10.13.1050",
        },
        "/system/subsystems/chassis,1": {
            "product_info": {
                "product_name": "6300M 48G CL4 PoE 4SFP56 Switch",
                "serial_number": "SIM-CX-0001",
                "part_number": "JL661A",
            }
        },
        "/system/interfaces": {
            "1/1/1": {
                "name": "1/1/1",
                "admin_state": "up",
                "link_state": "up",
                "link_speed": 1000000000,
                "description": "Reception",
                "vlan_mode": "access",
                "vlan_tag": {"10": "/rest/v10.08/system/vlans/10"},
            },
            "1/1/2": {
                "name": "1/1/2",
                "admin_state": "down",
                "link_state": "down",
                "link_speed": 1000000000,
            },
            "1/1/49": {
                "name": "1/1/49",
                "admin_state": "up",
                "link_state": "up",
                "link_speed": 25000000000,
                "vlan_mode": "native-untagged",
                "description": "Core uplink",
            },
            "lag1": {"name": "lag1", "admin_state": "up", "link_state": "down"},
            "vlan10": {"name": "vlan10", "admin_state": "up", "link_state": "up"},
            "loopback0": {"name": "loopback0", "admin_state": "up"},
        },
        "/system/interfaces/*/lldp_neighbors": {
            "1/1/49": {
                f"{PEER},Ethernet1/7": {
                    "chassis_id": PEER,
                    "port_id": "Ethernet1/7",
                    "interface": {"1/1/49": uri + "1%2F1%2F49"},
                    "neighbor_info": {
                        "chassis_name": "core-01",
                        "chassis_description": "Cisco Nexus 9300",
                        "port_description": "Ethernet1/7",
                        "mgmt_ip_list": "192.0.2.1",
                        "chassis_capability_enabled": "Bridge, Router",
                    },
                }
            }
        },
        "/system/vlans/*/macs": {
            "10": {
                f"dynamic,{MAC}": {
                    "mac_addr": MAC,
                    "from": "dynamic",
                    "port": uri + "1%2F1%2F1",
                    "vlan": "/rest/v10.08/system/vlans/10",
                },
                "static,aa:bb:cc:00:00:02": {
                    "mac_addr": "aa:bb:cc:00:00:02",
                    "from": "static",
                    "port": uri + "1%2F1%2F1",
                },
            }
        },
        "/system/vrfs/*/neighbors": {
            "default": {
                "192.0.2.50,vlan10": {
                    "ip_address": "192.0.2.50",
                    "mac": MAC,
                    "port": uri + "vlan10",
                    "state": "reachable",
                }
            }
        },
        "/system/subsystems": {
            "chassis,1": {"poe_power": {"drawn_power": 412, "available_power": 740}},
            "chassis,2": {"poe_power": {}},
            "line_card,1/1": {"poe_power": {"drawn_power": 9, "available_power": 9}},
        },
        "/configs/running-config": "Current configuration:\n!\nhostname campus-cx-01\n"
        "user admin group administrators password ciphertext AQBapZ\n"
        "ntp server 192.0.2.123 iburst\nlogging 192.0.2.124\nssh server vrf mgmt\n"
        "interface 1/1/1\n    description Reception\n",
    }


def cx_transport(calls, mode=None):
    mode = mode if mode is not None else {}

    def reply(request):
        assert request.url.host == "192.0.2.20" and request.url.scheme == "https"
        assert (
            "password" not in str(request.url)
            and "authorization" not in request.headers
        )
        path = request.url.path.removeprefix("/rest/v10.08")
        calls.append((request.method, path))
        if path == "/login":
            assert request.method == "POST"
            assert (
                b"password=" + mode.get("password", TEST_PASS).encode()
                in request.content
            )
            if mode.get("reject"):
                return httpx.Response(401)
            return httpx.Response(200, headers={"Set-Cookie": "id=fixture; Secure"})
        if path == "/logout":
            return httpx.Response(200)
        assert request.method == "GET" and request.headers.get("cookie") == "id=fixture"
        if mode.get("denied") and path.startswith("/system/interfaces"):
            return httpx.Response(403)
        body = cx_fixtures()[path]
        if isinstance(body, str):
            assert request.headers["accept"] == "text/plain"
            return httpx.Response(200, text=body)
        return httpx.Response(200, json=body)

    return httpx.MockTransport(reply)


def test_aoscx_poll(client, monkeypatch):
    import drivers
    import poll

    login(client)
    uid = client.post("/devices", json=dict(device, platform="aoscx")).json()["id"]
    calls = []
    mode = {"password": device["password"]}
    monkeypatch.setitem(
        poll.DRIVERS,
        "aoscx",
        lambda: drivers.ArubaCX(cx_transport(calls, mode)),
    )
    assert asyncio.run(poll.once())
    d = client.get("/inventory").json()["devices"][0]
    latest = d["latest"]
    assert d["platform"] == "aoscx" and latest["status"] == "online"
    assert (
        latest["hostname"],
        latest["model"],
        latest["serial"],
        latest["release"],
    ) == (
        "campus-cx-01",
        "6300M 48G CL4 PoE 4SFP56 Switch",
        "SIM-CX-0001",
        "FL.10.13.1050",
    )
    assert [
        (p["port"], p["state"], p["speed"], p["vlan"]) for p in latest["ports"]
    ] == [
        ("1/1/1", "connected", "1G", "10"),
        ("1/1/2", "disabled", None, None),
        ("1/1/49", "connected", "25G", "trunk"),
        ("lag1", "down", None, None),
    ]
    assert latest["neighbors"] == [
        {
            "port": "1/1/49",
            "remote_name": "core-01",
            "remote_port": "Ethernet1/7",
            "remote_address": "192.0.2.1",
            "protocol": "LLDP",
            "platform": "Cisco Nexus 9300",
            "capabilities": ["bridge", "router"],
        }
    ]
    assert latest["learned_count"] == 1
    assert latest["poe"] == [{"unit": "1", "used": 412.0, "budget": 740.0}]
    assert next(p for p in latest["ports"] if p["port"] == "1/1/1")["mac_count"] == 1
    entries = client.get("/wired?device=" + uid).json()[uid]["entries"]
    assert entries == [
        {"port": "1/1/1", "mac": MAC, "vlan": 10, "name": None, "ip": "192.0.2.50"}
    ]
    # One session per poll, always closed.
    assert calls[0] == ("POST", "/login") and calls[-1] == ("POST", "/logout")
    assert sum(1 for c in calls if c[1] == "/login") == 1
    # Without interface read access the poll is partial and still logs out.
    mode["denied"] = True
    calls.clear()
    client.post(f"/devices/{uid}/refresh")
    assert asyncio.run(poll.once())
    value = client.get("/inventory").json()["devices"][0]["latest"]
    assert value["status"] == "partial" and value["ports"] is None
    assert calls[-1] == ("POST", "/logout")


def test_aoscx_identity_and_tables(monkeypatch):
    import drivers

    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    calls = []
    result = asyncio.run(
        drivers.ConnectionMonitor("aoscx", cx_transport(calls)).collect(
            "192.0.2.20", "mock", TEST_PASS
        )
    )
    assert result == {
        "model": "6300M 48G CL4 PoE 4SFP56 Switch",
        "serial": "SIM-CX-0001",
        "release": "FL.10.13.1050",
        "hostname": "campus-cx-01",
        "status": "online",
    }
    assert calls[-1] == ("POST", "/logout")
    rejected = asyncio.run(
        drivers.ConnectionMonitor("aoscx", cx_transport([], {"reject": True})).collect(
            "192.0.2.20", "mock", TEST_PASS
        )
    )
    assert rejected["status"] == "error" and "Authentication" in rejected["reason"]
    # Unqualified releases skip the tables and leave them unknown.
    raw = asyncio.run(
        drivers.observe(
            "aoscx",
            "192.0.2.20",
            ("mock", TEST_PASS),
            False,
            drivers.ArubaCX(cx_transport([])),
        )
    )
    checked = normalize(raw, "aoscx")
    assert checked["_learned"][0] == {
        "port": "1/1/1",
        "mac": MAC,
        "vlan": 10,
        "name": None,
        "ip": "192.0.2.50",
    }
    old = drivers.ArubaCX.RELEASE
    monkeypatch.setattr(drivers.ArubaCX, "RELEASE", re.compile("^99"))
    raw = asyncio.run(
        drivers.observe(
            "aoscx",
            "192.0.2.20",
            ("mock", TEST_PASS),
            False,
            drivers.ArubaCX(cx_transport([])),
        )
    )
    assert raw["neighbors"] is None and raw["_learned"] is None and raw["ports"]
    assert old.match("FL.10.08.1010") and old.match("PL.10.16.1001")
    assert not old.match("FL.10.07.0010")


def test_aoscx_configuration(monkeypatch):
    import config_reader

    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    calls = []
    result = {"status": "online", "release": "FL.10.13.1050"}
    asyncio.run(
        config_reader.capture(
            "aoscx", "192.0.2.20", ("mock", TEST_PASS), result, cx_transport(calls)
        )
    )
    config = result["_config"]
    assert "hostname campus-cx-01" in config and "ntp server 192.0.2.123" in config
    assert "AQBapZ" not in config and "[redacted]" in config
    assert ("GET", "/configs/running-config") in calls and calls[-1][1] == "/logout"
    import compliance_checks

    assert {"ntp", "logging", "ssh"} <= compliance_checks.suggest(
        "aoscx", config
    ).keys()


def aoss_fixtures():
    arp = (
        " IP ARP table\n\n  IP Address       MAC Address       Type    Port\n"
        "  ---------------  ----------------- ------- ----\n"
        "  192.0.2.60       aabbcc-000003     dynamic 3\n"
    )
    config = (
        "; JL256A Configuration Editor; Created on release #WC.16.11.0018\n"
        'hostname "access-ps-01"\nntp server 192.0.2.123\nlogging 192.0.2.124\n'
        'password manager sha256 "fixture"\ninterface 3\n   name "Printer"\n   exit\n'
    )
    return {
        "/system/status": {
            "name": "access-ps-01",
            "serial_number": "SIM-PS-0001",
            "firmware_version": "WC.16.11.0018",
            "product_model": "Aruba 2930F-48G-PoE+-4SFP+ Switch",
        },
        "/ports": {
            "port_element": [
                {"id": "1", "name": "", "is_port_enabled": True, "is_port_up": True},
                {"id": "2", "name": "", "is_port_enabled": False, "is_port_up": False},
                {
                    "id": "3",
                    "name": "Printer",
                    "is_port_enabled": True,
                    "is_port_up": True,
                },
                {
                    "id": "49",
                    "name": "Uplink",
                    "is_port_enabled": True,
                    "is_port_up": True,
                },
                {
                    "id": "Trk1",
                    "name": "",
                    "is_port_enabled": True,
                    "is_port_up": False,
                },
            ]
        },
        "/port-statistics": {
            "port_statistics_element": [
                {"id": "1", "port_speed_mbps": 100},
                {"id": "3", "port_speed_mbps": 1000},
                {"id": "49", "port_speed_mbps": 10000},
            ]
        },
        "/vlans-ports": {
            "vlan_port_element": [
                {"vlan_id": 20, "port_id": "3", "port_mode": "POM_UNTAGGED"},
                {"vlan_id": 1, "port_id": "49", "port_mode": "POM_UNTAGGED"},
                {"vlan_id": 20, "port_id": "49", "port_mode": "POM_TAGGED_STATIC"},
            ]
        },
        "/lldp/remote-device": {
            "lldp_remote_device_element": [
                {
                    "local_port": "49",
                    "chassis_id": "aa bb cc 00 00 98",
                    "port_id": "1/1/1",
                    "port_description": "1/1/1",
                    "system_name": "campus-cx-01",
                    "system_description": "Aruba JL661A 6300M FL.10.13.1050",
                    "remote_management_address": [
                        {"type": "AFM_IP4", "address": "192.0.2.20"}
                    ],
                    "capabilities_enabled": {
                        "bridge": True,
                        "router": True,
                        "wlan_access_point": False,
                    },
                }
            ]
        },
        "/mac-table": {
            "mac_table_entry_element": [
                {"mac_address": "aabbcc-000003", "port_id": "3", "vlan_id": 20}
            ]
        },
        "show arp": arp,
        "show running-config": config,
    }


def aoss_transport(calls, mode=None):
    mode = mode if mode is not None else {}

    def reply(request):
        assert (
            request.url.host == "192.0.2.20" and "authorization" not in request.headers
        )
        path = request.url.path.removeprefix("/rest/v7")
        calls.append((request.method, path))
        if path == "/login-sessions" and request.method == "POST":
            body = json.loads(request.content)
            assert body["password"] == mode.get("password", TEST_PASS)
            if mode.get("reject"):
                return httpx.Response(401, json={"message": "Authentication failed."})
            return httpx.Response(201, json={"cookie": "sessionId=fixture0123456789"})
        assert request.headers.get("cookie") == "sessionId=fixture0123456789"
        if path == "/login-sessions":
            assert request.method == "DELETE"
            return httpx.Response(204)
        if path == "/cli":
            cmd = json.loads(request.content)["cmd"]
            assert cmd in ("show arp", "show running-config")
            if mode.get("operator"):
                return httpx.Response(401)
            out = base64.b64encode(aoss_fixtures()[cmd].encode()).decode()
            return httpx.Response(
                200,
                json={
                    "cmd": cmd,
                    "status": "CCS_SUCCESS",
                    "result_base64_encoded": out,
                },
            )
        assert request.method == "GET"
        return httpx.Response(200, json=aoss_fixtures()[path])

    return httpx.MockTransport(reply)


def test_aoss_poll(client, monkeypatch):
    import drivers
    import poll

    login(client)
    client.post("/devices", json=dict(device, platform="aoss")).raise_for_status()
    calls = []
    monkeypatch.setitem(
        poll.DRIVERS,
        "aoss",
        lambda: drivers.ArubaOS(
            aoss_transport(calls, {"password": device["password"]})
        ),
    )
    assert asyncio.run(poll.once())
    d = client.get("/inventory").json()["devices"][0]
    latest = d["latest"]
    assert d["platform"] == "aoss" and latest["status"] == "online"
    assert (latest["hostname"], latest["serial"], latest["release"]) == (
        "access-ps-01",
        "SIM-PS-0001",
        "WC.16.11.0018",
    )
    assert [
        (p["port"], p["state"], p["speed"], p["vlan"]) for p in latest["ports"]
    ] == [
        ("1", "connected", "100M", None),
        ("2", "disabled", None, None),
        ("3", "connected", "1G", "20"),
        ("49", "connected", "10G", "trunk"),
        ("Trk1", "down", None, None),
    ]
    assert latest["neighbors"][0]["remote_name"] == "campus-cx-01"
    assert latest["neighbors"][0]["capabilities"] == ["bridge", "router"]
    assert latest["neighbors"][0]["remote_address"] == "192.0.2.20"
    assert calls[0] == ("POST", "/login-sessions")
    assert calls[-1] == ("DELETE", "/login-sessions")


def test_aoss_identity_tables_and_configuration(monkeypatch):
    import config_reader
    import drivers

    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    result = asyncio.run(
        drivers.ConnectionMonitor("aoss", aoss_transport([])).collect(
            "192.0.2.20", "mock", TEST_PASS
        )
    )
    assert result["status"] == "online" and result["model"].startswith("Aruba 2930F")
    rejected = asyncio.run(
        drivers.ConnectionMonitor("aoss", aoss_transport([], {"reject": True})).collect(
            "192.0.2.20", "mock", TEST_PASS
        )
    )
    assert rejected["status"] == "error" and "Authentication" in rejected["reason"]
    raw = asyncio.run(
        drivers.observe(
            "aoss",
            "192.0.2.20",
            ("mock", TEST_PASS),
            False,
            drivers.ArubaOS(aoss_transport([])),
        )
    )
    learned = normalize(raw, "aoss")["_learned"]
    assert learned == [
        {
            "port": "3",
            "mac": "aa:bb:cc:00:00:03",
            "vlan": 20,
            "name": None,
            "ip": "192.0.2.60",
        }
    ]
    # An operator account cannot run show arp. MAC entries stay, without addresses.
    raw = asyncio.run(
        drivers.observe(
            "aoss",
            "192.0.2.20",
            ("mock", TEST_PASS),
            False,
            drivers.ArubaOS(aoss_transport([], {"operator": True})),
        )
    )
    assert raw["_learned"][0]["ip"] is None and raw["neighbors"]
    sample = {"status": "online", "release": "WC.16.11.0018"}
    calls = []
    asyncio.run(
        config_reader.capture(
            "aoss", "192.0.2.20", ("mock", TEST_PASS), sample, aoss_transport(calls)
        )
    )
    assert 'hostname "access-ps-01"' in sample["_config"]
    assert "sha256" not in sample["_config"]
    assert calls[-1] == ("DELETE", "/login-sessions")
    assert drivers.ArubaOS.RELEASE.match("KB.16.10.0025")
    assert not drivers.ArubaOS.RELEASE.match("WC.16.07.0001")
