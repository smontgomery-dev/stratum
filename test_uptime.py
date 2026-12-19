"""Device uptime from each platform's poll, the connector contract and restart events."""

import asyncio
import json
import time

import httpx
import pytest

from test_app import device, login

TEST_PASS = "only-for-testing"


def identity(driver):
    """The driver's own identity read, as the poll runs it."""

    async def read():
        async with driver.client("192.0.2.20", "mock", TEST_PASS) as session:
            return await driver.identity(session)

    return asyncio.run(read())


def test_uptime_helpers():
    import drivers

    assert drivers.uptime_seconds(12.9) == 12
    assert drivers.uptime_seconds("86400") == 86400
    for bad in (None, True, -1, "soon", drivers.UPTIME_MAX + 1, float("nan")):
        assert drivers.uptime_seconds(bad) is None
    assert drivers.uptime_since(1000, 4600) == 3600
    assert drivers.uptime_since(5000, 4600) is None  # boot after now: clock problem
    assert drivers.uptime_since(0, 4600) is None
    assert drivers.yang_moment("2026-12-19T04:00:00+00:00") == drivers.yang_moment(
        "2026-12-19T04:00:00.000Z"
    )
    assert drivers.yang_moment("not a time") is None
    assert (
        drivers.uptime_text("1 year, 2 weeks, 3 days, 4 hours, 5 minutes")
        == 365 * 86400 + 14 * 86400 + 3 * 86400 + 4 * 3600 + 300
    )
    assert drivers.uptime_text("1 day") == 86400
    assert drivers.uptime_text("") is None
    # OpenConfig timeticks64 is nanoseconds; older models used seconds.
    assert drivers.openconfig_seconds(1_700_000_000_000_000_000) == 1_700_000_000
    assert drivers.openconfig_seconds("1700000000") == 1_700_000_000
    assert drivers.openconfig_seconds(True) is None


def test_nxos_and_eos_show_version(monkeypatch):
    import drivers

    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    version = {
        "kern_uptm_days": 2,
        "kern_uptm_hrs": "3",
        "kern_uptm_mins": 4,
        "kern_uptm_secs": 5,
    }
    assert drivers.nxos_uptime(version) == 2 * 86400 + 3 * 3600 + 4 * 60 + 5
    assert drivers.nxos_uptime(dict(version, kern_uptm_secs=None)) is None

    def reply(request):
        payload = json.loads(request.content)
        (command,) = payload["params"]["cmds"]
        assert command == "show version"
        body = {"modelName": "DCS-LAB", "version": "4.30", "uptime": 5025.5}
        return httpx.Response(200, json={"id": 1, "result": [body]})

    assert (
        identity(drivers.Arista(httpx.MockTransport(reply)))["uptime_seconds"] == 5025
    )


def xe_transport(system, calls=None):
    hardware = "Cisco-IOS-XE-device-hardware-oper:"

    def reply(request):
        path = request.url.path.removeprefix("/restconf/data/")
        if calls is not None:
            calls.append(path)
        if path == hardware + "device-hardware-data/device-hardware/device-system-data":
            if system is None:
                return httpx.Response(404)
            return httpx.Response(200, json={hardware + "device-system-data": system})
        if path == "Cisco-IOS-XE-native:native/version":
            return httpx.Response(200, json={"Cisco-IOS-XE-native:version": "26.2"})
        return httpx.Response(404)

    return httpx.MockTransport(reply)


def test_ios_xe_uptime_uses_device_clock(monkeypatch):
    import drivers

    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    system = {
        # The device clock can be far from the poller's: only the difference counts.
        "current-time": "2019-01-03T06:00:30+00:00",
        "boot-time": "2019-01-01T00:00:00+00:00",
        "software-version": "Cisco IOS XE Software, Version 26.02.01",
    }
    calls = []
    result = identity(drivers.Catalyst(xe_transport(system, calls)))
    # The full running release, not the configuration's train line.
    assert result["release"] == "26.2.1"
    assert result["uptime_seconds"] == 2 * 86400 + 6 * 3600 + 30
    assert any(p.endswith("device-system-data") for p in calls)
    # Older releases without the container keep the poll and report no uptime.
    nine = identity(
        drivers.Catalyst(
            xe_transport(
                dict(
                    system,
                    **{
                        "software-version": "Cisco IOS Software [Cupertino], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.09.04a, RELEASE SOFTWARE (fc3)"
                    },
                )
            )
        )
    )
    assert nine["release"] == "17.9.4a"
    missing = identity(drivers.Catalyst(xe_transport(None)))
    assert missing["release"] == "26.2" and missing["uptime_seconds"] is None


def test_classic_ios_show_version():
    import drivers

    single = (
        "Cisco IOS Software, C2960 Software, Version 15.2(7)E, RELEASE\n"
        "lab uptime is 1 week, 2 days, 3 hours, 4 minutes\n"
        "Model number : WS-C2960\n"
    )
    assert drivers.ClassicCatalyst.identity(single)["uptime_seconds"] == (
        9 * 86400 + 3 * 3600 + 240
    )
    no_line = "Cisco IOS Software, C2960 Software, Version 15.2(7)E, RELEASE\n"
    assert drivers.ClassicCatalyst.identity(no_line)["uptime_seconds"] is None


def test_junos_uptime_reply():
    import drivers

    def booted(seconds):
        return {
            "system-booted-time": [
                {
                    "date-time": [
                        {"data": "2026-12-01 10:00:00 UTC", "attributes": {}}
                    ],
                    "time-length": [
                        {
                            "data": "2w3d 01:00",
                            "attributes": {"junos:seconds": str(seconds)},
                        }
                    ],
                }
            ]
        }

    assert (
        drivers.junos_uptime({"system-uptime-information": [booted(1_472_400)]})
        == 1_472_400
    )
    # Two routing engines: no single value to attribute to the system.
    dual = {
        "multi-routing-engine-results": [
            {
                "multi-routing-engine-item": [
                    {"system-uptime-information": [booted(10)]},
                    {"system-uptime-information": [booted(20)]},
                ]
            }
        ]
    }
    assert drivers.junos_uptime(dual) is None
    # Compact JSON has no junos:seconds attribute.
    compact = {
        "system-uptime-information": [
            {"system-booted-time": [{"time-length": [{"data": "02:52:54"}]}]}
        ]
    }
    assert drivers.junos_uptime(compact) is None


def test_aoscx_boot_time(monkeypatch):
    import drivers

    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    booted = int(time.time()) - 7200

    def reply(request):
        path = request.url.path.removeprefix("/rest/v10.08")
        if path in ("/login", "/logout"):
            return httpx.Response(200)
        if path == "/system":
            assert "boot_time" in request.url.params["attributes"].split(",")
            return httpx.Response(
                200,
                json={
                    "hostname": "cx",
                    "software_version": "FL.10.13.1050",
                    "boot_time": booted,
                },
            )
        return httpx.Response(404)

    result = identity(drivers.ArubaCX(httpx.MockTransport(reply)))
    assert 7190 <= result["uptime_seconds"] <= 7300


def test_sonic_boot_time(monkeypatch):
    import drivers

    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    booted = (int(time.time()) - 600) * 10**9

    def reply(request):
        path = request.url.path.removeprefix("/restconf/data/")
        if path == "openconfig-system:system/state/boot-time":
            return httpx.Response(200, json={"openconfig-system:boot-time": booted})
        if path == "openconfig-system:system/config/hostname":
            return httpx.Response(200, json={"openconfig-system:hostname": "sonic"})
        return httpx.Response(404)

    result = identity(drivers.Sonic(httpx.MockTransport(reply)))
    assert 590 <= result["uptime_seconds"] <= 700


def test_c9800_keeps_uptime_a_number(monkeypatch):
    import drivers

    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    system = {
        "current-time": "2026-12-19T04:00:00Z",
        "boot-time": "2026-12-18T04:00:00Z",
    }
    result = asyncio.run(
        drivers.Catalyst9800(xe_transport(system)).collect(
            "192.0.2.20", "mock", TEST_PASS
        )
    )
    assert result["uptime_seconds"] == 86400 and result["release"] == "26.2"


def test_connector_contract():
    import remote_results

    base = {"status": "online", "ports": []}
    sample = remote_results.normalize(dict(base, uptime_seconds=3600), "iosxe")
    assert sample["uptime_seconds"] == 3600
    # Older connectors send no uptime.
    assert remote_results.normalize(base, "iosxe").get("uptime_seconds") is None
    for bad in (-5, "3600", 3600.5, 10**12):
        with pytest.raises(ValueError):
            remote_results.normalize(dict(base, uptime_seconds=bad), "iosxe")


def test_restart_event_after_failed_polls(client, monkeypatch):
    import events
    import poll

    login(client)
    uid = client.post("/devices", json=device).json()["id"]
    emitted = []
    monkeypatch.setattr(
        events, "emit", lambda name, *a, **fields: emitted.append((name, fields))
    )
    clock = [1_800_000_000]
    monkeypatch.setattr(poll, "now", lambda: clock[0])

    def poll_once(result):
        with poll.engine.begin() as c:
            poll.run(c, "UPDATE devices SET lease='k',until_at=0 WHERE id=:i", i=uid)
        poll.record({"id": uid, "lease": "k", "platform": "nxos"}, result)
        clock[0] += 120

    up = {"status": "online", "ports": [], "release": "10.3(4)"}
    poll_once(dict(up, uptime_seconds=86400))
    poll_once(dict(up, uptime_seconds=86400 + 120))
    assert not [e for e in emitted if e[0] == "poll.restarted"]
    # The reload fails two polls, then the switch answers with a fresh uptime.
    poll_once({"status": "error", "reason": "Timeout"})
    poll_once({"status": "error", "reason": "Timeout"})
    poll_once(dict(up, uptime_seconds=90))
    restarts = [f for name, f in emitted if name == "poll.restarted"]
    assert len(restarts) == 1
    assert restarts[0]["device_id"] == uid and restarts[0]["uptime_seconds"] == 90
    assert restarts[0]["device"] == device["name"]
    # Uptime keeps counting: no second event.
    poll_once(dict(up, uptime_seconds=210))
    assert len([e for e in emitted if e[0] == "poll.restarted"]) == 1
    latest = client.get("/inventory").json()["devices"][0]["latest"]
    assert latest["uptime_seconds"] == 210
