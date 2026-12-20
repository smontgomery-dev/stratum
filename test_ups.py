"""UPS units over SNMP (Infrastructure › UPS power), 2026-12-20.

The SNMP answers are built from the MIB definitions (RFC 1628 UPS-MIB and APC
PowerNet-MIB), not captured from devices. Addresses are documentation ranges.
"""

import asyncio

import pytest

import drivers
import platforms
import remote_results
from test_app import device, login
from test_firewall_vendors import Session, system
from test_issues import Clock, active, poll_with

UPS = "1.3.6.1.2.1.33.1."
APC = "1.3.6.1.4.1.318.1.1.1."


def eaton(on_battery=False):
    data = system("1.3.6.1.4.1.534.1", "Eaton 9PX 3000", name="rack1-ups")
    data.update(
        {
            UPS + "1.1.0": b"EATON",
            UPS + "1.2.0": b"Eaton 9PX",
            UPS + "1.3.0": b"INV: 01.20.5023",
            UPS + "1.4.0": b"Network-M2 2.6.2",
            UPS + "2.1.0": 2,
            UPS + "2.2.0": 95 if on_battery else 0,
            UPS + "2.3.0": 41,
            UPS + "2.4.0": 97,
            UPS + "2.5.0": 545,
            UPS + "2.7.0": 27,
            UPS + "3.3.1.2.1": 600,
            UPS + "3.3.1.3.1": 0 if on_battery else 231,
            UPS + "4.1.0": 5 if on_battery else 3,
            UPS + "4.2.0": 500,
            UPS + "4.4.1.2.1": 230,
            UPS + "4.4.1.4.1": 820,
            UPS + "4.4.1.5.1": 31,
            UPS + "6.1.0": 1 if on_battery else 0,
            UPS + "7.3.0": 1,
            UPS + "9.5.0": 3000,
            UPS + "9.6.0": 3000,
        }
    )
    if on_battery:
        data[UPS + "6.2.1.2.1"] = UPS + "6.3.2"
    return data


def apc(replace=True):
    data = system("1.3.6.1.4.1.318.1.3.27", "APC Web/SNMP Management Card", "ups-b")
    data.update(
        {
            APC + "1.1.1.0": b"Smart-UPS SRT 3000",
            APC + "1.2.1.0": b"UPS 16.5",
            APC + "1.2.3.0": b"AS0000000000",
            APC + "2.1.1.0": 2,
            APC + "2.1.2.0": 0,
            APC + "2.2.1.0": 100,
            APC + "2.2.2.0": 24,
            APC + "2.2.3.0": 228000,  # TimeTicks: 38 minutes
            APC + "2.2.4.0": 2 if replace else 1,
            APC + "3.2.1.0": 120,
            APC + "3.2.4.0": 60,
            APC + "4.1.1.0": 2,
            APC + "4.2.1.0": 120,
            APC + "4.2.2.0": 60,
            APC + "4.2.3.0": 44,
            APC + "7.2.3.0": 1,
            APC + "7.2.4.0": b"11/02/2026",
        }
    )
    return data


def read(data):
    return asyncio.run(drivers.SnmpUps().read(Session(data)))


def test_rfc1628_ups_on_battery():
    result = read(eaton(on_battery=True))
    assert result["status"] == "online"
    assert result["model"] == "Eaton 9PX"
    u = result["ups"]
    assert u["vendor"] == "eaton" and u["mib"] == "rfc1628"
    assert u["source"] == "battery" and u["battery"] == "normal"
    assert u["charge"] == 97 and u["runtime"] == 41 * 60 and u["on_battery"] == 95
    assert u["battery_volts"] == 54.5 and u["out_hz"] == 50.0 and u["in_hz"] == 60.0
    assert u["load"] == 31 and u["watts"] == 820 and u["rated_watts"] == 3000
    assert u["phases"] == 1 and u["test"] == "passed"
    assert u["alarms"] == ["On battery"]
    # What crosses the connector boundary is the same.
    checked = remote_results.Switch.model_validate(result).model_dump()
    assert checked["ups"]["source"] == "battery"


def test_apc_powernet_only_card():
    result = read(apc())
    u = result["ups"]
    assert u["mib"] == "powernet" and u["vendor"] == "apc"
    assert result["serial"] == "AS0000000000" and result["release"] == "UPS 16.5"
    assert u["source"] == "mains" and u["runtime"] == 2280 and u["replace"] is True
    assert u["in_volts"] == 120 and u["load"] == 44 and u["test_date"] == "11/02/2026"
    remote_results.Switch.model_validate(result)


def test_not_a_ups():
    result = read(system("1.3.6.1.4.1.8072.3.2.10", "Linux printer"))
    assert result["status"] == "error"
    assert "UPS-MIB" in result["reason"]


def test_only_reads(monkeypatch):
    session = Session(eaton(on_battery=True))
    asyncio.run(drivers.SnmpUps().read(session))
    # The upsControl group (1.3.6.1.2.1.33.1.8) is never named.
    assert not [o for o in session.asked if o.startswith(UPS + "8.")]


def test_registry():
    assert platforms.is_ups("ups")
    assert "ups" in platforms.ENROLLABLE
    assert drivers.DRIVERS["ups"] is drivers.SnmpUps


@pytest.fixture
def ups(client):
    login(client)
    r = client.post(
        "/devices", json=dict(device, platform="ups", username="v2c", password="public")
    ).json()
    assert "id" in r, r
    return r["id"]


def test_ups_issues(client, ups, monkeypatch):
    clock = Clock(monkeypatch)
    poll_with(ups, read(eaton()))
    clock.t += 120
    poll_with(ups, read(eaton(on_battery=True)))
    found, _ = active(client)
    assert ("ups_on_battery", "") in found
    assert found["ups_on_battery", ""]["severity"] == "critical"
    clock.t += 120
    poll_with(ups, read(eaton()))
    found, _ = active(client)
    assert ("ups_on_battery", "") not in found
    # A battery to replace and a high load.
    clock.t += 120
    sample = read(apc())
    sample["ups"]["load"] = 95
    poll_with(ups, sample)
    found, _ = active(client)
    assert ("ups_battery", "Replace battery") in found
    assert found["ups_overload", ""]["severity"] == "warning"
