"""Synthetic IOS XE 17.12.1 data. No external device access."""

import asyncio
import json
import re

import httpx
import pytest

from test_app import device, login
from test_platforms import rest_fixtures


def test_wired(client, monkeypatch):
    import db
    import poll
    from drivers import Catalyst
    from remote_results import normalize

    login(client)
    uid = client.post("/devices", json=dict(device, platform="iosxe")).json()["id"]
    data = rest_fixtures()
    path = "Cisco-IOS-XE-interfaces-oper:interfaces"
    port = data[path][path]["interface"][0]
    port["statistics"] = {"rx-kbps": "55000", "tx-kbps": "0", "in-octets": "99999"}
    data[Catalyst.MAC] = {
        Catalyst.MAC: {
            "matm-table": [
                {
                    "vlan-id-number": 10,
                    "matm-mac-entry": [
                        {"mac": mac, "port": "Gi1/0/1", "mat-addr-type": kind}
                        for mac, kind in [
                            ("0222.3344.5566", "dynamic"),
                            ("02:22:33:44:55:66", "dynamic"),
                            ("ff:ff:ff:ff:ff:ff", "dynamic"),
                            ("0222.3344.5567", "static"),
                            ("0222.3344.5568", "dynamic"),
                        ]
                    ],
                }
            ]
        }
    }
    data[Catalyst.LLDP] = {
        Catalyst.LLDP: {
            "lldp-intf-details": [
                {
                    "if-name": "Gi1/0/1",
                    "lldp-neighbor-details": [
                        {
                            "system-name": "phone-1",
                            "port-id": "eth0",
                            "peer-src-mac": "02:22:33:44:55:66",
                            "system-desc": "unwanted",
                        }
                    ],
                }
            ]
        }
    }
    data[Catalyst.ARP] = {
        Catalyst.ARP: {
            "arp-vrf": [
                {
                    "arp-entry": [
                        {
                            "interface": "Vlan10",
                            "address": "192.0.2.11",
                            "hardware": "0222.3344.5566",
                        },
                        {
                            "interface": "Vlan99",
                            "address": "192.0.2.13",
                            "hardware": "0222.3344.5566",
                        },
                    ]
                }
            ]
        }
    }

    def reply(request):
        assert request.method == "GET"
        key = request.url.path.removeprefix("/restconf/data/")
        return (
            httpx.Response(200, json=data[key]) if key in data else httpx.Response(404)
        )

    driver = Catalyst(httpx.MockTransport(reply))
    result = asyncio.run(driver.collect(device["address"], "lab", "fixture-secret"))
    assert normalize(result, "iosxe") == result
    with pytest.raises(ValueError):
        normalize(dict(result, _learned=[{"raw": "bad"}]), "iosxe")
    poll.record(poll.claim(), result)
    inv = client.get("/inventory").json()["devices"][0]["latest"]
    assert inv["learned_count"] == 2
    assert inv["neighbors"][0]["port"] == port["name"]
    assert "unwanted" not in json.dumps(inv)
    p = inv["ports"][0]
    assert (p["rx_bps"], p["tx_bps"], p["mac_count"]) == (55000000, 0, 2)
    entries = client.get("/wired?device=" + uid).json()[uid]["entries"]
    assert entries[0] == {
        "mac": "02:22:33:44:55:66",
        "port": port["name"],
        "vlan": 10,
        "ip": "192.0.2.11",
        "name": "phone-1",
    }
    assert entries[1]["ip"] is None and entries[1]["name"] is None
    # The site firewall's DHCP log fills what the switch's own ARP table lacks.
    with db.engine.begin() as c:
        site = db.run(c, "SELECT site FROM devices WHERE id=:i", i=uid).scalar_one()
        for mac, ip, state in (
            (entries[1]["mac"], "192.0.2.77", "ack"),
            (entries[0]["mac"], "192.0.2.99", "ack"),
        ):
            db.run(
                c,
                """INSERT INTO firewall_leases
                (tenant,site,mac,ip,hostname,first_seen,last_seen,state,firewall)
                VALUES('default',:s,:m,:ip,'printer-2',1,1,:e,'fw')""",
                s=site,
                m=mac,
                ip=ip,
                e=state,
            )
    filled = client.get("/wired?device=" + uid).json()[uid]["entries"]
    assert filled[0] == entries[0]  # what the switch reported wins
    assert (filled[1]["ip"], filled[1]["name"], filled[1]["ip_source"]) == (
        "192.0.2.77",
        "printer-2",
        "dhcp",
    )
    with db.engine.begin() as c:
        db.run(c, "DELETE FROM firewall_leases")
    assert client.get("/wired?site=other").json() == {}
    with db.engine.connect() as c:
        sealed = db.run(c, "SELECT encrypted FROM wired_reports").scalar_one()
        assert (
            entries[0]["mac"]
            not in sealed + json.dumps(inv) + client.get(f"/devices/{uid}/history").text
        )
    import api

    assert (
        api.wired(
            {"role": "admin", "tenant": "default", "scope": "elsewhere"}, device=uid
        )
        == {}
    )
    assert (
        api.wired({"role": "admin", "tenant": "other", "scope": ""}, device=uid) == {}
    )
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET due=0 WHERE id=:id", id=uid)
        db.run(c, "UPDATE wired_reports SET expires=1 WHERE device=:id", id=uid)
    assert client.get("/wired").json() == {}
    assert asyncio.run(poll.once(driver))
    assert uid in client.get("/wired").json()
    assert client.post("/sites", json={"name": "new-site"}).is_success
    assert client.post(f"/devices/{uid}/site", json={"name": "new-site"}).is_success
    assert client.get("/wired").json() == {}
    client.post(f"/devices/{uid}/refresh")
    assert asyncio.run(poll.once(driver))
    assert uid in client.get("/wired?site=new-site").json()
    login(client, "viewer")
    assert client.get("/wired").status_code == 403
    login(client)
    del data[Catalyst.MAC]
    del port["statistics"]
    client.post(f"/devices/{uid}/refresh")
    assert asyncio.run(poll.once(driver))
    # The (empty) secure table still reads, but no MAC table means no client entries.
    assert client.get("/wired").json()[uid]["entries"] == []
    assert (
        client.get("/inventory").json()["devices"][0]["latest"].get("learned_count")
        is None
    )
    assert (
        client.get("/inventory").json()["devices"][0]["latest"]["ports"][0]["rx_bps"]
        is None
    )


def test_missing_tables_and_aliases():
    from drivers import Catalyst, xe_port, xe_rate

    assert xe_port("TenGigabitEthernet1/1/2") == xe_port("Te1/1/2")
    assert xe_rate("bad") is None and xe_rate(-1) is None
    assert Catalyst.normalize({}, []) == {"neighbors": None, "_learned": None}
    assert Catalyst.normalize({"mac": {}, "cdp": {}}, []) == {
        "neighbors": [],
        "_learned": [],
    }
    assert Catalyst.normalize({"mac": {"matm-table": [None]}}, [])["_learned"] is None


def test_shared_port_identity_and_capabilities():
    from drivers import Catalyst
    from remote_results import normalize

    port = "GigabitEthernet1/0/1"
    mac = "02:22:33:44:55:66"
    pc = "02:22:33:44:55:67"
    phone = {
        "system-name": "desk-41",
        "peer-src-mac": mac,
        "port-id": "eth0",
        "enabled-capabilities": {
            "telephone": [None],
            "bridge": [None],
            "router": False,
            "unsupported": [None],
        },
    }
    neighbor = {
        "device-id": "desk-41",
        "local-intf-name": "Gi1/0/1",
        "port-id": "eth0",
        "neighbor-port-mac": mac,
        "platform-name": "Test phone",
        "ip-address": "192.0.2.10",
        "version": "do not retain",
    }
    cdp = [
        neighbor,
        dict(
            neighbor,
            **{
                "device-id": "other",
                "platform-name": "Test bridge",
                "neighbor-port-mac": "02:22:33:44:55:70",
                "ip-address": "192.0.2.40",
            },
        ),
    ]
    tables = {
        "lldp": {
            "lldp-intf-details": [{"if-name": port, "lldp-neighbor-details": [phone]}]
        },
        "cdp": {"cdp-neighbor-detail": cdp},
        "mac": {
            "matm-table": [
                {
                    "vlan-id-number": 10,
                    "matm-mac-entry": [
                        {"mac": m, "port": "Gi1/0/1", "mat-addr-type": "dynamic"}
                        for m in [mac, pc]
                    ],
                }
            ]
        },
    }
    result = Catalyst.normalize(tables, [{"port": port}])
    assert len(result["neighbors"]) == 2
    first = result["neighbors"][0]
    assert first["protocol"] == "LLDP + CDP"
    assert first["capabilities"] == ["telephone", "bridge"]
    assert first["platform"] == "Test phone"
    assert first["remote_address"] == "192.0.2.10"
    assert mac not in json.dumps(result["neighbors"])
    assert "do not retain" not in json.dumps(result)
    assert [e["name"] for e in result["_learned"]] == ["desk-41", None]
    normalized = normalize(dict(result, status="online"), "iosxe")
    assert normalized["neighbors"] == result["neighbors"]
    with pytest.raises(ValueError):
        normalize(
            {
                "status": "online",
                "neighbors": [dict(first, capabilities=["arbitrary"])],
            },
            "iosxe",
        )
    del tables["lldp"]
    assert (
        Catalyst.normalize(tables, [{"port": port}])["_learned"][0]["name"] == "desk-41"
    )
    cdp.append(dict(neighbor, **{"device-id": "different-name"}))
    assert Catalyst.normalize(tables, [{"port": port}])["_learned"][0]["name"] is None


def test_port_security(client):
    import db
    import poll
    from drivers import Catalyst, secure_entries
    from remote_results import normalize

    login(client)
    uid = client.post("/devices", json=dict(device, platform="iosxe")).json()["id"]
    data = rest_fixtures()
    path = "Cisco-IOS-XE-interfaces-oper:interfaces"
    port = data[path][path]["interface"][0]
    port["oper-status"] = "if-oper-state-no-pass"
    ext = {
        "error-type": "port-error-disable",
        "port-error-reason": "port-err-psecure-violation",
    }
    port["intf-ext-state"] = ext
    mac = "02:20:30:40:50:60"
    rows = [
        {
            "if-name": "Gi1/0/1",
            "psecure-entry": [
                {"vlan": 10, "mac": mac, "type": "psecure-sticky"},
                {"vlan": 11, "mac": mac, "type": "psecure-configured"},
                {"vlan": 12, "mac": "02:20:30:40:50:61", "type": "psecure-dynamic"},
            ],
        }
    ]
    data[Catalyst.SECURE] = {Catalyst.SECURE: {"psecure-state": rows}}

    def reply(request):
        assert request.method == "GET"
        key = request.url.path.removeprefix("/restconf/data/")
        return (
            httpx.Response(200, json=data[key]) if key in data else httpx.Response(404)
        )

    driver = Catalyst(httpx.MockTransport(reply))
    result = asyncio.run(driver.collect(device["address"], "lab", "fixture-secret"))
    assert result["_learned"] is None and normalize(result, "iosxe") == result
    assert secure_entries({"psecure-state": [None]}, result["ports"]) is None
    for bad in ({"raw": "bad"}, {"vlan": 0}, {"port": "other"}, {"type": "learned"}):
        record = dict(result["_secure"][0], **bad)
        with pytest.raises(ValueError):
            normalize(dict(result, _secure=[record]), "iosxe")
    poll.record(poll.claim(), result)
    latest = client.get("/inventory").json()["devices"][0]["latest"]
    p = latest["ports"][0]
    assert (
        p["security_locked"] and p["state"] == "err-disabled" and p["secure_count"] == 2
    )
    with db.engine.connect() as c:
        sealed = db.run(c, "SELECT encrypted FROM wired_reports").scalar_one()
    assert (
        mac
        not in sealed + json.dumps(latest) + client.get(f"/devices/{uid}/history").text
    )
    assert mac not in client.get("/wired").text
    url = "/wired?device=" + uid
    assert client.get(url).json()[uid]["secure"] == result["_secure"]
    assert client.get(url + "&site=elsewhere").json() == {}
    login(client, "viewer")
    assert client.get(url).status_code == 403
    login(client)
    ext["port-error-reason"] = (
        "port-err-security-violation"  # 802.1X, not switchport security
    )
    del data[Catalyst.SECURE]
    client.post(f"/devices/{uid}/refresh")
    assert asyncio.run(poll.once(driver))
    latest = client.get("/inventory").json()["devices"][0]["latest"]
    assert not latest["ports"][0]["security_locked"]
    # 17.12 publishes psecure-oper, so a 404 is an empty table, not an unread one.
    assert client.get(url).json()[uid]["secure"] == []
    assert latest["ports"][0]["secure_count"] == 0


def test_catalyst_26_reads_tables_and_empty_secure_table(client):
    """IOS XE 26.1/26.2 publish the same oper models as 17.18; a 404 psecure read means none."""
    from drivers import XE_SECURE, XE_TABLES, Catalyst

    for release in ("26.1.1", "26.2", "26.2.1", "17.18.1"):
        assert re.match(XE_TABLES, release) and re.match(XE_SECURE, release)
    for release in ("26.3", "17.19", "18.1"):
        assert not re.match(XE_TABLES, release)
    assert re.match(XE_TABLES, "17.3.1") and not re.match(XE_SECURE, "17.3.1")
    data = rest_fixtures()
    data.pop(Catalyst.SECURE, None)

    asked = []

    def reply(request):
        key = request.url.path.removeprefix("/restconf/data/")
        asked.append(key)
        return (
            httpx.Response(200, json=data[key]) if key in data else httpx.Response(404)
        )

    for release, secure in (("26.2.1", []), ("17.3.1", None)):
        path = "Cisco-IOS-XE-native:native/version"
        data[path] = {"Cisco-IOS-XE-native:version": release}
        driver = Catalyst(httpx.MockTransport(reply))
        result = asyncio.run(driver.collect(device["address"], "lab", "fixture-secret"))
        assert result["release"] == release and result["_secure"] == secure
        # The MAC table is read on both, so wired clients fill in on 26.x.
        assert Catalyst.MAC in asked
        asked.clear()
