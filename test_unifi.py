"""UniFi Network Integration API v1 with sanitized fixtures and httpx.MockTransport.

No DNS or console traffic. Field names follow the published v1 schema.
"""

import asyncio
import json
import sys

import httpx
import pytest

import drivers
import remote_results

KEY = "fixture-api-key"
CONSOLE = "192.0.2.1"
SITE = "88f7af54-98f8-306a-a1c7-c9349722b1f6"
GW, SW, AP, AP2 = (f"00000000-0000-0000-0000-00000000000{n}" for n in range(1, 5))


def paged(rows):
    return {
        "offset": 0,
        "limit": 200,
        "count": len(rows),
        "totalCount": len(rows),
        "data": rows,
    }


DEVICES = [
    {
        "id": GW,
        "name": "home-gateway",
        "model": "UDM Pro",
        "macAddress": "02:00:00:00:00:01",
        "ipAddress": "192.0.2.1",
        "state": "ONLINE",
        "features": ["gateway", "switching"],
        "interfaces": ["ports"],
        "firmwareVersion": "4.1.13",
        "firmwareUpdatable": False,
    },
    {
        "id": SW,
        "name": "garage-switch",
        "model": "USW Lite 8 PoE",
        "macAddress": "02:00:00:00:00:02",
        "ipAddress": "192.0.2.2",
        "state": "ONLINE",
        "features": ["switching"],
        "interfaces": ["ports"],
        "firmwareVersion": "7.0.50",
        "firmwareUpdatable": True,
    },
    {
        "id": AP,
        "name": "living-room-ap",
        "model": "U7 Pro",
        "macAddress": "02:00:00:00:00:03",
        "ipAddress": "192.0.2.3",
        "state": "ONLINE",
        "features": ["accessPoint"],
        "interfaces": ["radios"],
        "firmwareVersion": "8.0.19",
        "firmwareUpdatable": False,
    },
    {
        "id": AP2,
        "name": "patio-ap",
        "model": "U6 Mesh",
        "macAddress": "02:00:00:00:00:04",
        "ipAddress": "192.0.2.4",
        "state": "OFFLINE",
        "features": ["accessPoint"],
        "interfaces": ["radios"],
        "firmwareVersion": "6.6.55",
        "firmwareUpdatable": False,
    },
]
DETAILS = {
    SW: {
        "id": SW,
        "uplink": {"deviceId": GW},
        "interfaces": {
            "ports": [
                {
                    "idx": 1,
                    "state": "UP",
                    "connector": "RJ45",
                    "maxSpeedMbps": 1000,
                    "speedMbps": 1000,
                    "poe": {
                        "enabled": True,
                        "standard": "802.3at",
                        "state": "UP",
                        "type": 2,
                    },
                },
                {"idx": 2, "state": "DOWN", "connector": "RJ45", "maxSpeedMbps": 1000},
            ]
        },
    },
    AP: {
        "id": AP,
        "uplink": {"deviceId": SW},
        "interfaces": {
            "radios": [
                {
                    "frequencyGHz": 5,
                    "channel": 36,
                    "channelWidthMHz": 80,
                    "wlanStandard": "802.11be",
                    "txPowerMode": "AUTO",
                },
            ]
        },
    },
}
STATS = {
    GW: {
        "uptimeSec": 86400,
        "cpuUtilizationPct": 12.5,
        "memoryUtilizationPct": 41.0,
        "uplink": {"rxRateBps": 52000000, "txRateBps": 9000000},
        "interfaces": {},
    },
    AP: {
        "cpuUtilizationPct": 3.0,
        "interfaces": {"radios": [{"frequencyGHz": 5, "txRetriesPct": 4.2}]},
    },
}
CLIENTS = [
    {
        "type": "WIRED",
        "id": "c1",
        "name": "nas",
        "macAddress": "02:aa:00:00:00:01",
        "uplinkDeviceId": SW,
    },
    {
        "type": "WIRELESS",
        "id": "c2",
        "name": "phone",
        "ipAddress": "192.0.2.50",
        "macAddress": "02:aa:00:00:00:02",
        "uplinkDeviceId": AP,
    },
    {
        "type": "WIRELESS",
        "id": "c3",
        "name": "tablet",
        "macAddress": "02:aa:00:00:00:03",
        "uplinkDeviceId": AP,
    },
    {"type": "VPN", "id": "c4", "name": "remote"},
]


NETWORKS = [{"id": "n1", "name": "Cameras", "vlanId": 30, "enabled": True}]
BROADCASTS = [
    {
        "id": "w1",
        "name": "Lake",
        "enabled": True,
        "securityConfiguration": {
            "type": "WPA2_PERSONAL",
            "passphrase": "fixture-wifi-secret",
        },
    }
]


def transport(seen, *, clients=200, sites=None):
    def respond(request: httpx.Request):
        seen.append(request)
        assert request.method == "GET"
        assert request.headers["X-API-Key"] == KEY
        if request.url.path.startswith("/proxy/network/api/"):
            return httpx.Response(401, json={"meta": {"rc": "error"}, "data": []})
        path = request.url.path.split("/integration", 1)[1]
        if path == "/v1/info":
            return httpx.Response(200, json={"applicationVersion": "10.1.84"})
        if path == "/v1/sites":
            return httpx.Response(
                200,
                json=paged(
                    sites
                    or [{"id": SITE, "internalReference": "default", "name": "Default"}]
                ),
            )
        root = f"/v1/sites/{SITE}"
        if path == root + "/devices":
            return httpx.Response(200, json=paged(DEVICES))
        if path == root + "/clients":
            return httpx.Response(clients, json=paged(CLIENTS))
        if path == root + "/networks":
            return httpx.Response(200, json=paged(NETWORKS))
        if path == root + "/wifi/broadcasts":
            return httpx.Response(200, json=paged(BROADCASTS))
        for uid in (GW, SW, AP, AP2):
            if path == f"{root}/devices/{uid}":
                return httpx.Response(200, json=DETAILS.get(uid, {"id": uid}))
            if path == f"{root}/devices/{uid}/statistics/latest":
                return (
                    httpx.Response(200, json=STATS[uid])
                    if uid in STATS
                    else httpx.Response(404, json={})
                )
        return httpx.Response(404, json={})

    return httpx.MockTransport(respond)


def test_console_full_stack(monkeypatch):
    seen: list = []
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    result = asyncio.run(
        drivers.UniFi(transport(seen)).collect(CONSOLE, "default", KEY)
    )
    assert result["_wlans"] == [
        {"ssid": "Lake", "enabled": True, "profile": None, "site": "Default"}
    ]
    assert "fixture-wifi-secret" not in str(result)
    assert {r.url.host for r in seen} == {CONSOLE}
    assert all(
        r.url.path.startswith(
            ("/proxy/network/integration/v1/", "/proxy/network/api/s/default/stat/")
        )
        for r in seen
    )
    assert (
        result["status"] == "partial" and "some device statistics" in result["reason"]
    )
    assert result["hostname"] == "Default" and result["ports"] is None
    assert result["joined_aps"] == 1 and result["clients"] == 2
    assert [p["joined"] for p in result["access_points"]] == [True, False]
    assert all(len(p["id"]) == 24 for p in result["access_points"])
    unifi = result["unifi"]
    assert unifi["wired_clients"] == 1 and unifi["wireless_clients"] == 2
    roles = {d["name"]: d["role"] for d in unifi["devices"]}
    assert roles == {
        "home-gateway": "gateway",
        "garage-switch": "switch",
        "living-room-ap": "ap",
        "patio-ap": "ap",
    }
    gateway, switch, ap, patio = unifi["devices"]
    assert gateway["rx_bps"] == 52000000 and gateway["cpu_pct"] == 12.5
    assert gateway["uptime"] == 86400
    assert switch["uplink"] == GW and switch["updatable"] is True
    assert switch["clients"] == 1
    assert switch["ports"][0] == {
        "port": "Port 1",
        "state": "up",
        "connector": "RJ45",
        "speed_mbps": 1000,
        "max_mbps": 1000,
        "poe": {"enabled": True, "state": "up", "standard": "802.3at"},
    }
    assert switch["ports"][1]["poe"] is None
    assert switch["ports"][1]["speed_mbps"] is None
    assert ap["radios"] == [
        {
            "band_ghz": 5,
            "channel": 36,
            "width_mhz": 80,
            "standard": "802.11be",
            "retries_pct": 4.2,
        }
    ]
    assert ap["clients"] == 2 and patio["state"] == "offline"
    assert patio["cpu_pct"] is None
    # Wireless clients are kept per AP, as for the Catalyst 9800. Wired clients
    # and the API key are not.
    reports = result["_ap_reports"]
    assert set(reports) == {p["id"] for p in result["access_points"]}
    living = reports[result["access_points"][0]["id"]]
    assert [
        (c["mac"], c["hostname"], c["ip"], c["ssid"]) for c in living["clients"]
    ] == [
        ("02:aa:00:00:00:02", "phone", "192.0.2.50", None),
        ("02:aa:00:00:00:03", "tablet", None, None),
    ]
    assert living["radios"] == [
        {
            "slot": 0,
            "band": "5 GHz",
            "channel": 36,
            "utilization": None,
            "retries_pct": 4,
        }
    ]
    assert reports[result["access_points"][1]["id"]]["clients"] == []
    # Wired clients travel only in the private _wired table, which is stored encrypted.
    assert result["_wired"] == {
        SW: [
            {
                "mac": "02:aa:00:00:00:01",
                "name": "nas",
                "ip": None,
                "port": None,
                "vlan": None,
            }
        ]
    }
    public = json.dumps({k: v for k, v in result.items() if not k.startswith("_")})
    assert "02:aa:" not in public and "nas" not in public
    text = json.dumps(result)
    assert KEY not in text
    # The same result crosses the connector boundary unchanged, and nothing extra does.
    assert remote_results.normalize(result, "unifi") == result
    with pytest.raises(ValueError):
        remote_results.normalize({**result, "raw": {}}, "unifi")
    bad = json.loads(text)
    bad["unifi"]["devices"][0]["clients_list"] = ["02:aa:00:00:00:01"]
    with pytest.raises(ValueError):
        remote_results.normalize(bad, "unifi")


def test_console_needs_management_range(monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    with pytest.raises(PermissionError):
        asyncio.run(
            drivers.UniFi(transport([])).collect("198.51.100.1", "Default", KEY)
        )


def test_site_choice_and_missing_clients(monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    sites = [
        {"id": SITE, "internalReference": "default", "name": "Main"},
        {"id": "other", "internalReference": "lake", "name": "Lake house"},
    ]
    with pytest.raises(ValueError, match="site not found"):
        asyncio.run(
            drivers.UniFi(transport([], sites=sites)).collect(CONSOLE, "default-x", KEY)
        )
    result = asyncio.run(
        drivers.UniFi(transport([], sites=sites, clients=500)).collect(
            CONSOLE, "main", KEY
        )
    )
    assert result["clients"] is None and result["unifi"]["wired_clients"] is None
    assert "client list" in result["reason"]


def test_rejected_key_is_reported_without_detail(monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")

    def deny(request):
        return httpx.Response(401, json={"message": "Unauthorized"})

    result = asyncio.run(
        drivers.observe(
            "unifi",
            CONSOLE,
            ("default", KEY),
            True,
            drivers.UniFi(httpx.MockTransport(deny)),
        )
    )
    assert result["status"] == "error"
    assert result["reason"].startswith("UniFi rejected the API key")


def test_console_poll_creates_member_devices(client, monkeypatch):
    import poll
    from test_app import login

    login(client)
    console = {
        "name": "lake-house",
        "address": CONSOLE,
        "site": "Lake house",
        "platform": "unifi",
        "username": "default",
        "password": KEY,
    }
    uid = client.post("/devices", json=console).json()["id"]
    implementation = poll.DRIVERS["unifi"]
    monkeypatch.setitem(poll.DRIVERS, "unifi", lambda: implementation(transport([])))
    assert asyncio.run(poll.once())
    devices = {d["name"]: d for d in client.get("/inventory").json()["devices"]}
    # The gateway shares the console's address, so the console stands for it.
    assert set(devices) == {"lake-house", "garage-switch"}
    switch = devices["garage-switch"]
    assert switch["platform"] == "unifi-device" and switch["parent"] == uid
    assert switch["address"] == "192.0.2.2" and switch["site"] == "Lake house"
    latest = switch["latest"]
    assert latest["status"] == "online" and latest["release"] == "7.0.50"
    assert latest["model"] == "USW Lite 8 PoE"
    assert latest["ports"][0]["state"] == "connected"
    assert latest["ports"][0]["speed"] == "1G"
    assert latest["ports"][0]["poe"]["state"] == "up"
    assert latest["neighbors"][0]["remote_name"] == "home-gateway"
    assert latest["neighbors"][0]["remote_address"] == CONSOLE
    assert (
        client.get(f"/devices/{switch['id']}/history").json()[0]["status"] == "online"
    )
    wired = client.get("/wired").json()
    assert wired[switch["id"]]["entries"] == [
        {
            "port": None,
            "mac": "02:aa:00:00:00:01",
            "vlan": None,
            "ip": None,
            "name": "nas",
        }
    ]
    import db as database

    with database.engine.connect() as c:
        stored = database.run(c, "SELECT encrypted FROM wired_reports").scalar_one()
    assert "02:aa:00:00:00:01" not in stored and "nas" not in stored
    # Children are managed by the console: never polled, refreshed or moved alone.
    assert client.post(f"/devices/{switch['id']}/refresh").status_code == 409
    assert (
        client.post(
            f"/devices/{switch['id']}/site", json={"name": "Elsewhere"}
        ).status_code
        == 404
    )
    assert not asyncio.run(poll.once())
    # A second poll updates the same child. One that disappears is about to be
    # released (test_unifi_api.py).
    import db

    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET due=0 WHERE id=:i", i=uid)
    gone = [d for d in DEVICES if d["id"] != SW]
    monkeypatch.setattr(sys.modules[__name__], "DEVICES", gone)
    assert asyncio.run(poll.once())
    devices = {d["name"]: d for d in client.get("/inventory").json()["devices"]}
    latest = devices["garage-switch"]["latest"]
    assert latest["status"] == "partial" and "ports" not in latest
    assert latest["reason"].startswith("Removed from UniFi")


def test_unifi_wizards_plan_without_device_writes(client, monkeypatch):
    import poll
    from test_app import login

    login(client)
    console = {
        "name": "lake-house",
        "address": CONSOLE,
        "site": "Lake house",
        "platform": "unifi",
        "username": "default",
        "password": KEY,
    }
    uid = client.post("/devices", json=console).json()["id"]
    seen: list = []
    implementation = poll.DRIVERS["unifi"]
    monkeypatch.setitem(poll.DRIVERS, "unifi", lambda: implementation(transport(seen)))
    assert asyncio.run(poll.once())
    assert {r.method for r in seen} == {"GET"}
    switch = next(
        d for d in client.get("/inventory").json()["devices"] if d["parent"] == uid
    )

    def plan(kind, members, **fields):
        return client.post(
            "/change-plans",
            json={
                "kind": kind,
                "site": "Lake house",
                "members": members,
                "fields": fields,
            },
        )

    vlan = plan("vlan", {}, vlan="30", name="Cameras").json()
    assert [d["name"] for d in vlan["devices"]] == ["garage-switch"]
    assert "UniFi network Cameras · VLAN 30" in vlan["devices"][0]["after"]
    wifi = plan("wireless", {uid: []}, ssid="Lake", vlan="30", group="All").json()
    assert "UniFi Wi-Fi broadcast Lake" in wifi["devices"][0]["after"]
    restart = plan("restart", {switch["id"]: []}, reason="Firmware hang").json()
    assert restart["devices"][0]["after"].startswith("Restart garage-switch")
    poe = plan("poe", {switch["id"]: ["Port 1"]}, reason="Camera frozen").json()
    assert poe["devices"][0]["before"] == "Port 1 · PoE up"
    # Port 2 delivers no PoE, so it cannot be power-cycled.
    assert plan("poe", {switch["id"]: ["Port 2"]}, reason="x").status_code == 422
    saved = client.post(
        "/change-plans",
        json={
            "kind": "poe",
            "site": "Lake house",
            "members": {switch["id"]: ["Port 1"]},
            "fields": {"reason": "Camera frozen"},
            "approve": poe["digest"],
        },
    ).json()
    assert saved["state"] == "rehearsed"
    # A rehearsal never contacts the console.
    assert {r.method for r in seen} == {"GET"}


def test_settings_snapshot_redacts_secrets(monkeypatch):
    import config_reader

    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    result = {"status": "partial"}
    asyncio.run(
        config_reader.capture("unifi", CONSOLE, ["default", KEY], result, transport([]))
    )
    text = result["_config"]
    assert "/Default/networks[0]/vlanId = 30" in text
    assert '/Default/wifi/broadcasts[0]/name = "Lake"' in text
    assert '/Default/devices[1]/firmwareVersion = "7.0.50"' in text
    assert "fixture-wifi-secret" not in text and KEY not in text
    assert "[redacted]" in text
    # A rejected key leaves no snapshot and no diagnostic.
    failed = {"status": "partial"}
    asyncio.run(
        config_reader.capture(
            "unifi", CONSOLE, ["default", "wrong"], failed, transport([])
        )
    )
    assert failed["_config"] is None


def test_connection_test_reads_sites(monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    check = drivers.ConnectionMonitor("unifi", transport([]))
    result = asyncio.run(check.collect(CONSOLE, "default", KEY))
    assert result["status"] in ("online", "partial")
    assert result["model"] == "UniFi Network" and result["hostname"] == "Default"
    missing = asyncio.run(check.collect(CONSOLE, "Boathouse", KEY))
    assert missing["status"] == "error" and KEY not in json.dumps(missing)
