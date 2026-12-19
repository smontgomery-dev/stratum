"""Sanitized IOS XE 17.12.1 examples. No controller connections."""

import asyncio
import json
from datetime import UTC, datetime

import httpx
import pytest

from test_app import device, login
from test_platforms import rest_fixtures

AP = "Cisco-IOS-XE-wireless-ap-global-oper:"
CLIENT = "Cisco-IOS-XE-wireless-client-global-oper:"
WLAN = "Cisco-IOS-XE-wireless-wlan-cfg:"
PROFILES = WLAN + "wlan-cfg-data/wlan-cfg-entries/wlan-cfg-entry"
JOINED = AP + "ap-global-oper-data/emltd-join-count-stat/joined-aps-count"
CLIENTS = (
    CLIENT
    + "client-global-oper-data/client-global-stats-data/session-stats/cur-ms-entries"
)
APS = AP + "ap-global-oper-data/ap-join-stats"
STA = "Cisco-IOS-XE-wireless-client-oper:"
RADIO = "Cisco-IOS-XE-wireless-access-point-oper:"
RRM = "Cisco-IOS-XE-wireless-rrm-oper:"
ASSOC = STA + "client-oper-data/dot11-oper-data"
HOSTS = STA + "client-oper-data/client-wsa-info"
BINDINGS = STA + "client-oper-data/sisf-db-mac"
ROAMS = STA + "client-oper-data/mm-if-client-history"
SIGNALS = STA + "client-oper-data/traffic-stats"
RADIOS = RADIO + "access-point-oper-data/radio-oper-data"
UTIL = RRM + "rrm-oper-data/rrm-measurement"
AP_MAC = "02:00:00:00:00:01"
STATION = "02:AB:CD:01:23:45"


def controller_responses():
    at = datetime.now(UTC).replace(microsecond=0).isoformat()
    event = {"ms-assoc-time": at, "ap-name": "Lab-1", "ignored": "private diagnostic"}
    hardware = "Cisco-IOS-XE-device-hardware-oper:"
    entries = rest_fixtures()
    identity = {
        k: v
        for k, v in entries.items()
        if k.startswith(("Cisco-IOS-XE-native:", hardware))
    }
    inventory = identity[
        hardware + "device-hardware-data/device-hardware/device-inventory"
    ]
    inventory[hardware + "device-inventory"][0]["part-number"] = "C9800-L-F-K9"
    return {
        **identity,
        JOINED: {AP + "joined-aps-count": 1},
        CLIENTS: {CLIENT + "cur-ms-entries": 1},
        PROFILES: {
            WLAN + "wlan-cfg-entry": [
                {
                    "profile-name": "Dormant",
                    "apf-vap-id-data": {
                        "ssid": " Quiet ",
                        "wlan-status": False,
                        "ignored": "fixture-secret",
                    },
                },
                {
                    "profile-name": "Visitor",
                    "apf-vap-id-data": {"ssid": "Guest", "wlan-status": True},
                },
            ]
        },
        APS: {
            AP + "ap-join-stats": [
                {
                    "wtp-mac": "02:00:00:00:00:01",
                    "ap-join-info": {
                        "ap-name": "Lab-1",
                        "ap-ip-addr": "192.0.2.40",
                        "is-joined": True,
                        "ignored": "private diagnostic",
                    },
                },
                {
                    "wtp-mac": "02:00:00:00:00:02",
                    "ap-join-info": {"ap-name": "Lab-2", "is-joined": False},
                },
            ]
        },
        ASSOC: {
            STA + "dot11-oper-data": [
                {
                    "ap-mac-address": AP_MAC,
                    "ms-mac-address": STATION,
                    "dot11-state": "associated",
                    "ms-ap-slot-id": 1,
                    "vap-ssid": "Lab WiFi",
                    "current-channel": 44,
                    "policy-profile": "private diagnostic",
                },
                {
                    "ap-mac-address": AP_MAC,
                    "ms-mac-address": "02:00:11:22:33:44",
                    "dot11-state": "deleting",
                },
                {
                    "ap-mac-address": "02:00:00:00:00:02",
                    "ms-mac-address": "02:00:11:22:33:77",
                    "dot11-state": "associated",
                },
            ]
        },
        RADIOS: {
            RADIO + "radio-oper-data": [
                {
                    "wtp-mac": AP_MAC,
                    "radio-slot-id": 1,
                    "current-active-band": "dot11-5-ghz-band",
                    "phy-ht-cfg": {"cfg-data": {"curr-freq": 44}},
                    "vap-oper-config": [
                        {"ssid": "Lab WiFi"},
                        {"ssid": "Unused network"},
                    ],
                }
            ]
        },
        UTIL: {
            RRM + "rrm-measurement": [
                {
                    "wtp-mac": "02:00:00:00:00:02",
                    "radio-slot-id": 1,
                    "load": {"cca-util-percentage": 91},
                },
                {
                    "wtp-mac": AP_MAC,
                    "radio-slot-id": 1,
                    "load": {"cca-util-percentage": 0},
                },
            ]
        },
        SIGNALS: {
            STA + "traffic-stats": [
                {
                    "ms-mac-address": STATION.lower(),
                    "most-recent-rssi": -57,
                    "bytes-rx": "1200",
                    "bytes-tx": "34000",
                }
            ]
        },
        HOSTS: {
            STA + "client-wsa-info": [
                {"client-mac": STATION.lower(), "device-hostname": "lab-notebook"},
                {
                    "client-mac": "02:00:11:22:33:44",
                    "device-hostname": "other-notebook",
                },
            ]
        },
        BINDINGS: {
            STA + "sisf-db-mac": [
                {
                    "mac-addr": STATION,
                    "ipv4-binding": {"ip-key": {"ip-addr": "192.0.2.77"}},
                    "ipv6-binding": [{"ip-key": {"ip-addr": "2001:db8::1"}}],
                }
            ]
        },
        ROAMS: {
            STA + "mm-if-client-history": [
                {
                    "client-mac": STATION,
                    "mobility-history": {
                        "entry": [
                            event,
                            event,
                            dict(event, **{"ms-assoc-time": "invalid"}),
                            {"ms-assoc-time": at},
                            None,
                        ]
                    },
                }
            ]
        },
    }


def test_c9800(client, monkeypatch):
    import poll

    controller = dict(device, platform="c9800")
    login(client, "viewer")
    assert client.post("/devices", json=controller).status_code == 403
    login(client)
    assert (
        client.post(
            "/devices", json=dict(controller, address="198.51.100.1")
        ).status_code
        == 422
    )
    uid = client.post("/devices", json=controller).json()["id"]
    responses = controller_responses()
    calls = []

    def respond(request):
        assert request.method == "GET" and request.url.host == device["address"]
        assert request.url.scheme == "https" and not request.url.query
        assert request.headers["accept"] == "application/yang-data+json"
        path = request.url.path.removeprefix("/restconf/data/")
        calls.append(path)
        return httpx.Response(200, json=responses[path])

    implementation = poll.DRIVERS["c9800"]
    monkeypatch.setitem(
        poll.DRIVERS, "c9800", lambda: implementation(httpx.MockTransport(respond))
    )
    assert asyncio.run(poll.once())
    assert calls == list(responses)
    networks = client.get("/wireless/ssids").json()[uid]["networks"]
    assert networks == [
        {"ssid": " Quiet ", "profile": "Dormant", "enabled": False, "site": None},
        {"ssid": "Guest", "profile": "Visitor", "enabled": True, "site": None},
    ]
    assert client.get("/wireless/ssids?site=Elsewhere").json() == {}
    assert "Dormant" not in client.get("/inventory").text
    assert "Dormant" not in client.get(f"/devices/{uid}/history").text
    d = client.get("/inventory").json()["devices"][0]
    latest = d["latest"]
    assert d["platform"] == "c9800" and latest["status"] == "online"
    assert latest["model"] == "C9800-L-F-K9" and latest["release"] == "17.12"
    assert latest["ports"] is None
    assert latest["clients"] == 1 and latest["joined_aps"] == 1
    p1, p2 = latest["access_points"]
    assert p1["name"] == "Lab-1" and p1["address"] == "192.0.2.40" and p1["joined"]
    assert p2["name"] == "Lab-2" and p2["joined"] is False
    path = f"/devices/{uid}/access-points/"
    report_url = path + p1["id"]
    assert client.get(path + p2["id"]).status_code == 404
    report = client.get(report_url).json()
    assert report["stamp"] == latest["stamp"]
    assert report["ssids"] == ["Lab WiFi", "Unused network"]
    token = report["clients"][0]["id"]
    assert len(token) == 32
    url = f"/devices/{uid}/clients/{token}"
    detail = client.get(url).json()
    assert detail["controller"] == device["name"] and detail["ap_name"] == "Lab-1"
    assert detail["observations"] == [
        {"stamp": latest["stamp"], "rssi": -57, "ap_name": "Lab-1", "ap_id": p1["id"]}
    ]
    assert len(detail["mobility"]) == 1 and detail["mobility"][0]["ap_name"] == "Lab-1"
    assert "private diagnostic" not in str(detail)
    assert client.get(url + "1").status_code == 404
    assert report["clients"] == [
        {
            "mac": STATION.lower(),
            "ip": "192.0.2.77",
            "hostname": "lab-notebook",
            "id": token,
            "ssid": "Lab WiFi",
            "slot": 1,
            "channel": 44,
            "rssi": -57,
        }
    ]
    assert report["radios"] == [
        {"slot": 1, "band": "5 GHz", "channel": 44, "utilization": 0}
    ]
    # One list across the authorized controllers, without roaming history.
    listing = client.get("/wireless/clients").json()
    assert listing["total"] == 1 and listing["controllers"][0]["current"]
    assert listing["clients"] == [
        {
            "id": token,
            "hostname": "lab-notebook",
            "ip": "192.0.2.77",
            "mac": STATION.lower(),
            "ssid": "Lab WiFi",
            "band": "5 GHz",
            "channel": 44,
            "rssi": -57,
            "ap_id": p1["id"],
            "ap_name": "Lab-1",
            "controller": uid,
            "controller_name": device["name"],
            "site": device["site"],
            "stamp": latest["stamp"],
        }
    ]
    assert client.get("/wireless/clients?site=Elsewhere").json()["total"] == 0
    import db

    with db.engine.connect() as c:
        assert (
            "Dormant"
            not in db.run(c, "SELECT encrypted FROM wlan_reports").scalar_one()
        )
        encrypted = db.run(c, "SELECT encrypted FROM ap_reports").scalar_one()
    assert STATION.lower() not in encrypted and "Lab WiFi" not in encrypted
    history = client.get(f"/devices/{uid}/history").json()
    assert history == [{k: v for k, v in latest.items() if k != "access_points"}]
    for value in (
        "fixture-secret",
        "private diagnostic",
        AP_MAC,
        STATION.lower(),
        "Lab WiFi",
        "_ap_reports",
        "lab-notebook",
        "192.0.2.77",
        token,
    ):
        assert value not in json.dumps([d, history])
    login(client, "viewer")
    assert client.post(f"/devices/{uid}/refresh").status_code == 403
    assert client.get(url).json()["mac"] == "••:••:••:01:23:45"
    assert client.get(report_url).json()["clients"][0]["mac"] == "••:••:••:01:23:45"
    listed = client.get("/wireless/clients").json()["clients"]
    assert listed[0]["mac"] == "••:••:••:01:23:45"
    login(client)
    client.post("/sites", json={"name": "Other site"}).raise_for_status()
    client.post(
        "/members",
        json={
            "username": "restricted",
            "password": "only-for-testing",
            "site": "Other site",
            "role": "viewer",
        },
    ).raise_for_status()
    login(client, "restricted")
    assert client.get("/wireless/ssids").json() == {}
    assert client.get("/wireless/clients").json()["clients"] == []
    assert client.get(report_url).status_code == 404
    assert client.get(url).status_code == 404
    login(client)
    other = client.post(
        "/organizations", json={"name": "Other", "collector": "isolated"}
    ).json()["id"]
    client.headers["X-Stratum-Organization"] = other
    assert client.get("/inventory").json()["devices"] == []
    assert client.get(f"/devices/{uid}/history").json() == []
    assert client.get(report_url).status_code == 404
    assert client.get(url).status_code == 404
    assert client.get("/wireless/ssids").json() == {}
    assert client.get("/wireless/clients").json()["controllers"] == []
    del client.headers["X-Stratum-Organization"]
    import api

    with monkeypatch.context() as expired:
        expired.setattr(api, "now", lambda: d["due"] + 61)
        assert client.get(report_url).status_code == 409
        assert client.get(url).status_code == 409
        assert client.get("/wireless/ssids").json() == {}
        stale = client.get("/wireless/clients").json()
        assert stale["clients"] == [] and not stale["controllers"][0]["current"]
    client.post(f"/devices/{uid}/refresh").raise_for_status()
    poll.record(poll.claim(), {"status": "error", "reason": "Timeout"})
    assert client.get("/wireless/ssids").json() == {}
    assert client.get(report_url).status_code == 404
    assert client.get(url).status_code == 404


def test_station_moves(client, monkeypatch):
    import db
    import poll

    login(client)
    uid = client.post("/devices", json=dict(device, platform="c9800")).json()["id"]
    responses = controller_responses()
    responses[ROAMS] = {}
    responses[ASSOC][STA + "dot11-oper-data"].pop()

    def respond(request):
        return httpx.Response(
            200, json=responses[request.url.path.removeprefix("/restconf/data/")]
        )

    driver = poll.DRIVERS["c9800"](httpx.MockTransport(respond))
    now = db.now()

    def snapshot(stamp):
        client.post(f"/devices/{uid}/refresh").raise_for_status()
        monkeypatch.setattr(poll, "now", lambda: stamp)
        assert asyncio.run(poll.once(driver))

    snapshot(now - 87000)
    snapshot(now - 120)
    p = client.get("/inventory").json()["devices"][0]["latest"]["access_points"][0]
    report = client.get(f"/devices/{uid}/access-points/" + p["id"]).json()
    token = report["clients"][0]["id"]
    path = f"/devices/{uid}/clients/{token}"
    second = responses[APS][AP + "ap-join-stats"][1]
    second["ap-join-info"]["is-joined"] = True
    responses[ASSOC][STA + "dot11-oper-data"][0]["ap-mac-address"] = second["wtp-mac"]
    responses[SIGNALS] = {}
    snapshot(now)
    detail = client.get(path).json()
    assert detail["ap_name"] == "Lab-2" and detail["mobility"] is None
    assert [(o["ap_name"], o["rssi"]) for o in detail["observations"]] == [
        ("Lab-1", -57),
        ("Lab-2", None),
    ]
    poll.record(
        {"lease": "expired", "id": uid, "platform": "c9800"}, {"status": "error"}
    )
    assert client.get(path).json() == detail
    with db.engine.connect() as c:
        rows = db.run(c, "SELECT * FROM client_observations").all()
        assert len(rows) == 2
        assert all(
            x not in str(rows) for x in (STATION.lower(), "192.0.2.77", "lab-notebook")
        )
    responses[ASSOC] = {STA + "dot11-oper-data": []}
    snapshot(now + 120)
    assert client.get(path).status_code == 404


def test_controller_unavailable(monkeypatch):
    from drivers import Catalyst9800

    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    responses = controller_responses()

    def respond(request):
        value = responses[request.url.path.removeprefix("/restconf/data/")]
        if isinstance(value, int):
            return httpx.Response(value, text="private diagnostic")
        return httpx.Response(200, json=value)

    driver = Catalyst9800(httpx.MockTransport(respond))

    def read():
        return asyncio.run(driver.collect(device["address"], "fixture", "placeholder"))

    responses[SIGNALS] = 403
    responses[HOSTS] = 404
    responses[ROAMS] = 403
    binding = responses[BINDINGS][STA + "sisf-db-mac"][0]
    binding["ipv4-binding"]["ip-key"]["ip-addr"] = "0.0.0.0"
    key = read()["access_points"][0]["id"]
    assert read()["_ap_reports"][key]["clients"][0]["ip"] == "2001:db8::1"
    binding["ipv6-binding"] = [None, {"ip-key": {"ip-addr": "bad"}}]
    responses[UTIL] = {
        RRM + "rrm-measurement": [
            {
                "wtp-mac": AP_MAC,
                "radio-slot-id": 1,
                "load": {"cca-util-percentage": 101},
            }
        ]
    }
    result = read()
    key = result["access_points"][0]["id"]
    detail = result["_ap_reports"][key]
    assert all(
        detail["clients"][0][k] is None for k in ("ip", "hostname", "mobility", "rssi")
    )
    assert detail["radios"][0]["utilization"] is None
    responses[ASSOC] = 404
    assert read()["_ap_reports"][key]["clients"] is None
    responses[ASSOC] = {STA + "dot11-oper-data": []}
    assert read()["_ap_reports"][key]["clients"] == []
    responses[CLIENTS] = {CLIENT + "cur-ms-entries": 0}
    responses[JOINED] = {AP + "joined-aps-count": 0}
    responses[APS] = {AP + "ap-join-stats": []}
    result = read()
    assert result["status"] == "online" and result["joined_aps"] == 0
    assert result["_wlans"][0]["enabled"] is False
    responses[PROFILES] = 403
    assert read()["_wlans"] is None
    responses[JOINED] = {AP + "joined-aps-count": False}
    responses[CLIENTS] = 403
    responses[APS] = 404
    result = read()
    assert result["status"] == "partial"
    assert all(result[k] is None for k in ("access_points", "clients", "joined_aps"))
    assert "private diagnostic" not in str(result)
    responses[APS] = {
        AP + "ap-join-stats": [
            {"ap-join-info": {"is-joined": "false", "ap-ip-addr": "invalid"}}
        ]
    }
    point = read()["access_points"][0]
    assert point == {"name": None, "address": None, "joined": None, "id": None}
    responses[APS] = 401
    with pytest.raises(httpx.HTTPStatusError):
        read()
    responses.update(dict.fromkeys(responses, 404))
    with pytest.raises(ValueError):
        read()
    monkeypatch.setenv("MANAGEMENT_CIDRS", "")
    with pytest.raises(PermissionError):
        read()


@pytest.mark.parametrize("client", ["multi_vendor"], indirect=True)
def test_controller_migration(client):
    import db
    from drivers import DRIVERS

    db.init()
    login(client)
    with db.engine.connect() as c:
        assert set(db.run(c, "SELECT code FROM device_platforms").scalars()) == set(
            DRIVERS
        )
        d = db.run(c, "SELECT * FROM devices WHERE id='old'").mappings().one()
        assert (d.platform, d.lease, d.due, d.until_at, d.latest) == (
            "eos",
            "existing",
            42,
            71,
            "{}",
        )
        assert db.vault().decrypt(d.secret.encode()) == b"[]"
    assert client.get("/devices/old/history").json() == [{}]
    assert client.post(
        "/devices", json=dict(device, platform="c9800", site="Campus")
    ).is_success
    assert (
        client.post(
            "/devices", json=dict(device, platform="c9800", name="other")
        ).status_code
        == 409
    )
    assert client.post("/sites?original=Campus", json={"name": "Annex"}).is_success
    assert [d["site"] for d in client.get("/inventory").json()["devices"]] == [
        "Annex",
        "Annex",
    ]


def test_aruba_mobility(client, monkeypatch):
    import drivers
    import poll
    import remote_results

    paths = []

    def reply(request):
        assert request.url.port == 4343 and "fixture-token" not in str(request.url)
        paths.append(request.url.path)
        if request.url.path == "/v1/api/login":
            assert request.method == "POST"
            return httpx.Response(
                200,
                json={
                    "_global_result": {
                        "status": "0",
                        "UIDARUBA": "fixture-token",
                        "X-CSRF-Token": "fixture-csrf",
                    }
                },
            )
        assert request.headers["X-CSRF-Token"] == "fixture-csrf"
        assert "SESSION=fixture-token" in request.headers["Cookie"]
        assert request.method == "GET"
        if request.url.path == "/v1/api/logout":
            return httpx.Response(200)
        assert request.url.params["config_path"] == "/mm/mynode"
        return httpx.Response(
            200,
            json={
                "_data": {
                    "ssid_prof": [
                        {
                            "profile-name": "Employees",
                            "essid": {"essid": "Campus"},
                            "ssid_enable": {"_present": True},
                            "wpa_passphrase": {"value": "private-secret"},
                        }
                    ]
                }
            },
        )

    driver = drivers.ArubaMobility(httpx.MockTransport(reply))
    monkeypatch.setitem(poll.DRIVERS, "aos8", lambda: driver)
    login(client)
    uid = client.post("/devices", json=dict(device, platform="aos8")).json()["id"]
    assert asyncio.run(poll.once())
    assert paths == [
        "/v1/api/login",
        "/v1/configuration/object/ssid_prof",
        "/v1/api/logout",
    ]
    rows = client.get("/wireless/ssids?device=" + uid).json()[uid]["networks"]
    assert rows == [
        {"ssid": "Campus", "profile": "Employees", "enabled": True, "site": None}
    ]
    assert "Campus" not in client.get("/inventory").text
    assert (
        remote_results.normalize({"status": "partial", "_wlans": rows}, "aos8")[
            "_wlans"
        ]
        == rows
    )
    with pytest.raises(ValueError):
        remote_results.normalize(
            {"status": "partial", "_wlans": [dict(rows[0], key="secret")]}, "aos8"
        )


@pytest.mark.parametrize(
    ("code", "reason"),
    [
        (404, "RESTCONF_OFF"),
        (403, "RESTCONF_DENIED"),
        (204, "RESTCONF_EMPTY"),
    ],
)
def test_controller_without_restconf_says_what_failed(monkeypatch, code, reason):
    import drivers

    monkeypatch.setattr(drivers, "permitted", lambda *a: True)
    driver = drivers.Catalyst9800(
        httpx.MockTransport(lambda request: httpx.Response(code, text="<html>"))
    )
    result = asyncio.run(
        drivers.observe("c9800", "192.0.2.9", ("monitor", "x"), False, driver)
    )
    assert result == {"status": "error", "reason": getattr(drivers, reason)}
