"""Wireless controllers across releases, from sanitized recorded-response fixtures.

tests/fixtures/wireless/c9800/<release>/restconf.json follows the published
Cisco-IOS-XE-wireless-*-oper YANG for that release (YangModels/yang vendor/cisco/xe).
A path the release does not model answers 404, as RESTCONF does.
tests/fixtures/wireless/aos8/<release>/api.json is inferred from the ArubaOS 8 REST API.
No controller connections.
"""

import asyncio
import json
from pathlib import Path

import httpx
import pytest

from test_app import device, login

FIXTURES = Path(__file__).parent / "tests" / "fixtures" / "wireless"
C9800 = sorted(
    (p.name for p in (FIXTURES / "c9800").iterdir()),
    key=lambda v: tuple(map(int, v.split("."))),
)
AOS8 = sorted(
    (p.name for p in (FIXTURES / "aos8").iterdir()),
    key=lambda v: tuple(map(int, v.split("."))),
)
STA = "Cisco-IOS-XE-wireless-client-oper:client-oper-data/"
DOT11 = STA + "dot11-oper-data"
COMMON = STA + "common-oper-data"
JOIN = "Cisco-IOS-XE-wireless-ap-global-oper:ap-global-oper-data/ap-join-stats"
CAPWAP = "Cisco-IOS-XE-wireless-access-point-oper:access-point-oper-data/capwap-data"
RADIOS = (
    "Cisco-IOS-XE-wireless-access-point-oper:access-point-oper-data/radio-oper-data"
)
SECRETS = ("fixture-secret", "private diagnostic", "SIMAP", "fixture-token")


def c9800(version):
    return json.loads((FIXTURES / "c9800" / version / "restconf.json").read_text())


def aos8(version):
    return json.loads((FIXTURES / "aos8" / version / "api.json").read_text())


def controller(responses, calls=None, failures=None):
    failures = failures or {}

    def respond(request):
        assert request.method == "GET" and request.url.scheme == "https"
        assert request.headers["accept"] == "application/yang-data+json"
        path = request.url.path.removeprefix("/restconf/data/")
        if calls is not None:
            calls.append(path)
        if path in failures:
            return httpx.Response(failures[path], text="private diagnostic")
        if path not in responses:
            return httpx.Response(404, json={"errors": {"error": [{}]}})
        return httpx.Response(200, json=responses[path])

    return httpx.MockTransport(respond)


def read(driver):
    return asyncio.run(driver.collect(device["address"], "fixture", "placeholder"))


@pytest.fixture
def ranges(monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")


@pytest.mark.parametrize("version", C9800)
def test_c9800_release(version, ranges):
    from drivers import Catalyst9800

    fixture = c9800(version)
    calls: list = []
    result = read(Catalyst9800(controller(fixture["responses"], calls)))
    assert result["release"] == version and result["hostname"] == "wlc-lab"
    if fixture["chassis"] == 1:
        assert result["model"] == fixture["model"] and result["serial"]
    else:
        # An HA SSO pair lists both chassis. Neither serial describes the pair.
        assert result["serial"] is None
    assert result["status"] == "online", result.get("reason")
    assert result["ports"] is None
    # Every release: two joined APs, three associated stations (one associating).
    assert result["joined_aps"] == 2
    assert result["clients"] == 3
    points = {p["name"]: p for p in result["access_points"]}
    assert points["AP-North-1"]["address"] == "192.0.2.41"
    assert all(p["joined"] for p in points.values() if p["name"] != "AP-Spare")
    if "AP-Spare" in points:
        assert points["AP-Spare"] == dict(
            points["AP-Spare"], joined=False, address=None
        )
    else:
        assert JOIN not in fixture["responses"] and CAPWAP in calls
    assert [w["ssid"] for w in result["_wlans"]] == ["Corp", "Guest", "Lab Off"]
    assert [w["enabled"] for w in result["_wlans"]] == [True, True, False]
    reports = result["_ap_reports"]
    north = reports[points["AP-North-1"]["id"]]
    second = reports[points["AP-North-2"]["id"]]
    assert sorted(c["mac"] for c in north["clients"]) == [
        "02:5a:00:00:00:11",
        "02:5a:00:00:00:12",
    ]
    assert [c["mac"] for c in second["clients"]] == ["02:5a:00:00:00:13"]
    station = next(c for c in north["clients"] if c["mac"].endswith("11"))
    assert station == dict(
        station,
        ssid="Corp",
        slot=1,
        channel=36,
        rssi=-50,
        hostname="lab-laptop",
        ip="192.0.2.101",
        bytes_rx=1000,
        bytes_tx=5000,
        mobility=None,
    )
    assert second["clients"][0]["ip"] == "2001:db8::13"
    bands = {r["slot"]: r for r in second["radios"]}
    assert bands[0]["band"] == "2.4 GHz" and bands[1]["channel"] == 149
    assert bands[1]["utilization"] == 11
    six = any(
        r.get("current-active-band") == "dot11-6-ghz-band"
        for r in fixture["responses"][RADIOS][
            "Cisco-IOS-XE-wireless-access-point-oper:radio-oper-data"
        ]
    )
    assert (
        2 in bands and bands[2]["band"] == "6 GHz" and bands[2]["channel"] == 37
    ) == six
    vaps = any(
        "vap-oper-config" in r
        for r in fixture["responses"][RADIOS][
            "Cisco-IOS-XE-wireless-access-point-oper:radio-oper-data"
        ]
    )
    assert north["ssids"] == (["Corp", "Guest"] if vaps else None)
    # co-state is read only where the release has no dot11-state.
    dot11 = fixture["responses"][DOT11][
        "Cisco-IOS-XE-wireless-client-oper:dot11-oper-data"
    ]
    assert (COMMON in calls) == ("dot11-state" not in dot11[0])
    assert not any(s in json.dumps(result) for s in SECRETS)


@pytest.mark.parametrize("version", C9800)
def test_c9800_remote_and_observe(version, ranges):
    import drivers
    import remote_results

    fixture = c9800(version)
    driver = drivers.Catalyst9800(controller(fixture["responses"]))
    result = asyncio.run(
        drivers.observe("c9800", device["address"], ("f", "p"), True, driver)
    )
    assert result["status"] == "online" and "_routing" not in result
    # The site connector path validates the same payload.
    sent = json.loads(json.dumps(result))
    normalized = remote_results.normalize(sent, "c9800")
    assert normalized["clients"] == 3 and normalized["joined_aps"] == 2
    assert len(normalized["_ap_reports"]) == 2


@pytest.mark.parametrize("version", C9800)
def test_c9800_console(version, client, monkeypatch):
    import poll

    fixture = c9800(version)
    login(client)
    uid = client.post("/devices", json=dict(device, platform="c9800")).json()["id"]
    implementation = poll.DRIVERS["c9800"]
    monkeypatch.setitem(
        poll.DRIVERS,
        "c9800",
        lambda: implementation(controller(fixture["responses"])),
    )
    assert asyncio.run(poll.once())
    latest = client.get("/inventory").json()["devices"][0]["latest"]
    assert latest["status"] == "online" and latest["release"] == version
    assert latest["clients"] == 3 and latest["joined_aps"] == 2
    networks = client.get("/wireless/ssids").json()[uid]["networks"]
    assert [n["profile"] for n in networks] == [
        "corp-profile",
        "guest-profile",
        "lab-off",
    ]
    listing = client.get("/wireless/clients").json()
    assert listing["total"] == 3
    assert {c["ap_name"] for c in listing["clients"]} == {"AP-North-1", "AP-North-2"}
    assert {c["band"] for c in listing["clients"]} == {"5 GHz", "2.4 GHz"}
    point = next(p for p in latest["access_points"] if p["name"] == "AP-North-2")
    report = client.get(f"/devices/{uid}/access-points/{point['id']}").json()
    assert [c["mac"] for c in report["clients"]] == ["02:5a:00:00:00:13"]
    detail = client.get(f"/devices/{uid}/clients/{report['clients'][0]['id']}").json()
    assert detail["ap_name"] == "AP-North-2" and detail["ip"] == "2001:db8::13"
    # The wireless wizard plans against this controller at every release.
    plan = client.post(
        "/change-plans",
        json={
            "kind": "wireless",
            "site": device["site"],
            "members": {uid: []},
            "fields": {"ssid": "Fixture", "group": "North", "vlan": "123"},
        },
    )
    assert plan.is_success, plan.text
    assert (
        plan.json()["devices"][0]["after"] == "SSID Fixture → VLAN 123 · AP group North"
    )
    text = client.get("/inventory").text + client.get(f"/devices/{uid}/history").text
    assert not any(s in text for s in (*SECRETS, "lab-laptop", "02:5a:00:00:00:11"))


def test_c9800_degraded(ranges):
    from drivers import Catalyst9800

    responses = c9800("17.12")["responses"]
    join_rows = responses[JOIN]["Cisco-IOS-XE-wireless-ap-global-oper:ap-join-stats"]

    # Optional client tables missing: the AP list and counts stay, client details are unknown.
    failures = {STA + "traffic-stats": 404, STA + "client-wsa-info": 403}
    result = read(Catalyst9800(controller(responses, failures=failures)))
    assert result["status"] == "online"
    stations = [c for r in result["_ap_reports"].values() for c in r["clients"] or []]
    assert stations and all(
        c["rssi"] is None and c["hostname"] is None for c in stations
    )

    # 401 on a required table ends the poll rather than reporting partial data.
    with pytest.raises(httpx.HTTPStatusError):
        read(Catalyst9800(controller(responses, failures={JOIN: 401})))

    # 17.6-style rows without dot11-state and no readable co-state: clients unknown, not zero.
    stateless = json.loads(json.dumps(responses))
    for row in stateless[DOT11]["Cisco-IOS-XE-wireless-client-oper:dot11-oper-data"]:
        del row["dot11-state"]
    del stateless[COMMON]
    result = read(Catalyst9800(controller(stateless)))
    assert all(r["clients"] is None for r in result["_ap_reports"].values())
    assert result["clients"] == 3  # the controller's own counter is still read

    # Without the global counters, a count derived from unread tables stays unknown.
    counters = {
        "Cisco-IOS-XE-wireless-ap-global-oper:ap-global-oper-data/emltd-join-count-stat/joined-aps-count": 404,
        "Cisco-IOS-XE-wireless-client-global-oper:client-global-oper-data/client-global-stats-data/session-stats/cur-ms-entries": 404,
    }
    result = read(Catalyst9800(controller(stateless, failures=counters)))
    assert result["joined_aps"] == 2 and result["clients"] is None
    assert result["status"] == "partial" and "client count" in result["reason"]

    # An AP whose join state is unreadable keeps the joined count unknown.
    broken = json.loads(json.dumps(responses))
    rows = broken[JOIN]["Cisco-IOS-XE-wireless-ap-global-oper:ap-join-stats"]
    rows[0]["ap-join-info"]["is-joined"] = "true"
    result = read(Catalyst9800(controller(broken, failures=counters)))
    assert result["joined_aps"] is None and "AP join data" in result["reason"]

    # Empty controller: no APs, no clients, both reported as zero from complete reads.
    empty = json.loads(json.dumps(responses))
    empty[JOIN] = {"Cisco-IOS-XE-wireless-ap-global-oper:ap-join-stats": []}
    result = read(Catalyst9800(controller(empty, failures=counters)))
    assert result["joined_aps"] == 0 and result["clients"] == 0
    assert result["access_points"] == [] and result["_ap_reports"] == {}
    assert result["status"] == "online"

    # Neither AP model answers: the AP list is unknown, not empty.
    result = read(
        Catalyst9800(controller(responses, failures={JOIN: 404, CAPWAP: 404}))
    )
    assert result["access_points"] is None and "AP join data" in result["reason"]

    # A disconnected AP keeps 0.0.0.0. That is not shown as its address.
    assert join_rows[2]["ap-join-info"]["ap-ip-addr"] == "0.0.0.0"
    spare = next(
        p
        for p in read(Catalyst9800(controller(responses)))["access_points"]
        if p["name"] == "AP-Spare"
    )
    assert spare["address"] is None and spare["joined"] is False


def aruba(fixture, paths):
    def reply(request):
        assert request.url.port == 4343
        assert "fixture-token" not in str(request.url)
        paths.append(request.url.path)
        if request.url.path == "/v1/api/login":
            return httpx.Response(200, json=fixture["login"])
        if request.url.path == "/v1/api/logout":
            return httpx.Response(200)
        csrf = fixture["login"]["_global_result"].get("X-CSRF-Token")
        assert request.headers.get("X-CSRF-Token") == csrf
        assert "SESSION=fixture-token" in request.headers["Cookie"]
        return httpx.Response(200, json=fixture["ssid_prof"])

    return httpx.MockTransport(reply)


@pytest.mark.parametrize("version", AOS8)
def test_aos8_release(version, client, monkeypatch):
    import drivers
    import poll
    import remote_results

    fixture = aos8(version)
    paths: list = []
    driver = drivers.ArubaMobility(aruba(fixture, paths))
    result = read(driver)
    assert paths == [
        "/v1/api/login",
        "/v1/configuration/object/ssid_prof",
        "/v1/api/logout",
    ]
    assert result["status"] == "partial"
    assert [(w["ssid"], w["profile"], w["enabled"]) for w in result["_wlans"]] == [
        ("Corp", "corp-ssid", True),
        ("Guest", "guest-ssid", None),
        ("aruba-ap", "default", False),
    ]
    assert "fixture-secret" not in json.dumps(result)
    assert remote_results.normalize(json.loads(json.dumps(result)), "aos8")["_wlans"]
    monkeypatch.setitem(poll.DRIVERS, "aos8", lambda: driver)
    login(client)
    uid = client.post("/devices", json=dict(device, platform="aos8")).json()["id"]
    assert asyncio.run(poll.once())
    assert len(client.get("/wireless/ssids").json()[uid]["networks"]) == 3
    assert client.get("/wireless/clients").json()["total"] == 0


def test_aos8_login_refused(ranges):
    import drivers

    fixture = aos8("8.10")
    fixture["login"]["_global_result"]["status"] = "1"
    paths: list = []
    with pytest.raises(ValueError):
        read(drivers.ArubaMobility(aruba(fixture, paths)))
    assert paths == ["/v1/api/login"]
