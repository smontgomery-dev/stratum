"""Wi-Fi health: the rules, what each controller's report gives them, and who may read it."""

import asyncio
import json
from datetime import UTC, datetime

import httpx

import drivers
import remote_results
import unifi_lab
import wifi_health
import wireless
from test_app import device, login
from test_wireless import (
    AP_MAC,
    ASSOC,
    RRM,
    SIGNALS,
    STA,
    STATION,
    UTIL,
    controller_responses,
)

NOW = 1_800_000_000


def facts(**more):
    """A client with a good link on a calm channel."""
    station = {
        "mac": "02:00:00:00:00:09",
        "ssid": "Staff",
        "slot": 1,
        "channel": 44,
        "rssi": -55,
        "hostname": "laptop",
        "ip": "192.0.2.9",
        "mobility": None,
        "snr": 38,
        "retries_pct": 4,
    }
    station.update(more.pop("station", {}))
    base = {
        "platform": "c9800",
        "station": station,
        "radio": {"slot": 1, "band": "5 GHz", "channel": 44, "utilization": 12},
        "rf": None,
        "ap": {"uplink_mbps": 1000, "booted": NOW - 90000},
        "ap_name": "Lobby",
        "crowd": 6,
        "same_channel": 0,
        "faster": [],
        "addressed": True,
        "seen": {
            "n": 30,
            "read": 30,
            "weak": 0,
            "moves": 0,
            "aps": 1,
            "best_here": -52,
        },
        "now": NOW,
    }
    return {**base, **more}


def codes(health):
    return [(x["code"], x["severity"]) for x in health["findings"]]


def state(health, key):
    return next(c["state"] for c in health["checks"] if c["key"] == key)


def test_good_client():
    health = wifi_health.judge(facts())
    assert health["verdict"] == "good" and health["findings"] == []
    # The controller had no timed move, and the answer says so instead of "fine".
    assert state(health, "roaming") == "unknown"
    assert {c["state"] for c in health["checks"] if c["key"] != "roaming"} == {"ok"}


def test_signal():
    def judge(rssi, **seen):
        f = facts(station={"rssi": rssi, "snr": rssi + 92})
        f["seen"].update(best_here=rssi, **seen)
        return wifi_health.judge(f)

    assert codes(judge(-67)) == []
    assert codes(judge(-68)) == [("signal", "warn")]
    assert codes(judge(-75)) == [("signal", "warn")]
    assert codes(judge(-76)) == [("signal", "bad")]
    # A weak signal explains the small distance to the noise. It is one problem.
    assert state(judge(-76), "snr") == "warn"
    # Good right now, weak for most of the hour.
    dips = judge(-60, weak=16)
    assert (
        codes(dips) == [("signal", "warn")]
        and "16 of 30" in dips["findings"][0]["text"]
    )
    assert codes(judge(-60, weak=2, read=3)) == []
    # Strong before on the same access point: it walked away and did not let go.
    f = facts(station={"rssi": -80, "snr": 12})
    away = wifi_health.judge(f)
    assert codes(away) == [("far", "bad")] and away["verdict"] == "poor"
    assert "from -52 to -80 dBm" in away["findings"][0]["text"]
    f["seen"]["best_here"] = -74
    f["rf"] = {"power_dbm": 5}
    quiet = wifi_health.judge(f)["findings"][0]
    assert quiet["code"] == "signal" and "only 5 dBm" in quiet["fix"]


def test_noise():
    loud = wifi_health.judge(facts(station={"rssi": -64, "snr": 9}))
    assert (
        codes(loud) == [("noise", "bad")] and "-73 dBm" in loud["findings"][0]["text"]
    )
    # Without the client's own reading, the radio's noise floor stands in.
    f = facts(station={"rssi": -70, "snr": None}, rf={"noise": -80})
    assert ("noise", "warn") in codes(wifi_health.judge(f))


def test_channel():
    scan = [
        {"channel": 1, "busy": 71, "networks": 9, "noise": -90, "strongest": -50},
        {"channel": 3, "busy": 1, "networks": 0, "noise": -90, "strongest": None},
        {"channel": 11, "busy": 18, "networks": 2, "noise": -90, "strongest": -70},
    ]
    rf = {
        "channel": 1,
        "utilization": 76,
        "rx_util": 4,
        "tx_util": 6,
        "interference": 3,
        "scan": scan,
    }
    f = facts(
        station={"channel": 1},
        radio={"slot": 0, "band": "2.4 GHz", "channel": 1, "utilization": 76},
        rf=rf,
        faster=["5 GHz"],
        same_channel=2,
    )
    health = wifi_health.judge(f)
    assert codes(health) == [("channel", "bad"), ("band", "info")]
    first = health["findings"][0]
    assert "Only 10% is traffic of Lobby itself" in first["text"]
    assert "2 other access points of yours" in first["text"]
    # Channel 3 is calmer still, but overlaps with 1 and 6.
    assert "Move this radio to channel 11" in first["fix"]
    rf["interference"] = 30
    assert (
        "30% is taken by things that are not Wi-Fi"
        in (wifi_health.judge(f)["findings"][0]["text"])
    )
    f["radio"]["utilization"] = 49
    health = wifi_health.judge(f)
    # 2.4 GHz alone is a hint and does not lower the verdict.
    assert codes(health) == [("band", "info")] and health["verdict"] == "good"


def test_roaming():
    def move(ago, name, ms=None, how=None):
        event = {"stamp": NOW - ago, "ap_name": name}
        return event | ({"ms": ms} if ms else {}) | ({"how": how} if how else {})

    calm = [
        move(9000, "A", 4000),
        move(8000, "B", 60, "11r"),
        move(500, "A", 90, "okc"),
    ]
    health = wifi_health.judge(facts(station={"mobility": calm}))
    # The first association took four seconds, but that was not a roam.
    assert codes(health) == [] and state(health, "roaming") == "ok"
    slow = [*calm, move(300, "B", 2300, "full")]
    health = wifi_health.judge(facts(station={"mobility": slow}))
    assert codes(health) == [("roaming", "bad")]
    assert "1 of 3 moves" in health["findings"][0]["text"]
    assert "802.11r" in health["findings"][0]["fix"]
    fast = [*calm, move(300, "B", 700, "11r")]
    health = wifi_health.judge(facts(station={"mobility": fast}))
    assert codes(health) == [("roaming", "warn")]
    assert "RADIUS" in health["findings"][0]["fix"]
    hops = [move(3000 - 60 * i, "AB"[i % 2]) for i in range(8)]
    assert codes(wifi_health.judge(facts(station={"mobility": hops}))) == [
        ("hopping", "warn")
    ]
    # Many access points in a row is a client that is carried around.
    walk = [move(3000 - 60 * i, f"AP{i}") for i in range(8)]
    assert codes(wifi_health.judge(facts(station={"mobility": walk}))) == []
    again = [move(3000 - 60 * i, "A") for i in range(5)]
    assert codes(wifi_health.judge(facts(station={"mobility": again}))) == [
        ("rejoining", "warn")
    ]
    # Other controllers: moves counted from the polls.
    f = facts(platform="unifi")
    f["seen"].update(moves=7, aps=2)
    health = wifi_health.judge(f)
    assert codes(health) == [("hopping", "warn")]
    roam = next(c for c in health["checks"] if c["key"] == "roaming")
    assert roam["value"] == "7 moves in the last hour" and "UniFi" in roam["text"]


def test_other_causes():
    assert codes(wifi_health.judge(facts(crowd=30))) == [("crowd", "warn")]
    assert codes(wifi_health.judge(facts(crowd=50))) == [("crowd", "bad")]
    alone = wifi_health.judge(facts(station={"retries_pct": 45}))
    assert codes(alone) == [("retries", "bad")]
    assert "Nothing else here explains it" in alone["findings"][0]["fix"]
    # Together with a cause, the repeats follow from it and come after it.
    both = wifi_health.judge(facts(station={"retries_pct": 45, "rssi": -80}))
    assert [c for c, _ in codes(both)] == ["far", "retries"]
    # The radio's average stands in, with its own limit.
    f = facts(rf={"tx_frames": 700, "retries": 300})
    del f["station"]["retries_pct"]
    health = wifi_health.judge(f)
    assert codes(health) == [("retries", "warn")]
    slow = facts(ap={"uplink_mbps": 100, "booted": NOW - 600})
    assert codes(wifi_health.judge(slow)) == [("uplink", "warn"), ("restart", "info")]


def test_address():
    f = facts(station={"ip": None})
    assert codes(wifi_health.judge(f)) == [("address", "warn")]
    f["seen"]["n"] = 1  # it has only just joined
    assert state(wifi_health.judge(f), "address") == "unknown"
    f["seen"]["n"], f["addressed"] = 30, False  # this controller lists no addresses
    assert state(wifi_health.judge(f), "address") == "unknown"
    made_up = wifi_health.judge(facts(station={"ip": "169.254.7.7"}))
    assert codes(made_up) == [("address", "bad")]


def test_nothing_reported():
    """A controller that says only who is connected gives no verdict, and no guess."""
    bare = {
        k: None
        for k in ("ssid", "slot", "channel", "rssi", "hostname", "ip", "mobility")
    }
    health = wifi_health.judge(
        {
            "platform": "unifi",
            "station": {"mac": "02:00:00:00:00:09", **bare},
            "now": NOW,
        }
    )
    assert health["verdict"] == "unknown" and health["findings"] == []
    assert {c["state"] for c in health["checks"]} == {"unknown"}
    assert all(c["text"] for c in health["checks"])


# ------------------------------------------------------------------ what is read


def test_catalyst_readings():
    row = {
        "ms-mac-address": STATION.lower(),
        "most-recent-rssi": -57,
        "most-recent-snr": 33,
        "pkts-tx": "4000",
        "tx-retries": "1000",
        "speed": 866,
        "spatial-stream": 2,
    }
    reports = wireless.Reports([])
    station = reports.clients[STATION.lower()] = {"rssi": None}
    reports.signals([row])
    assert {k: station[k] for k in ("snr", "retries_pct", "rate_mbps", "streams")} == {
        "snr": 33,
        "retries_pct": 25,
        "rate_mbps": 866,
        "streams": 2,
    }
    # Zero means not measured, and a handful of frames says nothing.
    station = reports.clients[STATION.lower()] = {"rssi": None}
    reports.signals([{**row, "most-recent-snr": 0, "speed": 0, "pkts-tx": "499"}])
    assert not {"snr", "retries_pct", "rate_mbps"} & set(station)
    at = datetime.now(UTC).replace(microsecond=0)
    entry = {"ap-name": "Lab-1", "ms-assoc-time": at.isoformat(), "run-latency": 840}
    entry["dot11-roam-type"] = "dot11-roam-type-slow-11i"
    first = {**entry, "ap-name": "Lab-0", "dot11-roam-type": "dot11-roam-type-none"}
    reports.mobility(
        [
            {
                "client-mac": STATION,
                "mobility-history": {"entry": [first, entry, entry]},
            }
        ]
    )
    stamp = int(at.timestamp())
    assert station["mobility"] == [
        {"stamp": stamp, "ap_name": "Lab-0", "ms": 840},
        {"stamp": stamp, "ap_name": "Lab-1", "ms": 840, "how": "full"},
    ]


def test_unifi_readings(monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")

    def read(**options):
        console = unifi_lab.Console(**options)
        result = asyncio.run(
            drivers.UniFi(console.transport()).collect(
                "192.0.2.10", "default", unifi_lab.KEY
            )
        )
        # A site connector sends the same report through its contract.
        remote_results.Controller.model_validate(
            {
                k: v
                for k, v in result.items()
                if k in ("status", "clients", "access_points", "_ap_reports")
            }
        )
        reports = result["_ap_reports"].values()
        radios = [r for x in reports for r in x["radios"] or []]
        return {c["mac"]: c for x in reports for c in x["clients"]}, radios

    clients, radios = read()
    phone = clients["02:aa:00:00:00:02"]
    assert (phone["snr"], phone["retries_pct"], phone["rate_mbps"]) == (36, 8, 867)
    assert phone["streams"] == 2 and phone["since"] == 1766500000
    assert "snr" not in clients["02:aa:00:00:00:03"]  # no noise level for this one
    assert {r["band"]: r["utilization"] for r in radios if r["utilization"]} == {
        "2.4 GHz": 74,
        "5 GHz": 12,
    }
    clients, radios = read(legacy=False)
    assert all(r["utilization"] is None for r in radios)
    assert "snr" not in clients["02:aa:00:00:00:02"]


def test_fortigate_readings():
    gate = drivers.FortiFabric()
    gate.hosts = {}
    gate.tables = {
        "stations": [
            {
                "mac": "02:00:00:00:02:01",
                "wtp_id": "FP1",
                "wtp_radio": 1,
                "ssid": "Corp",
                "channel": 6,
                "signal": -71,
                "snr": 24,
                "noise": -95,
                "tx_retry_percentage": 22,
                "data_rate_bps": 130000000,
                "association_time": 1766500000,
            }
        ]
    }
    reports: dict = {"ap": {"clients": []}}
    gate.stations(reports, {"FP1": "ap"})
    (found,) = reports["ap"]["clients"]
    assert (found["snr"], found["retries_pct"], found["rate_mbps"]) == (24, 22, 130)
    remote_results.Station.model_validate(found)


# ------------------------------------------------------------------ the pages


def test_health_api(client, monkeypatch):
    import db
    import poll

    login(client)
    uid = client.post("/devices", json=dict(device, platform="c9800")).json()["id"]
    responses = controller_responses()
    other = "02:00:11:22:33:55"
    responses[ASSOC][STA + "dot11-oper-data"][1:] = [
        {
            "ap-mac-address": AP_MAC,
            "ms-mac-address": other,
            "dot11-state": "associated",
            "ms-ap-slot-id": 1,
            "vap-ssid": "Lab WiFi",
            "current-channel": 44,
        }
    ]
    responses[UTIL][RRM + "rrm-measurement"][1]["load"]["cca-util-percentage"] = 81
    signal = responses[SIGNALS][STA + "traffic-stats"]
    signal.append({"ms-mac-address": other, "most-recent-rssi": -50})

    def respond(request):
        return httpx.Response(
            200, json=responses[request.url.path.removeprefix("/restconf/data/")]
        )

    driver = poll.DRIVERS["c9800"](httpx.MockTransport(respond))
    now = db.now()

    def snapshot(stamp, rssi):
        signal[0].update({"most-recent-rssi": rssi, "most-recent-snr": rssi + 95})
        client.post(f"/devices/{uid}/refresh").raise_for_status()
        monkeypatch.setattr(poll, "now", lambda: stamp)
        assert asyncio.run(poll.once(driver))

    snapshot(now - 7200, -40)  # too long ago to count
    for i, rssi in enumerate((-55, -62, -79)):
        snapshot(now - 240 + 120 * i, rssi)
    page = client.get("/wireless/health").json()
    assert page["total"] == 2 and page["totals"]["poor"] == 2
    first, second = page["clients"]
    assert first["mac"] == STATION.lower() and first["codes"] == ["far", "channel"]
    # No address for the second one, though the first has one.
    assert second["codes"] == ["channel", "address"]
    assert [(x["code"], x["clients"]) for x in page["causes"]] == [
        ("channel", 2),
        ("far", 1),
        ("address", 1),
    ]
    assert page["causes"][0]["aps"][0]["name"] == "Lab-1"
    assert page["controllers"][0]["reads_clients"]
    path = f"/devices/{uid}/clients/{first['id']}/health"
    detail = client.get(path).json()
    assert detail["verdict"] == "poor" and detail["ap_name"] == "Lab-1"
    assert "from -55 to -79 dBm" in detail["findings"][0]["text"]
    assert client.get("/wireless/health?site=Elsewhere").json()["controllers"] == []
    assert client.get(f"/devices/{uid}/clients/nobody/health").status_code == 404

    def member(name, site, role="viewer"):
        client.post(
            "/members",
            json={
                "username": name,
                "password": "only-for-testing",
                "site": site,
                "role": role,
            },
        ).raise_for_status()

    client.post("/sites", json={"name": "Other site"}).raise_for_status()
    member("watcher", device["site"])
    member("restricted", "Other site")
    login(client, "watcher")
    seen = client.get("/wireless/health").json()
    assert STATION.lower() not in json.dumps(seen)
    assert seen["clients"][0]["mac"] == "••:••:••:01:23:45"
    assert client.get(path).status_code == 200
    login(client, "restricted")
    assert client.get("/wireless/health").json()["clients"] == []
    assert client.get(path).status_code == 404
    login(client)
    organization = client.post(
        "/organizations", json={"name": "Other", "collector": "isolated"}
    ).json()["id"]
    client.headers["X-Stratum-Organization"] = organization
    assert client.get("/wireless/health").json()["controllers"] == []
    assert client.get(path).status_code == 404
    del client.headers["X-Stratum-Organization"]
    # A report that is too old is not judged.
    monkeypatch.setattr(wifi_health, "now", lambda: now + 7200)
    stale = client.get("/wireless/health").json()
    assert stale["total"] == 0 and not stale["controllers"][0]["current"]
    assert client.get(path).status_code == 404
