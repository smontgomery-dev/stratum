"""Sanitized IOS XE 17.12.1 examples. No controller connections."""

import asyncio
import json

import httpx
import pytest

from test_app import device, login
from test_platforms import rest_fixtures

AP = "Cisco-IOS-XE-wireless-ap-global-oper:"
CLIENT = "Cisco-IOS-XE-wireless-client-global-oper:"
JOINED = AP + "ap-global-oper-data/emltd-join-count-stat/joined-aps-count"
CLIENTS = (
    CLIENT
    + "client-global-oper-data/client-global-stats-data/session-stats/cur-ms-entries"
)
APS = AP + "ap-global-oper-data/ap-join-stats"


def controller_responses():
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
        CLIENTS: {CLIENT + "cur-ms-entries": 0},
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
    d = client.get("/inventory").json()["devices"][0]
    latest = d["latest"]
    assert d["platform"] == "c9800" and latest["status"] == "online"
    assert latest["model"] == "C9800-L-F-K9" and latest["release"] == "17.12"
    assert latest["ports"] is None
    assert latest["clients"] == 0 and latest["joined_aps"] == 1
    assert latest["access_points"] == [
        {"name": "Lab-1", "address": "192.0.2.40", "joined": True},
        {"name": "Lab-2", "address": None, "joined": False},
    ]
    history = client.get(f"/devices/{uid}/history").json()
    assert history == [{k: v for k, v in latest.items() if k != "access_points"}]
    for value in ("fixture-secret", "private diagnostic", "02:00:00:00:00:01"):
        assert value not in json.dumps([d, history])
    login(client, "viewer")
    assert client.post(f"/devices/{uid}/refresh").status_code == 403
    login(client)
    other = client.post(
        "/organizations", json={"name": "Other", "collector": "isolated"}
    ).json()["id"]
    client.headers["X-Stratum-Organization"] = other
    assert client.get("/inventory").json()["devices"] == []
    assert client.get(f"/devices/{uid}/history").json() == []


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

    responses[JOINED] = {AP + "joined-aps-count": 0}
    responses[APS] = {AP + "ap-join-stats": []}
    result = read()
    assert result["status"] == "online" and result["joined_aps"] == 0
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
    assert point == {"name": None, "address": None, "joined": None}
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
