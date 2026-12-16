"""Connector credential scans and adoption, with simulated devices only."""

import asyncio
import json

import httpx
import pytest

from test_app import device, login
from test_connectors import SITE, prepare

SCAN = {
    "site": SITE,
    "username": "monitor-scan",
    "password": "scan-fixture-secret",
    "platforms": ["nxos", "ios"],
    "networks": "192.0.2.16/29",
}
IDLE = {"poll": "busy", "check": None, "scan": None}


def found(address, **extra):
    base = dict.fromkeys(("model", "serial", "release", "hostname"))
    return {**base, "address": address, "platform": "nxos", "status": "online", **extra}


def test_scan_and_adopt(client):
    import connector_hub as hub
    import connectors

    pairing = prepare(client)
    identity = connectors.authenticate("scan-cert", pairing["code"])

    # Scans run only on a connector, inside the site's ranges, one at a time.
    assert client.post("/sites", json={"name": "plain"}).is_success
    assert (
        client.post("/discovery/scans", json=dict(SCAN, site="plain")).status_code
        == 409
    )
    for networks in ("192.0.2.128/29", "192.0.0.0/21", "not-a-network"):
        assert (
            client.post(
                "/discovery/scans", json=dict(SCAN, networks=networks)
            ).status_code
            == 422
        )
    assert (
        client.post(
            "/discovery/scans", json=dict(SCAN, platforms=["c9800"])
        ).status_code
        == 422
    )
    scan = client.post("/discovery/scans", json=SCAN)
    assert scan.status_code == 201
    uid = scan.json()["id"]
    assert client.post("/discovery/scans", json=SCAN).status_code == 409
    listed = client.get("/discovery/scans?site=" + SITE)
    assert listed.json()[0]["state"] == "queued"
    assert "scan-fixture-secret" not in listed.text + client.get("/audit").text

    # Old site services send no scan slot and are never handed a scan.
    assert "scan" not in hub.exchange(identity, {"poll": "busy", "check": None})
    job = hub.exchange(identity, IDLE)["scan"]
    assert job["networks"] == "192.0.2.16/29" and job["password"] == SCAN["password"]
    assert job["platforms"] == ["nxos", "ios"]
    assert client.get("/discovery/scans").json()[0]["state"] == "running"

    # Extra fields, such as raw vendor output, reject the whole report.
    bad = {"id": uid, "result": {"scanned": 6, "found": [found("192.0.2.21", raw="x")]}}
    with pytest.raises(ValueError):
        hub.exchange(identity, dict(IDLE, scan=bad))
    report = {
        "scanned": 6,
        "found": [
            found(
                "192.0.2.21",
                hostname="core a",
                model="N9K",
                serial="S1",
                release="10.3",
            ),
            found(
                "192.0.2.22",
                platform=None,
                status="error",
                reason="Authentication failed.",
            ),
            found("192.0.2.23", platform="eos"),  # platform that was not requested
            found("192.0.2.200"),  # outside the scan
            found("192.0.2.18", hostname="lab"),  # already enrolled below
        ],
    }
    assert client.post(
        "/devices", json=dict(device, address="192.0.2.18", name="old")
    ).is_success
    hub.exchange(identity, dict(IDLE, scan={"id": uid, "result": report}))
    result = client.get("/discovery/scans").json()[0]
    assert result["state"] == "complete" and result["scanned"] == 6
    assert [f["address"] for f in result["found"]] == [
        "192.0.2.18",
        "192.0.2.21",
        "192.0.2.22",
    ]
    assert result["found"][0]["managed"] and not result["found"][1]["managed"]

    # Adopt enrolls through the normal checks, with the scan's account.
    adopted = client.post(
        f"/discovery/scans/{uid}/adopt",
        json={"addresses": ["192.0.2.21", "192.0.2.22", "192.0.2.18", "192.0.2.99"]},
    ).json()
    assert [(d["address"], d["name"]) for d in adopted["created"]] == [
        ("192.0.2.21", "core-a")
    ]
    assert {s["address"] for s in adopted["skipped"]} == {
        "192.0.2.22",
        "192.0.2.18",
        "192.0.2.99",
    }
    inventory = client.get("/inventory").json()["devices"]
    new = next(d for d in inventory if d["address"] == "192.0.2.21")
    assert new["platform"] == "nxos" and new["site"] == SITE
    assert client.get("/discovery/scans").json()[0]["found"][1]["adopted"]
    again = client.post(
        f"/discovery/scans/{uid}/adopt", json={"addresses": ["192.0.2.21"]}
    )
    assert not again.json()["created"]
    assert "adopt" in client.get("/audit").text

    # The adopted switch is polled with the scanned account.
    import db

    with db.engine.connect() as c:
        secret = db.run(
            c, "SELECT secret FROM devices WHERE id=:i", i=new["id"]
        ).scalar()
    assert json.loads(db.vault().decrypt(secret.encode()))[0] == "monitor-scan"

    # Other organizations and viewers see nothing and change nothing.
    org = client.post(
        "/organizations", json={"name": "Other", "collector": "east"}
    ).json()
    client.headers["X-Stratum-Organization"] = org["id"]
    assert client.get("/discovery/scans").json() == []
    assert (
        client.post(
            f"/discovery/scans/{uid}/adopt", json={"addresses": ["192.0.2.21"]}
        ).status_code
        == 404
    )
    assert client.post(f"/discovery/scans/{uid}/discard", json={}).status_code == 404
    del client.headers["X-Stratum-Organization"]
    login(client, "viewer")
    assert client.get("/discovery/scans").status_code == 403
    login(client)
    assert client.post(f"/discovery/scans/{uid}/discard", json={}).is_success
    assert client.get("/discovery/scans").json() == []


def test_lost_scan_is_retried_then_failed(client):
    import connector_hub as hub
    import connectors
    import db

    pairing = prepare(client)
    identity = connectors.authenticate("scan-cert", pairing["code"])
    uid = client.post("/discovery/scans", json=SCAN).json()["id"]
    for _ in range(2):
        assert hub.exchange(identity, IDLE)["scan"]["id"] == uid
        with db.engine.begin() as c:
            db.run(c, "UPDATE discovery_scans SET lease_until=0")
    assert "scan" not in hub.exchange(identity, IDLE)
    assert client.get("/discovery/scans").json()[0]["state"] == "failed"
    # A failed scan no longer blocks a new one.
    assert client.post("/discovery/scans", json=SCAN).status_code == 201


def test_site_sweep(monkeypatch):
    import connector
    import drivers

    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    calls = []

    async def reachable(address, port):
        return address in ("192.0.2.21", "192.0.2.22") and port == 443

    def responder(request):
        calls.append(request.url.host)
        if request.url.host == "192.0.2.22":
            return httpx.Response(401)
        body = {
            "chassis_id": "Lab-N9K",
            "proc_board_id": "SIM-9",
            "kickstart_ver_str": "10.3(4)",
            "host_name": "core-a",
        }
        return httpx.Response(
            200,
            json={"ins_api": {"outputs": {"output": {"body": body, "code": "200"}}}},
        )

    transport = httpx.MockTransport(responder)
    monkeypatch.setattr(connector, "reachable", reachable)
    monkeypatch.setattr(
        connector,
        "ConnectionMonitor",
        lambda p: drivers.ConnectionMonitor(p, transport),
    )
    job = {
        "id": "scan-1",
        "networks": "192.0.2.20/30",
        "platforms": ["nxos", "eos", "ios"],
        "username": "monitor",
        "password": "fixture-secret",
    }
    report = asyncio.run(connector.perform("scan", job))
    assert report["id"] == "scan-1" and report["result"]["scanned"] == 2
    by_address = {f["address"]: f for f in report["result"]["found"]}
    assert by_address["192.0.2.21"]["platform"] == "nxos"
    assert by_address["192.0.2.21"]["status"] in ("online", "partial")
    assert by_address["192.0.2.22"]["status"] == "error"
    # A rejected account is not retried as another platform on the same device.
    assert calls.count("192.0.2.22") == 1
    assert "fixture-secret" not in json.dumps(report)
