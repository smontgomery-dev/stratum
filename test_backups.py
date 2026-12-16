import asyncio

import httpx

import config_reader
import db
import poll
from test_app import login
from test_workflows import enroll


def capture(client, uid, value):
    base = f"/devices/{uid}/backups"
    assert client.post(base, json={"hours": 6, "immediate": True}).json()["queued"]
    d = poll.claim()
    assert d["backup"]
    poll.record(d, {"release": "17.12", "status": "online", "_config": value})
    return client.get(base).json()["versions"]


def test_backup(client):
    login(client)
    uid = enroll(client)
    base = f"/devices/{uid}/backups"

    def get(req):
        assert str(req.url).endswith("native?content=config")
        return httpx.Response(
            200, json={"native": {"hostname": "lab", "password": "sensitive"}}
        )

    result = {"status": "online", "release": "17.12.2"}
    asyncio.run(
        config_reader.capture(
            "iosxe",
            "192.0.2.20",
            ["monitor", "fixture"],
            result,
            httpx.MockTransport(get),
        )
    )
    config = result["_config"]
    assert "sensitive" not in config and "hostname" in config
    assert len(capture(client, uid, config)) == 1
    versions = capture(client, uid, config)
    assert len(versions) == 1
    path = base + "/" + versions[0]["id"]
    assert client.get(path).json()["config"] == config
    with db.engine.connect() as c:
        for query in (
            "SELECT latest FROM devices",
            "SELECT encrypted FROM config_versions",
            "SELECT payload FROM samples",
        ):
            assert all("hostname" not in row[0] for row in db.run(c, query))
    login(client, "viewer")
    assert client.get(path).status_code == 403


def test_compare(client):
    login(client)
    uid = enroll(client)
    first = capture(client, uid, "a\nb")[0]["id"]
    last = next(v["id"] for v in capture(client, uid, "a\nc\nd") if v["id"] != first)
    path = f"/devices/{uid}/comparison?left={first}&right="
    rows = client.get(path + last).json()["rows"]
    assert rows[0][0] == "equal" and rows[1][2:] == ["b", 2, "c"] and rows[2][1] is None
    assert client.get(path + "missing").status_code == 404
    login(client, "viewer")
    assert client.get(path + last).status_code == 403


def test_moving_device_requires_new_capture(client):
    login(client)
    uid = enroll(client)
    history = f"/devices/{uid}/backups"
    first = capture(client, uid, "hostname old")[0]["id"]
    assert client.post(f"/devices/{uid}/site", json={"name": "other"}).is_success
    assert client.get(history).json() == {"schedule": {}, "versions": []}
    assert client.get(history + "/" + first).status_code == 404
    assert len(capture(client, uid, "hostname new")) == 1
    assert client.get(history + "/" + first).status_code == 404
