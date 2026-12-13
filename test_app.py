import asyncio
import json
import os
import tempfile
from pathlib import Path

import httpx
import pytest
import yaml
from fastapi.testclient import TestClient


@pytest.fixture
def client(monkeypatch):
    with tempfile.TemporaryDirectory() as folder:
        monkeypatch.setenv("STATE", folder)
        monkeypatch.setenv("DATABASE_URL", "sqlite:///" + folder + "/test.db")
        monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
        import api
        import db

        original = db.engine
        from sqlalchemy import create_engine

        engine = create_engine(os.environ["DATABASE_URL"])
        import poll

        for module in (db, api, poll):
            monkeypatch.setattr(module, "engine", engine)
        monkeypatch.setattr(db, "root", Path(folder))
        with TestClient(
            api.app, base_url="https://test", headers={"x-stratum": "1"}
        ) as c:
            with engine.begin() as conn:
                for role in ("admin", "viewer"):
                    db.run(
                        conn,
                        "INSERT INTO users VALUES(:r,:d,:r)",
                        r=role,
                        d=db.digest("only-for-testing"),
                    )
            yield c
        engine.dispose()
        original.dispose()


device = dict(
    name="lab",
    address="192.0.2.20",
    site="sandbox",
    username="monitor",
    password="fixture-secret",
)


def login(c, role="admin"):
    assert c.post(
        "/login", json=dict(username=role, password="only-for-testing")
    ).is_success


def test_security(client):
    assert client.get("/inventory").status_code == 401
    assert client.post("/login", headers={"x-stratum": ""}).status_code == 403
    login(client, "viewer")
    assert client.post("/devices", json=device).status_code == 403
    assert client.get("/audit").status_code == 403
    client.post("/logout")
    assert client.get("/inventory").status_code == 401
    login(client)
    assert (
        client.post("/devices", json=dict(device, address="127.0.0.1")).status_code
        == 422
    )
    assert (
        "fixture-secret"
        not in client.post("/devices", json=dict(device, address="bad")).text
    )


@pytest.mark.parametrize("mode", ["single", "list", "partial", "timeout"])
def test_poll(client, mode):
    import db
    import poll
    from drivers import Nexus

    login(client)
    uid = client.post("/devices", json=device).json()["id"]
    assert client.post("/devices", json=device).status_code == 409
    calls = []

    def respond(req):
        calls.append((str(req.url), json.loads(req.content)["ins_api"]["input"]))
        if mode == "timeout":
            raise httpx.ReadTimeout("timeout")
        row = dict(interface="Eth1/1", state="connected", speed="10G", vlan="10")
        version = dict(chassis_id="Nexus test", kickstart_ver_str="9.3( simulated )")
        ports = {"TABLE_interface": {"ROW_interface": [row] if mode == "list" else row}}
        output = dict(
            code="400" if mode == "partial" and len(calls) == 2 else "200",
            body=version if len(calls) == 1 else ports,
        )
        return httpx.Response(200, json={"ins_api": {"outputs": {"output": output}}})

    driver = Nexus(httpx.MockTransport(respond))
    assert asyncio.run(poll.once(driver))
    assert not asyncio.run(poll.once(driver))
    assert calls == [
        ("https://192.0.2.20/ins", s)
        for s in ["show version", "show interface status"][: len(calls)]
    ]
    inv = client.get("/inventory")
    assert "fixture-secret" not in inv.text
    latest = inv.json()["devices"][0]["latest"]
    assert latest["status"] == {"partial": "partial", "timeout": "error"}.get(
        mode, "online"
    )
    if mode in ("single", "list"):
        assert latest["ports"][0]["state"] == "connected"
    assert client.get(f"/devices/{uid}/history").json() == [latest]
    assert client.post(f"/devices/{uid}/refresh").is_success
    assert poll.claim() and not poll.claim()
    with db.engine.connect() as c:
        assert "fixture-secret" not in db.run(c, "SELECT secret FROM devices").scalar()


def test_specs():
    assert "api" in yaml.safe_load(Path("compose.yaml").read_text())["services"]
    assert {d["kind"] for d in yaml.safe_load_all(Path("k8s.yaml").read_text())} >= {
        "Deployment",
        "Service",
    }


def test_web(client):
    import re

    page = client.get("/")
    assert page.status_code == 200
    assert "frame-ancestors 'none'" in page.headers["content-security-policy"]
    js = client.get("/app.js").text
    assert client.get("/style.css").status_code == 200
    refs = set(re.findall(r"\$\('([a-z]+)'\)", js))
    assert refs <= set(re.findall(r'id="([a-z]+)"', page.text + js))
    assert "/devices" in client.get("/openapi.json").json()["paths"]
    assert client.get("/health").json()["ready"]


def test_branding(client):
    page = client.get("/").text
    assert page.count('src="/stratum.png"') == 2
    assert 'rel="icon" type="image/png" href="/stratum.png"' in page
    logo = client.get("/stratum.png")
    assert logo.status_code == 200
    assert logo.headers["content-type"] == "image/png"
    assert logo.content == Path("stratum.png").read_bytes()
    assert logo.content.startswith(b"\x89PNG\r\n\x1a\n")


def test_lease_recovery(client):
    import db
    import poll

    login(client)
    uid = client.post("/devices", json=device).json()["id"]
    prior = poll.claim()
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET until_at=0")
    current = poll.claim()
    poll.record(prior, {"status": "error"})
    poll.record(current, {"status": "online"})
    samples = client.get(f"/devices/{uid}/history").json()
    assert [s["status"] for s in samples] == ["online"]


def test_cluster_rejects_sqlite(client, monkeypatch):
    import db

    monkeypatch.setenv("KUBERNETES_SERVICE_HOST", "test")
    with pytest.raises(RuntimeError, match="PostgreSQL"):
        db.init()
