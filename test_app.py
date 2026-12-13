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
        server = None
        monkeypatch.setenv("STATE", folder)
        monkeypatch.setenv("DATABASE_URL", "sqlite:///" + folder + "/test.db")
        monkeypatch.delenv("STRATUM_KEY", raising=False)
        monkeypatch.delenv("KUBERNETES_SERVICE_HOST", raising=False)
        if os.getenv("STRATUM_TEST_POSTGRES") == "1":
            import pgserver
            from cryptography.fernet import Fernet

            server = pgserver.get_server(Path(folder) / "postgres", cleanup_mode="stop")
            monkeypatch.setenv("STRATUM_KEY", Fernet.generate_key().decode())
            monkeypatch.setenv(
                "DATABASE_URL",
                server.get_uri().replace("postgresql://", "postgresql+psycopg://", 1),
            )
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
        try:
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
        finally:
            engine.dispose()
            original.dispose()
            if server is not None:
                server.cleanup()


device = {
    "name": "lab",
    "address": "192.0.2.20",
    "site": "sandbox",
    "username": "monitor",
    "password": "fixture-secret",
}


def login(c, role="admin"):
    assert c.post(
        "/login", json={"username": role, "password": "only-for-testing"}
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
        row = {
            "interface": "Eth1/1",
            "state": "connected",
            "speed": "10G",
            "vlan": "10",
        }
        version = {"chassis_id": "Nexus test", "kickstart_ver_str": "9.3( simulated )"}
        ports = {"TABLE_interface": {"ROW_interface": [row] if mode == "list" else row}}
        output = {
            "code": "400" if mode == "partial" and len(calls) == 2 else "200",
            "body": version if len(calls) == 1 else ports,
        }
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
    assert page.count('src="./stratum.png"') == 2
    assert 'rel="icon" type="image/png" href="./stratum.png"' in page
    logo = client.get("/stratum.png")
    assert logo.status_code == 200
    assert logo.headers["content-type"] == "image/png"
    assert logo.content == Path("stratum.png").read_bytes()
    assert logo.content.startswith(b"\x89PNG\r\n\x1a\n")


def test_relative_assets(client, monkeypatch, tmp_path):
    import re
    from urllib.parse import urljoin

    monkeypatch.chdir(tmp_path)
    page = client.get("/index.html").text
    assert page == client.get("/").text
    assets = set(re.findall(r'(?:src|href)="(\./[^"]+)"', page))
    css = client.get("/style.css").text
    assets.update(re.findall(r'url\("([^"]+)"\)', css))
    assert assets == {"./stratum.png", "./style.css", "./app.js", "./fabric.svg"}
    for asset in assets:
        assert urljoin("/console/", asset) == "/console/" + asset[2:]
        assert client.get(asset[1:]).status_code == 200
    assert client.get("/fabric.svg").headers["content-type"] == "image/svg+xml"


def test_activity(client, monkeypatch):
    import api
    import db

    assert client.get("/activity").status_code == 401
    login(client)
    end = db.now()
    monkeypatch.setattr(api, "now", lambda: end)
    uid = client.post("/devices", json=device).json()["id"]
    with db.engine.begin() as c:
        for age, status in [
            (0, "online"),
            (1, "error"),
            (3599, "partial"),
            (3600, "online"),
        ]:
            db.run(
                c,
                "INSERT INTO samples VALUES(:id, :t, :payload)",
                id=uid,
                t=end - age,
                payload=json.dumps({"status": status}),
            )
    login(client, "viewer")
    buckets = client.get("/activity?site=sandbox").json()["buckets"]
    assert len(buckets) == 24
    assert buckets[0]["partial"] == buckets[-1]["error"] == buckets[-1]["online"] == 1
    assert sum(b["online"] for b in buckets) == 1
    assert (
        sum(b["online"] for b in client.get("/activity?hours=24").json()["buckets"])
        == 2
    )
    assert client.get("/activity?site=other").json()["buckets"][-1]["online"] == 0
    assert client.get("/activity?hours=2").status_code == 422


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
    from sqlalchemy import create_engine

    import db

    monkeypatch.setattr(db, "engine", create_engine("sqlite://"))
    monkeypatch.setenv("KUBERNETES_SERVICE_HOST", "test")
    with pytest.raises(RuntimeError, match="PostgreSQL"):
        db.init()


def test_enrollment_setting(client, monkeypatch):
    login(client)
    assert client.get("/inventory").json()["enrollment_enabled"]
    monkeypatch.setenv("MANAGEMENT_CIDRS", "")
    assert not client.get("/inventory").json()["enrollment_enabled"]
    assert client.post("/devices", json=device).status_code == 422
