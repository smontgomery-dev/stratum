"""Isolated virtual peers and sanitized SSH replies. No network connections."""

import asyncio
import json
from types import SimpleNamespace

import pytest

from test_app import device, login


@pytest.fixture
def pair(client, monkeypatch):
    import db

    monkeypatch.delenv("STRATUM_VPC_LAB_PLAN", raising=False)
    login(client)
    ids = []
    for i in range(2):
        uid = client.post(
            "/devices", json=dict(device, name=f"leaf-{i}", address=f"192.0.2.{20 + i}")
        ).json()["id"]
        ids.append(uid)
        sample = {
            "model": "N9K-C93108TC-EX",
            "release": "10.3(4)",
            "serial": f"SIM-{i}",
            "stamp": db.now(),
            "status": "online",
            "ports": [
                {
                    "port": f"Eth1/{n}",
                    "state": "notconnect",
                    "vlan": "1",
                    "speed": "10G",
                }
                for n in range(1, 5)
            ],
        }
        with db.engine.begin() as c:
            db.run(
                c,
                "UPDATE devices SET latest=:p,due=:t WHERE id=:id",
                p=json.dumps(sample),
                t=db.now() + 120,
                id=uid,
            )
    return {
        "primary": ids[0],
        "secondary": ids[1],
        "domain": 42,
        "channel": 100,
        "first": ["Eth1/1", "Eth1/2"],
        "second": ["Eth1/3", "Eth1/4"],
    }


def payload(client, pair):
    preview = client.post("/vpc/preview", json=pair)
    preview.raise_for_status()
    return {
        "setup": pair,
        "digest": preview.json()["digest"],
        "mode": "rehearsal",
        "reviewed": True,
    }


def test_plan_scope(client, pair):
    import db

    for change in (
        {"primary": pair["secondary"]},
        {"domain": 0},
        {"channel": 99999},
        {"first": ["Eth1/1", "Eth1/1"]},
        {"first": ["Eth1/1", "Eth1/5"]},
        {"first": ["Eth1/1", "Eth1/2;show version"]},
    ):
        assert client.post("/vpc/preview", json=dict(pair, **change)).status_code == 422
    body = payload(client, pair)
    assert client.post("/vpc/stage", json=dict(body, mode="lab")).status_code == 403
    assert (
        client.post(
            "/vpc/stage", json=dict(body, setup=dict(pair, domain=32))
        ).status_code
        == 409
    )
    assert client.post("/vpc/stage", json=dict(body, reviewed=False)).status_code == 422
    job = client.post("/vpc/stage", json=body).json()
    path = "/vpc/" + job["id"]
    assert "fixture-secret" not in str(job)
    a, b = job["plan"]["peers"]
    assert a["lines"] != b["lines"]
    assert "destination 192.0.2.21 source 192.0.2.20" in str(a)
    assert "destination 192.0.2.20 source 192.0.2.21" in str(b)
    assert client.post("/vpc/stage", json=body).status_code == 409
    client.post("/sites", json={"name": "Annex"}).raise_for_status()
    assert (
        client.post(
            "/devices/" + pair["primary"] + "/site", json={"name": "Annex"}
        ).status_code
        == 409
    )
    client.post(
        "/members",
        json={
            "username": "other",
            "role": "admin",
            "site": "Annex",
            "password": "only-for-testing",
        },
    ).raise_for_status()
    login(client, "other")
    assert client.get(path).status_code == 404
    assert client.get("/vpc").json() == []
    assert client.post("/vpc/preview", json=pair).status_code == 404
    login(client, "viewer")
    assert client.post("/vpc/stage", json=body).status_code == 403
    assert client.post(path + "/confirm", json={}).status_code == 403
    login(client)
    assert client.post(path + "/rollback", json={}).json()["status"] == "rolled_back"
    assert client.post(path + "/confirm", json={}).json()["status"] == "rolled_back"
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET due=1")
    assert client.post("/vpc/preview", json=pair).status_code == 409


def test_timeout_without_browser(client, pair, monkeypatch):
    import db
    import vpc

    body = payload(client, pair)
    job = client.post("/vpc/stage", json=body).json()
    assert job["deadline"] - job["created"] == 60
    monkeypatch.setattr(db, "now", lambda: job["deadline"])
    vpc.sweep()
    assert (
        client.post("/vpc/" + job["id"] + "/confirm", json={}).json()["status"]
        == "rolled_back"
    )
    job2 = client.post("/vpc/stage", json=body).json()
    assert (
        client.post("/vpc/" + job2["id"] + "/confirm", json={}).json()["status"]
        == "confirmed"
    )
    monkeypatch.setattr(db, "now", lambda: job2["deadline"] + 5)
    vpc.sweep()
    assert client.get("/vpc/" + job2["id"]).json()["status"] == "confirmed"
    with db.engine.connect() as c:
        assert not db.run(c, "SELECT * FROM vpc_locks").first()
        assert (
            db.run(c, "SELECT COUNT(*) FROM audit WHERE action LIKE 'vPC %'").scalar()
            >= 4
        )


def test_lab_guard(client, pair, monkeypatch, tmp_path):
    import db
    import vpc
    import vpc_worker as worker

    body = payload(client, pair)
    body["mode"] = "lab"
    digest = body["digest"]
    monkeypatch.setenv("STRATUM_VPC_LAB_PLAN", digest)
    hosts = tmp_path / "known_hosts"
    hosts.write_text("simulated")
    manifest = {"digest": digest, "peers": [], "expires": db.now() + 3600}
    sessions = {}

    class Session:
        def __init__(self, peer):
            self.address = peer["address"]
            self.baseline = "version 10.3(4)\nhostname " + peer["name"]
            self.candidate = self.baseline + "\n" + "\n".join(peer["lines"])
            self.active = False
            self.committed = False
            self.failure = False

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        async def run(self, cmd, **kwargs):
            if cmd == worker.STAGE:
                if self.failure:
                    raise TimeoutError("private diagnostic")
                self.active = True
            if cmd == worker.COMMIT:
                self.committed = True
            result = {
                worker.RUNNING: self.candidate if self.active else self.baseline,
                worker.CANDIDATE: self.candidate,
                worker.STAGE: "Success",
                worker.COMMIT: "Success",
                worker.STATUS: "stratum-vpc.cfg\nStatus : Success\n"
                + (
                    "Commit status : Committed"
                    if self.committed
                    else "Commit timer : Running"
                ),
                worker.HEALTH: "vPC domain id : 42\nPeer status : peer adjacency formed ok\nvPC keep-alive status : peer is alive\nConfiguration consistency status : success\nPer-vlan consistency status : success\nType-2 consistency status : success\n1 Po100 up 1",
            }[cmd]
            return SimpleNamespace(stdout=result, stderr="")

    for peer in client.post("/vpc/preview", json=pair).json()["peers"]:
        s = Session(peer)
        sessions[s.address] = s
        manifest["peers"].append(
            {
                "id": peer["id"],
                "address": s.address,
                "known_hosts": str(hosts),
                "username": "mock",
                "password": "mock-only",
                "baseline": worker.checksum(s.baseline),
                "candidate": worker.checksum(s.candidate),
            }
        )
    monkeypatch.setattr(
        worker.asyncssh, "connect", lambda address, **kw: sessions[address]
    )

    def tick():
        job = worker.reserve(digest)
        assert job
        asyncio.run(worker.operate(job, manifest))
        return client.get("/vpc/" + job["id"]).json()

    a, b = sessions.values()
    # A post-approval candidate change must fail before either peer is touched.
    original = b.candidate
    b.candidate += "\nunreviewed"
    client.post("/vpc/stage", json=body).raise_for_status()
    assert tick()["status"] == "rejected" and not a.active and not b.active
    b.candidate = original
    b.failure = True
    client.post("/vpc/stage", json=body).raise_for_status()
    result = tick()
    assert result["status"] == "reverting" and "private diagnostic" not in str(result)
    assert not a.committed and not b.committed
    b.failure = False
    now = db.now()
    monkeypatch.setattr(db, "now", lambda: now + 66)
    assert tick()["status"] == "uncertain"
    assert client.post("/vpc/stage", json=body).status_code == 409
    a.active = False
    verify = client.post("/vpc/" + result["id"] + "/verify", json={})
    assert verify.json()["status"] == "reverting"
    assert tick()["status"] == "rolled_back"
    client.post("/vpc/stage", json=body).raise_for_status()
    job = tick()
    assert job["status"] == "pending"
    monkeypatch.setattr(db, "now", lambda: job["deadline"])
    vpc.sweep()
    assert not a.committed and not b.committed
    a.active = b.active = False
    monkeypatch.setattr(db, "now", lambda: now + 192)
    assert tick()["status"] == "rolled_back"
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET due=:t", t=db.now() + 120)
    monkeypatch.setenv("INTERVAL", "300")
    client.post("/vpc/stage", json=body).raise_for_status()
    last = tick()
    assert (
        client.post("/vpc/" + last["id"] + "/confirm", json={}).json()["status"]
        == "confirming"
    )
    assert tick()["status"] == "confirmed" and a.committed and b.committed
