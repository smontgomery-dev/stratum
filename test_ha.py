"""Independent application nodes, an isolated database and no network devices."""

import os
from concurrent.futures import ThreadPoolExecutor

import pytest
from cryptography.fernet import Fernet, InvalidToken

import db
import ha

pg = pytest.mark.skipif(
    os.getenv("STRATUM_TEST_POSTGRES") != "1", reason="PostgreSQL leader election"
)
HOST = "hub.example.invalid"


def test_ha_defaults(client):
    with db.engine.connect() as c:
        assert db.run(c, "SELECT expires FROM ha_lease").scalar_one() == 0
        assert db.run(c, "SELECT identity_data FROM ha_epoch").scalar_one() is None
    if db.engine.dialect.name == "sqlite":
        with pytest.raises(RuntimeError, match="PostgreSQL"):
            ha.validate()


@pg
def test_only_one_can_win(client):
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda node: ha.acquire(node, node, HOST), ["a", "b"]))
    assert sum(results) == 1
    winner = "a" if results[0] else "b"
    assert ha.renew(winner)
    with db.engine.begin() as c:
        db.fence(c, winner)
    ha.release(winner)
    assert not ha.renew(winner)


@pg
def test_failover_retains_identity_and_fences_stale_sessions(
    client, monkeypatch, tmp_path
):
    assert ha.acquire("a", "epoch-a", HOST)
    first = ha._snapshot(db.root)
    with db.engine.begin() as c:
        value = db.run(c, "SELECT identity_data FROM ha_epoch").scalar_one()
        assert "PRIVATE KEY" not in value
        db.run(c, "UPDATE ha_lease SET expires=0")
    with db.engine.begin() as c, pytest.raises(RuntimeError, match="expired"):
        db.fence(c, "epoch-a")
    assert not ha.renew("epoch-a")
    monkeypatch.setattr(db, "root", tmp_path / "b")
    with monkeypatch.context() as wrong:
        wrong.setenv("STRATUM_KEY", Fernet.generate_key().decode())
        with pytest.raises(InvalidToken):
            ha.acquire("b", "wrong-key", HOST)
    with pytest.raises(RuntimeError, match="identity"):
        ha.acquire("b", "wrong-host", "other.example.invalid")
    assert ha.acquire("b", "epoch-b", HOST)
    assert ha._snapshot(db.root) == first
    ha.release("epoch-a")
    assert ha.renew("epoch-b")
    with db.engine.begin() as c:
        db.fence(c, "epoch-b")
        with pytest.raises(RuntimeError, match="expired"):
            db.fence(c, "epoch-a")
    assert not ha.acquire("a", "rejoined", HOST)


@pg
def test_no_automatic_identity_reset_on_existing_install(client):
    with db.engine.begin() as c:
        db.run(c, "INSERT INTO sites(tenant,name) VALUES('default','lab')")
        db.run(
            c,
            """INSERT INTO devices(id,tenant,collector,name,site,address,secret,platform)
            VALUES('sw','default','local','sw','lab','192.0.2.1','fixture','nxos')""",
        )
    with pytest.raises(RuntimeError, match="Import"):
        ha.acquire("a", "a", HOST)
    with db.engine.connect() as c:
        assert db.run(c, "SELECT holder FROM ha_lease").scalar_one() is None


def test_setup_separates_host_settings(tmp_path):
    from ha_setup import generate

    folder = tmp_path / "ha"
    settings = (folder, "10.80.0.10", "10.80.0.11", "10.80.0.12", HOST, "192.0.2.0/24")
    generate(*settings)
    with pytest.raises(FileExistsError):
        generate(*settings)

    def read(name):
        return dict(
            line.split("=", 1) for line in (folder / name).read_text().splitlines()
        )

    a, b, edge = map(read, ("node-a.env", "node-b.env", "edge.env"))
    assert a["STRATUM_KEY"] == b["STRATUM_KEY"]
    assert "STRATUM_KEY" not in edge
    assert a["DATABASE_URL"] == b["DATABASE_URL"]
    assert a["HA_BIND"] != b["HA_BIND"]
    assert a["HA_BIND"] == edge["HA_NODE_A"]
    assert b["HA_BIND"] == edge["HA_NODE_B"]


@pg
def test_standby_preflight_does_not_wait_for_an_outage(client, monkeypatch):
    assert ha.acquire("a", "active", HOST)
    assert not ha.acquire("b", "standby", HOST)
    with pytest.raises(RuntimeError, match="identity"):
        ha.acquire("b", "bad-host", "other.example.invalid")
    with monkeypatch.context() as invalid:
        invalid.setenv("STRATUM_KEY", Fernet.generate_key().decode())
        with pytest.raises(InvalidToken):
            ha.acquire("b", "bad-key", HOST)
    assert ha.renew("active")
    ha.release("active")
    assert not ha.acquire("b", "cooldown", HOST, eligible=False)
    assert ha.acquire("b", "retry", HOST)
