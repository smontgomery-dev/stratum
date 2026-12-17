"""Site scheduling and a repeatable, isolated PostgreSQL hub capacity check."""

import asyncio
import json
import os
import runpy
from contextlib import asynccontextmanager

import pytest

import connector
import connector_hub as hub
import connectors
import db
import poll
from test_app import device
from test_connectors import EMPTY, prepare

sample = runpy.run_path("tests/fleet_load.py")["sample"]


def test_parallel_leases(client, monkeypatch):
    monkeypatch.setenv("STRATUM_SITE_POLLS", "3")
    pairing = prepare(client)
    for index in range(2, 5):
        assert client.post(
            "/devices",
            json=dict(device, name=f"test-{index}", address=f"192.0.2.{index + 80}"),
        ).is_success
    identity = connectors.authenticate("cert", pairing["code"])
    first = hub.exchange(identity, EMPTY)["poll"]
    assert "poll" not in hub.exchange(identity, EMPTY)
    ready = dict(EMPTY, poll_ready=True, poll="busy")
    second = hub.exchange(identity, ready)["poll"]
    third = hub.exchange(identity, ready)["poll"]
    assert len({job["address"] for job in (first, second, third)}) == 3
    assert "poll" not in hub.exchange(identity, ready)
    result = dict(ready, poll={"id": second["id"], "result": sample()})
    assert "poll" not in hub.exchange(identity, dict(result, hold=True))
    assert "poll" in hub.exchange(identity, ready)
    hub.exchange(identity, result)
    with db.engine.connect() as c:
        assert db.run(c, "SELECT count(*) FROM samples").scalar() == 1


def test_completed_slot_first():
    async def steps():
        active = asyncio.get_running_loop().create_future()
        done = asyncio.get_running_loop().create_future()
        done.set_result({"id": "2"})
        assert connector.poll_message({"poll": active, "poll2": done}) == (
            "poll2",
            {"id": "2"},
        )
        assert connector.poll_message({"poll": active}) == (None, "busy")
        assert connector.poll_message({}) == (None, None)
        active.cancel()

    asyncio.run(steps())


def test_worker_limit(client, monkeypatch):
    monkeypatch.setenv("STRATUM_POLL_CONCURRENCY", "999")
    assert poll.concurrency() == (64 if db.engine.dialect.name == "postgresql" else 4)


@pytest.mark.skipif(
    os.getenv("STRATUM_FLEET_TEST") != "1" or os.getenv("STRATUM_TEST_POSTGRES") != "1",
    reason="explicit isolated PostgreSQL capacity run",
)
def test_fleet_burst(client, monkeypatch):
    """120 simultaneous sites, 25 switches each, 48 ports per switch. No device I/O."""
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.0.0/16")
    monkeypatch.setenv("STRATUM_SITE_POLLS", "3")
    monkeypatch.setenv("CONNECTOR_UPDATES", "0")
    monkeypatch.setenv("INTERVAL", "1800")
    runpy.run_path("tests/fleet_load.py")["exercise"]()


@pytest.mark.skipif(
    os.getenv("STRATUM_FLEET_SUSTAINED") != "1"
    or os.getenv("STRATUM_TEST_POSTGRES") != "1",
    reason="explicit isolated PostgreSQL sustained run",
)
def test_fleet_sustained(client, monkeypatch):
    """Sweeps of 4,000 synthetic 48-port switches while dashboards refresh."""
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.0.0/16")
    monkeypatch.setenv("STRATUM_SITE_POLLS", "3")
    monkeypatch.setenv("CONNECTOR_UPDATES", "0")
    monkeypatch.setenv("INTERVAL", "1800")
    sweeps = int(os.getenv("STRATUM_FLEET_SWEEPS") or 3)
    rates, timings = runpy.run_path("tests/fleet_load.py")["sustained"](
        client, sweeps=sweeps
    )
    assert len(rates) == sweeps and all(timings.values())


def test_fleet_secrets_survive_restart(tmp_path):
    import fleet_init

    state, folder = tmp_path / "state", tmp_path / "credentials"
    state.mkdir()
    folder.mkdir()
    fleet_init.provision(state, folder)
    initial = fleet_init.credentials(state, folder)
    fleet_init.provision(state, folder)
    assert fleet_init.credentials(state, folder) == initial
    (state / "key").unlink()
    with pytest.raises(RuntimeError, match="Restore both"):
        fleet_init.provision(state, folder)


def test_slow_device_does_not_block_site(client, monkeypatch, tmp_path):
    monkeypatch.setenv("STRATUM_SITE_POLLS", "2")
    pairing = prepare(client)
    assert client.post(
        "/devices", json=dict(device, name="neighbor", address="192.0.2.88")
    ).is_success
    identity = connectors.authenticate("fixture", pairing["code"])

    async def demo():
        release = asyncio.Event()
        finished = asyncio.Event()
        pending = {}
        started = []
        accepted = []

        class Socket:
            async def send(self, frame):
                self.frame = frame

            async def recv(self):
                if self.frame == "resume":
                    return "paired"
                message = json.loads(self.frame)
                jobs = await asyncio.to_thread(hub.exchange, identity, message)
                if isinstance(message["poll"], dict):
                    accepted.append(message["poll"]["id"])
                    if len(accepted) == 1:
                        release.set()
                    else:
                        finished.set()
                return json.dumps(jobs)

        @asynccontextmanager
        async def outbound(*args):
            yield Socket()

        async def perform(kind, job):
            assert kind == "poll"
            started.append(job["id"])
            if len(started) == 1:
                await release.wait()
            return {"id": job["id"], "result": sample()}

        monkeypatch.setattr(connector, "outbound", outbound)
        monkeypatch.setattr(connector, "perform", perform)
        monkeypatch.setattr(connector, "PERIOD", 0.02)
        task = asyncio.create_task(
            connector.channel(
                "localhost",
                443,
                None,
                tmp_path,
                pending,
                asyncio.Event(),
                lambda _: None,
            )
        )
        try:
            await asyncio.wait_for(finished.wait(), timeout=8)
            assert len(started) == 2 and accepted == list(reversed(started))
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            for job in pending.values():
                job.cancel()
            await asyncio.gather(*pending.values(), return_exceptions=True)

    asyncio.run(demo())


def test_capacity(client):
    pairing = prepare(client)
    assert poll.capacity()["disconnected_sites"] == 1
    identity = connectors.authenticate("fixture", pairing["code"])
    hub.exchange(identity, EMPTY)
    summary = poll.capacity()
    assert summary["remote_sites"] == 1 and summary["disconnected_sites"] == 0
    assert summary["in_flight"] == 1 and summary["queued"] == 1
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET due=:t WHERE lease IS NULL", t=db.now() - 90)
    assert poll.capacity()["oldest_overdue_seconds"] >= 90


@pytest.mark.skipif(
    os.getenv("STRATUM_FLEET_TLS_TEST") != "1"
    or os.getenv("STRATUM_TEST_POSTGRES") != "1",
    reason="explicit isolated PostgreSQL and loopback TLS exercise",
)
def test_fleet_tls(client, tmp_path, monkeypatch):
    """Run real sessions on loopback, substituting only the switch API."""
    import time
    from collections import Counter

    import connector_lab

    host = "127.0.0.1"
    root = tmp_path / "pki"
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.0.0/16")
    monkeypatch.setenv("STRATUM_SITE_POLLS", "3")
    monkeypatch.setenv("CONNECTOR_UPDATES", "0")
    monkeypatch.setenv("CONNECTOR_INTAKE", "")
    monkeypatch.setenv("INTERVAL", "1800")
    monkeypatch.setenv("CONNECTOR_TRANSPORT", "tls")
    sites, count = runpy.run_path("tests/fleet_load.py")["seed"]()
    connector_lab.generate(root, host, sites)
    folders = []
    with db.engine.begin() as c:
        for s in range(1, sites + 1):
            folder = root / ("site" if s == 1 else f"site-{s}")
            code = f"lab-only-{s}"
            (folder / "pairing-code").write_text(code, encoding="ascii")
            db.run(
                c,
                "UPDATE site_connectors SET session_id=NULL, code_hash=:h WHERE id=:i",
                h=connectors.digest(code),
                i=f"lab-{s}",
            )
            folders.append(folder)

    observations = Counter()

    async def observe(platform, address, account, routing):
        observations[address] += 1
        await asyncio.sleep(2)
        return sample()

    monkeypatch.setattr(connector, "observe", observe)

    async def exercise():
        async with hub.listener(host, 0, root / "hub") as server:
            port = server.sockets[0].getsockname()[1]
            agents = []
            start = time.perf_counter()
            try:
                for folder in folders:
                    agents.append(
                        asyncio.create_task(connector.run(host, folder, port=port))
                    )
                    await asyncio.sleep(0.01)
                async with asyncio.timeout(150):
                    while True:
                        await asyncio.sleep(1)
                        for agent in agents:
                            if agent.done():
                                agent.result()
                                pytest.fail("Connector stopped")
                        status = await asyncio.to_thread(poll.capacity)
                        if status["in_flight"] == status["queued"] == 0:
                            break
                elapsed = time.perf_counter() - start
                assert status["remote_sites"] == sites
                assert status["disconnected_sites"] == 0
                assert len(observations) == sites * count
                assert set(observations.values()) == {1}
                with db.engine.connect() as c:
                    assert (
                        db.run(c, "SELECT count(DISTINCT device) FROM samples").scalar()
                        == sites * count
                    )
                    for row in db.run(c, "SELECT latest FROM devices"):
                        assert json.loads(row.latest)["status"] == "online"
                print(
                    f"Fleet TLS: {len(agents)} sessions, {len(observations)} samples in {elapsed:.2f}s"
                )
            finally:
                for agent in agents:
                    agent.cancel()
                await asyncio.gather(*agents, return_exceptions=True)

    asyncio.run(exercise())


def test_large_inventory_compression_respects_scope(client):
    from test_app import login
    from test_organizations import grant

    prepare(client)
    assert grant(
        client,
        "regional",
        access="none",
        sites=[{"site": device["site"], "privilege": "read"}],
    ).is_success
    client.post("/logout")
    login(client, "regional")
    snapshot = sample()
    snapshot["ports"] *= 4
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET latest=:snapshot", snapshot=json.dumps(snapshot))
    scope = {"X-Stratum-Site": device["site"]}
    plain = client.get("/inventory", headers={**scope, "Accept-Encoding": "identity"})
    compressed = client.get(
        "/inventory", headers={**scope, "Accept-Encoding": "br, gzip;q=0.8"}
    )
    refused = client.get(
        "/inventory", headers={**scope, "Accept-Encoding": "gzip;q=0, identity"}
    )
    assert compressed.headers["content-encoding"] == "gzip"
    assert "accept-encoding" in compressed.headers["vary"].lower()
    assert int(compressed.headers["content-length"]) < len(plain.content)
    assert (
        "content-encoding" not in plain.headers
        and "content-encoding" not in refused.headers
    )
    assert plain.json() == compressed.json() == refused.json()
    assert [row["site"] for row in plain.json()["devices"]] == [device["site"]]
    assert "fixture-secret" not in compressed.text
