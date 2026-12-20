"""Scale-out cluster: heartbeats, join codes, membership and the instance supervisor.

Isolated databases only; nothing here opens a real network beyond loopback.
"""

import asyncio
import json
import os
import time

import pytest

import cluster
import cluster_link
import cluster_node
import console_relay
import db
import poll

KEY = b"k" * 32


def beat(n="b", s=1, t=None, boot="x", **extra):
    return {
        "n": n,
        "b": boot,
        "s": s,
        "t": int((t or time.time()) * 1000),
        "r": "member",
        "ok": True,
        **extra,
    }


def login(client, name="admin"):
    r = client.post("/login", json={"username": name, "password": "only-for-testing"})
    assert r.status_code == 200, r.text


# ------------------------------------------------------------------ heartbeat


def test_heartbeats_are_signed_and_fresh():
    data = cluster_link.pack(KEY, beat())
    assert cluster_link.unpack(KEY, data)["n"] == "b"
    assert cluster_link.unpack(b"x" * 32, data) is None  # another cluster's key
    tampered = data.replace(b'"member"', b'"leader"')
    assert cluster_link.unpack(KEY, tampered) is None
    assert (
        cluster_link.unpack(KEY, cluster_link.pack(KEY, beat(t=time.time() - 120)))
        is None
    )
    assert cluster_link.unpack(KEY, b"STRH1" + b"x" * 2000) is None
    assert cluster_link.unpack(KEY, b"junk") is None


def test_link_accepts_members_only_and_rejects_replays():
    link = cluster_link.Link("a", KEY)
    link.members = {"b": "10.0.0.2", "c": "10.0.0.3"}
    link.datagram_received(cluster_link.pack(KEY, beat("z")), ("10.0.0.9", 1))
    assert "z" not in link.peers  # not a member
    link.datagram_received(cluster_link.pack(KEY, beat("a")), ("10.0.0.1", 1))
    assert "a" not in link.peers  # its own echo
    link.datagram_received(cluster_link.pack(KEY, beat(s=5, l="b")), ("10.0.0.2", 1))
    assert link.peers["b"]["seq"] == 5 and link.leaders() == {"b"}
    old = link.peers["b"]["heard"]
    link.datagram_received(cluster_link.pack(KEY, beat(s=5)), ("10.0.0.2", 1))
    link.datagram_received(cluster_link.pack(KEY, beat(s=4)), ("10.0.0.2", 1))
    assert link.peers["b"]["seq"] == 5 and link.peers["b"]["heard"] == old
    # A restarted peer (new boot id) is accepted with a newer timestamp only.
    link.datagram_received(
        cluster_link.pack(KEY, beat(s=1, boot="y", t=time.time() - 10)), ("10.0.0.2", 1)
    )
    assert link.peers["b"]["boot"] == "x"
    link.datagram_received(
        cluster_link.pack(KEY, beat(s=1, boot="y", t=time.time() + 1)), ("10.0.0.2", 1)
    )
    assert link.peers["b"]["boot"] == "y"
    view = link.view()
    assert view["b"] is not None and view["c"] is None


def test_link_reports_lost_and_recovered_peers():
    link = cluster_link.Link("a", KEY)
    link.members = {"b": "10.0.0.2"}
    assert link.changes() == []  # never heard: nothing to lose yet
    link.datagram_received(cluster_link.pack(KEY, beat()), ("10.0.0.2", 1))
    assert link.changes() == []
    link.peers["b"]["heard"] -= 10
    assert link.changes() == [("lost", "b")]
    assert link.changes() == []
    link.datagram_received(cluster_link.pack(KEY, beat(s=2)), ("10.0.0.2", 1))
    assert link.changes() == [("recovered", "b")]


def test_heartbeats_travel_over_udp():
    async def scenario():
        loop = asyncio.get_running_loop()
        a = cluster_link.Link("a", KEY)
        b = cluster_link.Link("b", KEY)
        ta, _ = await loop.create_datagram_endpoint(
            lambda: a, local_addr=("127.0.0.1", 0)
        )
        tb, _ = await loop.create_datagram_endpoint(
            lambda: b, local_addr=("127.0.0.1", 0)
        )
        port_b = tb.get_extra_info("sockname")[1]
        a.members = {"b": "127.0.0.1"}
        b.members = {"a": "127.0.0.1"}
        original = cluster_link.port
        cluster_link.port = lambda: port_b
        try:
            a.beat()
            await asyncio.sleep(0.2)
        finally:
            cluster_link.port = original
            ta.close()
            tb.close()
        return b.peers

    assert "a" in asyncio.run(scenario())


# ------------------------------------------------------------------ membership


def test_founding_and_join_codes(client):
    login(client)
    environ = {
        "DATABASE_URL": "postgresql+psycopg://s:pw@10.0.0.50/stratum",
        "STRATUM_KEY": "key",
        "CONNECTOR_HOST": "connect.example.net",
        "MANAGEMENT_CIDRS": "10.42.0.0/16",
        "STRATUM_HA_NODE": "app-1",
        "HA_BIND": "10.0.0.1",
        "HOME": "/root",
        "STRATUM_DATABASE_PLAINTEXT": "1",
        "STRATUM_PUBLIC_URL": "it's quoted",
    }
    # Not a cluster yet: no code.
    assert client.post("/system/cluster/code", json={}).status_code == 409
    with db.engine.begin() as c:
        assert cluster_link.enroll_self(c, "app-1", "10.0.0.1") == "founded"
    with db.engine.begin() as c:
        assert cluster_link.enroll_self(c, "app-1", "10.0.0.1") == "member"
        with pytest.raises(cluster_link.JoinError, match="already belongs"):
            cluster_link.enroll_self(c, "rogue", "10.0.0.9")
    login(client, "viewer")
    assert client.post("/system/cluster/code", json={}).status_code == 403
    login(client)
    made = client.post("/system/cluster/code", json={}).json()
    code_id, secret = cluster_link._parse(made["code"])
    assert made["expires"] > time.time() + 3500
    with db.engine.connect() as c:
        stored = db.run(
            c, "SELECT secret FROM cluster_joins WHERE id=:i", i=code_id
        ).scalar()
    assert secret not in stored  # encrypted at rest

    def request(node="app-2", address="10.0.0.2", **over):
        return {
            "op": "join",
            "id": code_id,
            "node": node,
            "address": address,
            "proof": cluster_link.proof(secret, code_id, node, address),
            **over,
        }

    def refused(req, source, match):
        with db.engine.begin() as c, pytest.raises(cluster_link.JoinError, match=match):
            cluster_link.redeem(c, req, source, environ)

    refused(request(), "10.0.0.99", "came from")
    refused(request(proof="0" * 64), "10.0.0.2", "not valid")
    refused(request("app-1", "10.0.0.2"), "10.0.0.2", "already in")
    with db.engine.begin() as c:
        sealed = cluster_link.redeem(c, request(), "10.0.0.2", environ)
    from cryptography.fernet import Fernet

    payload = json.loads(Fernet(cluster_link.bundle_key(secret)).decrypt(sealed))
    settings = payload["settings"]
    assert settings["DATABASE_URL"] == environ["DATABASE_URL"]
    assert settings["STRATUM_DATABASE_PLAINTEXT"] == "1"
    # This host's own identity and unrelated variables never travel.
    assert not {"STRATUM_HA_NODE", "HA_BIND", "HOME", "STRATUM_PUBLIC_URL"} & set(
        settings
    )
    assert payload["members"] == ["10.0.0.1"]
    text = cluster_link.env_text(settings, "app-2", "10.0.0.2")
    assert "COMPOSE_FILE=compose.cluster.yaml" in text
    assert "STRATUM_HA_NODE=app-2\nHA_BIND=10.0.0.2" in text
    assert "DATABASE_URL='postgresql+psycopg://s:pw@10.0.0.50/stratum'" in text
    # A code works once.
    refused(request("app-3", "10.0.0.3"), "10.0.0.3", "unknown, used or expired")
    with db.engine.begin() as c:
        assert [m["node"] for m in cluster_link.members(c)] == ["app-1", "app-2"]


def test_at_most_five_instances(client):
    with db.engine.begin() as c:
        cluster_link.enroll_self(c, "app-1", "10.0.0.1")
    for n in range(2, 6):
        with db.engine.begin() as c:
            made = cluster_link.create_code(c, "admin")
        code_id, secret = cluster_link._parse(made["code"])
        node, address = f"app-{n}", f"10.0.0.{n}"
        with db.engine.begin() as c:
            cluster_link.redeem(
                c,
                {
                    "id": code_id,
                    "node": node,
                    "address": address,
                    "proof": cluster_link.proof(secret, code_id, node, address),
                },
                address,
                {"DATABASE_URL": "x", "STRATUM_KEY": "y", "CONNECTOR_HOST": "z"},
            )
    with db.engine.begin() as c:
        assert len(cluster_link.members(c)) == 5
        with pytest.raises(cluster_link.JoinError, match="at most 5"):
            cluster_link.create_code(c, "admin")


def test_remove_only_stopped_instances(client):
    login(client)
    with db.engine.begin() as c:
        cluster_link.enroll_self(c, "app-1", "10.0.0.1")
        db.run(
            c,
            """INSERT INTO cluster_members(node,address,port,joined) VALUES
            ('app-2','10.0.0.2',47613,1)""",
        )
    cluster.heartbeat(db.engine, "app-2", "member", 1, {"mode": "cluster"})
    r = client.post("/system/cluster/remove", json={"node": "app-2"})
    assert r.status_code == 409 and "still running" in r.json()["detail"]
    with db.engine.begin() as c:
        db.run(c, "UPDATE ha_nodes SET seen=1 WHERE node='app-2'")
    assert (
        client.post("/system/cluster/remove", json={"node": "app-2"}).status_code == 200
    )
    assert (
        client.post("/system/cluster/remove", json={"node": "app-2"}).status_code == 409
    )
    with db.engine.begin() as c:
        assert [m["node"] for m in cluster_link.members(c)] == ["app-1"]
        # A removed instance cannot come back by itself.
        with pytest.raises(cluster_link.JoinError, match="removed"):
            cluster_link.enroll_self(c, "app-2", "10.0.0.2")


def test_code_parsing():
    with pytest.raises(cluster_link.JoinError):
        cluster_link._parse("ABCD-1234")
    made = cluster_link._code_text("A" * 8, "B" * 24)
    assert made.count("-") == 7
    assert cluster_link._parse(made.lower().replace("-", " ")) == ("A" * 8, "B" * 24)
    with pytest.raises(ValueError):
        cluster_link.private("8.8.8.8")
    with pytest.raises(ValueError):
        cluster_link.node_name("Bad_Name")


# ------------------------------------------------------------------ the rest


def test_cluster_page_lists_instances(client):
    login(client)
    with db.engine.begin() as c:
        cluster_link.enroll_self(c, "app-1", "10.0.0.1")
        db.run(
            c,
            """INSERT INTO cluster_members(node,address,port,joined) VALUES
            ('app-2','10.0.0.2',47613,1)""",
        )
    cluster.heartbeat(
        db.engine,
        "app-1",
        "member",
        1,
        {"mode": "cluster", "address": "10.0.0.1", "peers": {"app-2": None}},
    )
    data = client.get("/system/cluster").json()
    assert data["cluster"]["max"] == 5 and data["cluster"]["port"] == 47613
    assert sorted(m["node"] for m in data["cluster"]["members"]) == ["app-1", "app-2"]
    assert "STRATUM_KEY" not in json.dumps(data)


def test_cluster_assessment():
    snap = {
        "ha": {"enabled": True, "active": None},
        "nodes": [
            {"node": "a", "role": "member", "release": "1", "peers": {"b": None}},
            {"node": "b", "role": "member", "release": "2", "peers": {"a": 0.5}},
        ],
        "cluster": {
            "members": [{"node": "a"}, {"node": "b"}, {"node": "c"}],
            "port": 47613,
        },
        "database": {},
        "expected_replicas": 0,
        "lag_limit": 30,
        "polling": {},
        "interval": 120,
        "resources": {},
    }
    codes = {p["code"] for p in cluster.assess(snap)}
    assert {"no-active", "node-c", "link-a-b", "release-mismatch"} <= codes
    assert "link-b-a" not in codes and "no-redundancy" not in codes


def test_poll_splits_devices_and_jobs():
    jobs = poll.jobs()
    names = {job.__qualname__ for job in jobs}
    for job in jobs:
        job.close()
    assert len(jobs) == 12 and "worker" in names
    assert poll.PULSES["devices"] != poll.PULSES["jobs"]


def test_console_relay_waits_at_the_origin_instance(client, monkeypatch):
    monkeypatch.setenv("STRATUM_HA_NODE", "app-2")
    with db.engine.begin() as c:
        rid, _ = console_relay.request(c, "default", "hq", "session", {"address": "x"})
        db.run(
            c,
            """INSERT INTO cluster_members(node,address,port,joined) VALUES
            ('app-2','10.0.0.2',47613,1)""",
        )
    monkeypatch.setenv("STRATUM_HA_NODE", "app-1")
    assert console_relay.elsewhere(rid)
    assert console_relay.api_base(rid) == "http://10.0.0.2:8000"
    monkeypatch.setenv("STRATUM_HA_NODE", "app-2")
    assert not console_relay.elsewhere(rid)
    monkeypatch.setenv("STRATUM_API_URL", "http://127.0.0.1:8000")
    assert console_relay.api_base(rid) == "http://127.0.0.1:8000"


def test_health_answers_for_load_balancers():
    async def ask(instance, path):
        server = await asyncio.start_server(instance.health, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(f"GET {path} HTTP/1.1\r\n".encode())
        await writer.drain()
        answer = (await reader.read()).decode()
        writer.close()
        server.close()
        return answer

    instance = cluster_node.Instance("app-1", "10.0.0.1", engine=object())
    instance.db_ok = time.monotonic()
    instance.ready = True
    ready = asyncio.run(ask(instance, "/ready"))
    assert ready.startswith("HTTP/1.1 200") and ready.endswith('"ready":true}')
    assert asyncio.run(ask(instance, "/leader")).startswith("HTTP/1.1 503")
    instance.leader = True
    assert asyncio.run(ask(instance, "/leader")).startswith("HTTP/1.1 200")
    instance.db_ok = 0
    assert asyncio.run(ask(instance, "/ready")).startswith("HTTP/1.1 503")
    assert asyncio.run(ask(instance, "/live")).startswith("HTTP/1.1 503")


def test_tunnel_instances_run_no_hub(monkeypatch):
    monkeypatch.setenv("CONNECTOR_TUNNEL", "1")
    assert set(cluster_node.services()) == {"api", "connector", "poller"}
    monkeypatch.setenv("CONNECTOR_TUNNEL", "0")
    assert set(cluster_node.services()) == {"api", "hub", "poller"}


@pytest.mark.skipif(
    os.getenv("STRATUM_TEST_POSTGRES") != "1", reason="PostgreSQL cluster tests"
)
def test_identity_shared_between_instances(client, monkeypatch, tmp_path):
    """The first instance creates the connector identity; the next restores it."""
    import ha

    monkeypatch.setenv("CONNECTOR_HOST", "connect.example.net")
    token = "t" * 64
    assert ha.acquire("app-1", token, "connect.example.net", engine=db.engine)
    first = ha._snapshot(db.root)
    monkeypatch.setattr(db, "root", tmp_path)
    assert cluster_node.restore_identity("connect.example.net", db.engine)
    assert ha._snapshot(tmp_path) == first
    # The lease belongs to app-1: app-2 cannot take it while it is held.
    assert not ha.acquire("app-2", "u" * 64, "connect.example.net", engine=db.engine)


@pytest.mark.skipif(
    os.getenv("STRATUM_TEST_POSTGRES") != "1", reason="PostgreSQL cluster tests"
)
def test_three_instances_in_tandem(client, monkeypatch):
    """Three instances on one database: exactly one runs the jobs, a crashed
    leader is replaced once its lease lapses, a stopping one hands over at
    once, and a deposed leader's fenced writes fail."""
    import ha

    monkeypatch.setenv("CONNECTOR_HOST", "connect.example.net")
    monkeypatch.setattr(ha, "TTL", 3)
    monkeypatch.setattr(cluster_node, "HOLD_DOWN", 0)
    started = []

    async def fake_jobs(self):
        started.append(self.node)

    monkeypatch.setattr(cluster_node.Instance, "start_jobs", fake_jobs)
    nodes = [
        cluster_node.Instance(f"app-{n}", f"10.0.0.{n}", db.engine) for n in (1, 2, 3)
    ]

    async def scenario():
        for n in nodes:
            await n.campaign()
        leaders = [n for n in nodes if n.leader]
        assert len(leaders) == 1 and started == [leaders[0].node]
        first = leaders[0]
        # The leader crashes: no release, no renewal. Others wait for expiry.
        first.leader = False
        others = [n for n in nodes if n is not first]
        for n in others:
            await n.campaign()
        assert not any(n.leader for n in others)
        await asyncio.sleep(3.5)
        for n in others:
            await n.campaign()
        second = [n for n in others if n.leader]
        assert len(second) == 1
        # The crashed leader's token is fenced: its writes fail.
        from sqlalchemy import create_engine, event

        fenced = create_engine(os.environ["DATABASE_URL"])

        @event.listens_for(fenced, "begin")
        def check(connection):
            db.fence(connection, first.token)

        with pytest.raises(RuntimeError, match="expired"), fenced.begin() as c:
            db.run(c, "SELECT 1")
        fenced.dispose()
        # A graceful stop hands over without waiting for the lease.
        second[0].jobs = None
        await second[0].step_down("stopping")
        third = [n for n in others if n is not second[0]]
        await third[0].campaign()
        assert third[0].leader
        await third[0].hold()
        assert third[0].leader
        return [x for x in started]

    order = asyncio.run(scenario())
    assert len(order) == 3 and len(set(order)) == 3


@pytest.mark.skipif(
    os.getenv("STRATUM_TEST_POSTGRES") != "1", reason="PostgreSQL cluster tests"
)
def test_upgrade_turns(client, monkeypatch):
    monkeypatch.setenv("CONNECTOR_HOST", "connect.example.net")
    monkeypatch.setenv("STRATUM_HA_NODE", "app-1")
    monkeypatch.setenv("HA_BIND", "10.0.0.1")
    cluster_node.upgrade_turn(wait=False)
    monkeypatch.setenv("STRATUM_HA_NODE", "app-2")
    monkeypatch.setenv("HA_BIND", "10.0.0.2")
    with pytest.raises(RuntimeError, match="app-1 is upgrading"):
        cluster_node.upgrade_turn(wait=False)
    monkeypatch.setenv("STRATUM_HA_NODE", "app-1")
    cluster_node.upgrade_done()
    monkeypatch.setenv("STRATUM_HA_NODE", "app-2")
    cluster_node.upgrade_turn(wait=False)


def test_listeners_keep_their_own_routes(monkeypatch):
    import api

    async def call(listener, kind, path):
        sent = []
        reached = []

        async def inner(scope, receive, send):
            reached.append(path)

        guard = api.ListenerGuard(inner)
        guard.listener = listener

        async def receive():
            return {"type": "http.request"}

        async def send(message):
            sent.append(message)

        await guard({"type": kind, "path": path, "headers": []}, receive, send)
        return bool(reached), sent

    run = lambda *a: asyncio.run(call(*a))
    assert run("connector", "websocket", "/stratum/connector/v1")[0]
    assert run("connector", "http", "/stratum/site/install.sh")[0]
    assert run("connector", "http", "/health")[0]
    assert not run("connector", "http", "/inventory")[0]
    reached, sent = run("connector", "websocket", "/devices/x/console")
    assert not reached and sent[0] == {"type": "websocket.close", "code": 1008}
    assert not run("console", "websocket", "/stratum/connector/v1")[0]
    assert not run("console", "http", "/stratum/site/install.sh")[0]
    assert run("console", "http", "/inventory")[0]
    assert run("console", "websocket", "/stratum/console-relay/abc")[0]
    assert run("", "websocket", "/stratum/connector/v1")[0]  # single host
