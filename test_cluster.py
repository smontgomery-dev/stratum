"""Cluster health, failover events and network partitions. Isolated databases only."""

import asyncio
import os
import runpy
import time

import pytest
from sqlalchemy import create_engine
from sqlalchemy.engine import URL, make_url
from sqlalchemy.exc import OperationalError

import cluster
import db
import ha

pg = pytest.mark.skipif(
    os.getenv("STRATUM_TEST_POSTGRES") != "1", reason="PostgreSQL cluster tests"
)
HOST = "hub.example.invalid"
Partition = runpy.run_path("tests/partition.py")["Partition"]


def login(client, name="admin"):
    r = client.post("/login", json={"username": name, "password": "only-for-testing"})
    assert r.status_code == 200, r.text


def test_cluster_page_is_for_platform_admins(client):
    login(client, "viewer")
    assert client.get("/system/cluster").status_code == 403
    login(client)
    data = client.get("/system/cluster").json()
    assert data["ha"]["enabled"] is False and data["nodes"] == []
    assert data["database"]["engine"] in ("sqlite", "postgresql")
    assert {"devices", "queued", "remote_sites"} <= set(data["polling"])
    assert isinstance(data["problems"], list)
    # Nothing that identifies a tenant, site or credential.
    text = str(data)
    assert "STRATUM_KEY" not in text and "password" not in text.lower()


def snap(**over):
    base = {
        "ha": {"enabled": True, "active": "a", "expires_in": 10},
        "nodes": [
            {"node": "a", "role": "active", "release": "1"},
            {"node": "b", "role": "standby", "release": "1"},
        ],
        "database": {
            "writable": True,
            "replicas": [],
            "connections": 5,
            "max_connections": 100,
        },
        "expected_replicas": 0,
        "lag_limit": 30,
        "polling": {
            "oldest_overdue_seconds": 0,
            "disconnected_sites": 0,
            "remote_sites": 3,
        },
        "interval": 120,
        "resources": {
            "disk_total": 100,
            "disk_free": 50,
            "memory_total": 100,
            "memory_available": 50,
        },
    }
    base.update(over)
    return base


def test_assess_flags_degraded_service():
    assert cluster.assess(snap()) == []
    codes = lambda s: [p["code"] for p in cluster.assess(s)]
    assert codes(snap(ha={"enabled": True, "active": None}))[0] == "no-active"
    assert "no-standby" in codes(
        snap(nodes=[{"node": "a", "role": "active", "release": "1"}])
    )
    lost = snap(
        nodes=[
            {"node": "a", "role": "active", "release": "1"},
            {"node": "b", "role": "unavailable", "release": "2"},
        ]
    )
    assert {"node-b", "no-standby", "release-mismatch"} <= set(codes(lost))
    replicas = snap(
        expected_replicas=1,
        database={"writable": True, "replicas": [{"state": "catchup", "lag": 0}]},
    )
    assert codes(replicas) == ["replication"]
    lag = snap(
        expected_replicas=1,
        database={"writable": True, "replicas": [{"state": "streaming", "lag": 90}]},
    )
    assert codes(lag) == ["replication-lag"]
    assert "db-read-only" in codes(snap(database={"writable": False, "replicas": []}))
    backlog = snap(
        polling={
            "oldest_overdue_seconds": 900,
            "disconnected_sites": 2,
            "remote_sites": 3,
        }
    )
    assert set(codes(backlog)) == {"poll-backlog", "connectors"}
    disk = snap(resources={"disk_total": 100, "disk_free": 5})
    assert codes(disk) == ["disk"]


def test_watch_emits_transitions(monkeypatch):
    states = [[{"code": "disk", "severity": "error", "message": "m"}]]

    def fake():
        return {"problems": states.pop() if states else []}

    emitted = []
    monkeypatch.setattr(cluster, "snapshot", fake)
    monkeypatch.setattr(cluster, "prune", lambda: None)
    monkeypatch.setattr(
        cluster.events, "emit", lambda name, *a, **k: emitted.append(name)
    )

    async def go():
        task = asyncio.create_task(cluster.watch(period=0))
        while len(emitted) < 2:
            await asyncio.sleep(0.01)
        task.cancel()

    asyncio.run(go())
    assert emitted[:2] == ["cluster.degraded", "cluster.recovered"]


def database_link():
    url = make_url(os.environ["DATABASE_URL"])
    host = url.query.get("host", url.host)
    assert host == "127.0.0.1" or host.startswith("/")
    return Partition(host, url.port or 5432)


def node_engine(port=None, timeout=2):
    url = make_url(os.environ["DATABASE_URL"])
    if port:
        # A host query parameter overrides the TCP address in libpq.
        url = url.difference_update_query(["host", "port"]).set(
            host="127.0.0.1", port=port
        )
    return create_engine(
        url,
        pool_pre_ping=True,
        hide_parameters=True,
        connect_args={"connect_timeout": timeout},
    )


@pg
def test_failover_events_and_roles(client):
    login(client)
    assert ha.acquire("a", "tok-a", HOST)
    assert not ha.acquire("b", "tok-b", HOST)
    cluster.heartbeat(db.engine, "a", "active", 0)
    cluster.heartbeat(db.engine, "b", "standby", 0)
    data = client.get("/system/cluster").json()
    assert data["ha"]["enabled"] and data["ha"]["active"] == "a"
    assert {n["node"]: n["role"] for n in data["nodes"]} == {
        "a": "active",
        "b": "standby",
    }
    assert data["database"]["writable"] is True and data["database"]["replicas"] == []
    with db.engine.begin() as c:
        db.run(c, "UPDATE ha_lease SET expires=0")
    assert ha.acquire("b", "tok-b2", HOST)
    kinds = [(e["node"], e["kind"], e["detail"]) for e in cluster.snapshot()["events"]]
    assert ("b", "failover", "a") in kinds and ("a", "promoted", "") in kinds
    # A silent node is reported, not silently dropped.
    with db.engine.begin() as c:
        db.run(c, "UPDATE ha_nodes SET seen=seen-60 WHERE node='a'")
    problems = {p["code"] for p in cluster.snapshot()["problems"]}
    assert {"node-a", "no-standby"} <= problems


@pg
def test_partition_failover_and_failback(client, monkeypatch):
    """Cut node A from PostgreSQL, let B take over, heal, and fail back."""
    monkeypatch.setattr(ha, "TTL", 3)
    link = database_link()
    a_engine, b_engine = node_engine(link.port), node_engine()
    try:
        with db.engine.begin() as c:
            db.run(
                c,
                "INSERT INTO sessions(token,owner,expires) VALUES('kept','admin',:t)",
                t=db.now() + 3600,
            )
        assert ha.acquire("a", "tok-a", HOST, engine=a_engine)
        assert not ha.acquire("b", "tok-b", HOST, engine=b_engine)
        with a_engine.begin() as c:
            db.fence(c, "tok-a")
            db.run(
                c,
                "INSERT INTO audit(stamp,actor,action,subject) VALUES(1,'a','write','before')",
            )

        link.cut()
        started = time.monotonic()
        with pytest.raises(OperationalError):
            ha.renew("tok-a", a_engine)
        assert time.monotonic() - started < 6  # fails fast, well inside the lease
        # B cannot win until A's lease has expired in database time.
        assert not ha.acquire("b", "tok-b", HOST, engine=b_engine)
        deadline = time.monotonic() + 10
        while not ha.acquire("b", "tok-b2", HOST, engine=b_engine):
            assert time.monotonic() < deadline, "standby never took over"
            time.sleep(0.5)

        link.heal()
        # A's writes are fenced after the partition heals: no split brain.
        with pytest.raises(RuntimeError, match="expired"), a_engine.begin() as c:
            db.fence(c, "tok-a")
        assert not ha.renew("tok-a", a_engine)
        assert not ha.acquire(
            "a", "tok-a2", HOST, engine=a_engine
        )  # rejoins as standby
        assert ha.renew("tok-b2", b_engine)

        # Failback: B steps down and A takes over again.
        ha.release("tok-b2", b_engine)
        assert ha.acquire("a", "tok-a3", HOST, engine=a_engine)
        with db.engine.connect() as c:
            assert (
                db.run(c, "SELECT owner FROM sessions WHERE token='kept'").scalar()
                == "admin"
            )
            assert (
                db.run(c, "SELECT count(*) FROM audit WHERE subject='before'").scalar()
                == 1
            )
            kinds = [
                (r.node, r.kind, r.detail)
                for r in db.run(
                    c, "SELECT node,kind,detail FROM ha_events ORDER BY stamp"
                )
            ]
        assert ("b", "failover", "a") in kinds and ("a", "failover", "b") in kinds
    finally:
        link.close()
        a_engine.dispose()
        b_engine.dispose()


@pg
def test_supervisor_steps_down_when_database_is_cut(client, monkeypatch):
    """The real supervisor loop demotes itself within seconds of a partition."""
    link = database_link()
    engine = node_engine(link.port)
    monkeypatch.setattr(ha, "COMMANDS", (("-c", "import time; time.sleep(60)"),))
    monkeypatch.setattr(ha.connector_pki, "host", lambda: HOST)

    async def healthy(self, client):
        return True

    monkeypatch.setattr(ha.Supervisor, "healthy", healthy)
    supervisor = ha.Supervisor("a", engine)

    async def go():
        token = "tok-sup"
        assert await asyncio.to_thread(ha.acquire, "a", token, HOST, engine=engine)
        serving = asyncio.create_task(supervisor.serve(token))
        await asyncio.sleep(3)
        assert supervisor.ready and supervisor.role == "active"
        cut = time.monotonic()
        link.cut()
        reason = await asyncio.wait_for(serving, 15)
        took = time.monotonic() - cut
        await supervisor.demote()
        return reason, took

    try:
        reason, took = asyncio.run(go())
        assert reason.startswith("database unreachable") or reason == "lease lost"
        # Stepped down before the 15-second lease could expire for a standby.
        assert took < ha.TTL - 2
        assert not supervisor.children
    finally:
        link.close()
        engine.dispose()


@pg
def test_multi_host_database_url_reaches_the_writer(client):
    """A libpq multi-host URL skips an unreachable host and finds the writer."""
    url = make_url(os.environ["DATABASE_URL"])
    link = database_link()
    multi = URL.create(
        url.drivername, username=url.username, password=url.password, database=url.database
    ).update_query_pairs(
        [
            ("host", "127.0.0.1:1"),
            ("host", f"127.0.0.1:{link.port}"),
            ("target_session_attrs", "read-write"),
            ("connect_timeout", "2"),
        ]
    )
    engine = create_engine(multi)
    try:
        assert ha.acquire("a", "tok-multi", HOST, engine=engine)
        assert ha.renew("tok-multi", engine)
    finally:
        engine.dispose()
        link.close()


def test_cluster_tab_escapes_every_reported_string(tmp_path):
    """Node names, replica names, release, event detail and heartbeat numbers
    are data written by other hosts: none of it may become markup."""
    import json
    import shutil
    import subprocess
    from pathlib import Path

    node = shutil.which("node")
    if not node:
        pytest.skip("needs node")
    here = Path(__file__).parent
    bad = "<img src=x onerror=alert(1)>"
    info = {
        "checked": 1,
        "ha": {"enabled": True, "active": bad, "expires_in": 5},
        "nodes": [
            {
                "node": bad,
                "role": bad,
                "seen": 1,
                "since": 1,
                "release": bad,
                "resources": {
                    "load1": bad,
                    "cpus": bad,
                    "memory_total": bad,
                    "memory_available": bad,
                    "disk_total": bad,
                    "disk_free": bad,
                },
            }
        ],
        "database": {
            "engine": "postgresql",
            "version": bad,
            "writable": True,
            "size": bad,
            "connections": bad,
            "max_connections": 10,
            "longest_transaction": bad,
            "replicas": [{"name": bad, "state": bad, "sync": bad, "lag": bad}],
        },
        "polling": {"devices": bad, "oldest_overdue_seconds": bad},
        "interval": bad,
        "resources": {},
        "problems": [{"code": "x", "severity": bad, "message": bad}],
        "events": [{"stamp": 1, "node": bad, "kind": bad, "detail": bad}],
    }
    script = tmp_path / "render.js"
    script.write_text(
        """
const vm = require('vm'), fs = require('fs');
const element = {addEventListener(){}, querySelector(){ return null }, hidden: false};
const context = vm.createContext({
  $: () => element, api: () => new Promise(()=>{}), page: 'settings', document: {hidden: false},
  setInterval(){}, location: {protocol: 'http:'}, Date, Math, Number, String, JSON, Intl,
});
const app = fs.readFileSync(process.argv[2], 'utf8');
const pick = name => app.split('\\n').find(l => l.startsWith(name));
vm.runInContext([pick('const escapeText'), pick('const date ='), pick('const formatCount'),
  "function icon(){ return '' }",
  app.slice(app.indexOf('function empty('), app.indexOf('let stacked')),
  "function table(h,rows){ return rows.map(r=>r.join('|')).join('\\\\n') }",
  "const preview = () => false;"].join('\\n'), context);
vm.runInContext(fs.readFileSync(process.argv[3], 'utf8'), context);
vm.runInContext('clusterRead = Date.now(); clusterInfo = ' + process.argv[4], context);
process.stdout.write(vm.runInContext('clusterTab()', context));
"""
    )
    done = subprocess.run(
        [
            node,
            str(script),
            str(here / "app.js"),
            str(here / "settings.js"),
            json.dumps(info),
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    html = done.stdout
    assert "Application nodes" in html and "Role changes" in html
    assert "<img" not in html and "&lt;img" in html


def test_cluster_page_scope_and_no_tenant_names(client):
    """Only the platform organization's platform administrators, and nothing
    that names a tenant, site or device."""
    from test_device_pages import setup
    from test_organizations import SITE, TENANT, grant

    login(client)
    setup(client)
    data = client.get("/system/cluster")
    assert data.status_code == 200
    text = data.text
    for name in ("other", "north", "south", "default-", "192.0.2.", "sw0"):
        assert name not in text, name
    assert data.json()["polling"]["devices"] == 17
    # A platform administrator looking at another organization is refused.
    assert client.get("/system/cluster", headers={TENANT: "other"}).status_code == 403
    client.headers[TENANT] = "other"
    assert grant(client, "other-admin", access="full").is_success
    del client.headers[TENANT]
    assert grant(
        client,
        "north-admin",
        access="none",
        sites=[{"site": "north", "privilege": "full"}],
    ).is_success
    for name, headers in (
        ("other-admin", {}),
        ("other-admin", {TENANT: "default"}),
        ("north-admin", {SITE: "north"}),
        ("viewer", {}),
    ):
        login(client, name)
        assert client.get("/system/cluster", headers=headers).status_code == 403, name
