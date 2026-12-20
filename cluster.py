"""Cluster health for platform administrators.

Reports active and standby roles, database and replication health, the polling
backlog, site connector health and host resources, and raises
``cluster.*`` events (System log, log forwarding) when service degrades.

Nothing here contacts a device, and nothing reported names a tenant, site,
device or credential.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import shutil
from pathlib import Path

import db
import events
from db import now, run

LOG = logging.getLogger("stratum.cluster")
# A node that has not written a heartbeat for this long is shown as silent.
STALE_SECONDS = 15
# Nodes silent for a day drop off the page (decommissioned hosts).
FORGET_SECONDS = 86400
EVENT_DAYS = 30


def resources() -> dict:
    """CPU, memory and disk of this host. Missing values stay None."""
    data: dict = {"cpus": os.cpu_count() or 1, "load1": None}
    if hasattr(os, "getloadavg"):
        try:
            data["load1"] = round(os.getloadavg()[0], 2)
        except OSError:
            pass
    memory = {}
    try:
        with open("/proc/meminfo", encoding="ascii") as info:
            for line in info:
                name, value = line.split(":", 1)
                if name in ("MemTotal", "MemAvailable"):
                    memory[name] = int(value.split()[0]) * 1024
    except (OSError, ValueError):
        pass
    data["memory_total"] = memory.get("MemTotal")
    data["memory_available"] = memory.get("MemAvailable")
    try:
        disk = shutil.disk_usage(db.root)
        data["disk_total"], data["disk_free"] = disk.total, disk.free
    except OSError:
        data["disk_total"] = data["disk_free"] = None
    return data


def release() -> str:
    """The running release, from the generated release notes shipped in the image."""
    if os.getenv("STRATUM_RELEASE"):
        return os.environ["STRATUM_RELEASE"]
    try:
        text = (Path(__file__).parent / "releases.js").read_text(encoding="utf-8")
    except OSError:
        return ""
    found = re.search(r'"version":\s*"([0-9.]+)"', text)
    return found.group(1) if found else ""


def heartbeat(engine, node: str, role: str, since: int, extra=None) -> None:
    detail = json.dumps(
        {**resources(), "release": release(), **(extra or {})},
        separators=(",", ":"),
    )
    with engine.begin() as c:
        run(
            c,
            """INSERT INTO ha_nodes(node,role,seen,since,detail) VALUES(:n,:r,:t,:s,:d)
            ON CONFLICT(node) DO UPDATE SET role=excluded.role,seen=excluded.seen,
            since=excluded.since,detail=excluded.detail""",
            n=node,
            r=role,
            t=now(),
            s=since or now(),
            d=detail,
        )


def record(c, node: str, kind: str, detail: str = "") -> None:
    run(
        c,
        "INSERT INTO ha_events(stamp,node,kind,detail) VALUES(:t,:n,:k,:d)",
        t=now(),
        n=node,
        k=kind,
        d=detail[:200],
    )


def event(engine, node: str, kind: str, detail: str = "") -> None:
    with engine.begin() as c:
        record(c, node, kind, detail)


def _scalar(c, query, default=None):
    try:
        with c.begin_nested():
            return run(c, query).scalar()
    except Exception:  # noqa: BLE001 - missing privilege or view
        return default


def database(c) -> dict:
    if c.dialect.name != "postgresql":
        path = db.engine.url.database or ""
        try:
            size = os.path.getsize(path) if path else None
        except OSError:
            size = None
        return {"engine": "sqlite", "size": size, "writable": True, "replicas": []}
    data = {
        "engine": "postgresql",
        "version": _scalar(c, "SHOW server_version"),
        "writable": not _scalar(c, "SELECT pg_is_in_recovery()", True),
        "size": _scalar(c, "SELECT pg_database_size(current_database())"),
        "connections": _scalar(
            c,
            "SELECT count(*) FROM pg_stat_activity WHERE datname=current_database()",
        ),
        "max_connections": int(_scalar(c, "SHOW max_connections", 0) or 0),
        "longest_transaction": _scalar(
            c,
            """SELECT CAST(COALESCE(EXTRACT(EPOCH FROM max(clock_timestamp()-xact_start)),0)
            AS INTEGER) FROM pg_stat_activity WHERE datname=current_database()
            AND state<>'idle' AND xact_start IS NOT NULL""",
            0,
        ),
        "replicas": [],
    }
    try:
        with c.begin_nested():
            rows = run(
                c,
                """SELECT application_name, state, sync_state,
                CAST(COALESCE(EXTRACT(EPOCH FROM replay_lag),0) AS INTEGER) AS lag
                FROM pg_stat_replication ORDER BY application_name""",
            ).mappings()
            data["replicas"] = [
                {
                    "name": r["application_name"] or "replica",
                    "state": r["state"],
                    "sync": r["sync_state"],
                    "lag": r["lag"],
                }
                for r in rows
            ]
    except Exception:  # noqa: BLE001 - pg_stat_replication needs pg_monitor for detail
        data["replicas"] = None
    return data


def nodes(c) -> tuple[list[dict], dict]:
    t = now()
    lease = (
        run(c, "SELECT node,holder,expires FROM ha_lease WHERE id=1").mappings().one()
    )
    rows = run(
        c,
        "SELECT node,role,seen,since,detail FROM ha_nodes WHERE seen>:cut ORDER BY node",
        cut=t - FORGET_SECONDS,
    ).mappings()
    active = lease["node"] if lease["holder"] and lease["expires"] > t else None
    result = []
    for r in rows:
        detail = json.loads(r["detail"] or "{}")
        # The lease is authoritative for who is active; heartbeats can lag it.
        role = r["role"]
        if r["node"] == active and role != "unavailable":
            role = "active"
        elif role == "active":
            role = "standby"
        if detail.get("mode") == "cluster":
            # Scale-out cluster (cluster_node.py): every ready instance serves;
            # the lease holder also runs the installation-wide jobs.
            role = r["role"]
            if r["node"] == active and role == "member":
                role = "leader"
            elif role == "leader" and r["node"] != active:
                role = "member"
        result.append(
            {
                "node": r["node"],
                "role": "silent" if r["seen"] < t - STALE_SECONDS else role,
                "seen": r["seen"],
                "since": r["since"],
                "release": detail.pop("release", ""),
                "address": detail.pop("address", None),
                "peers": detail.pop("peers", None),
                "mode": detail.pop("mode", "pair"),
                "resources": detail,
            }
        )
    return result, {"active": active, "expires_in": max(0, lease["expires"] - t)}


def recent(c, limit=20) -> list[dict]:
    return [
        dict(r)
        for r in run(
            c,
            "SELECT stamp,node,kind,detail FROM ha_events ORDER BY stamp DESC LIMIT :n",
            n=limit,
        ).mappings()
    ]


def interval() -> int:
    try:
        return max(30, int(os.getenv("INTERVAL", "120")))
    except ValueError:
        return 120


def assess(snap: dict) -> list[dict]:
    """Return the current problems, most severe first."""
    problems = []

    def add(code, severity, message):
        problems.append({"code": code, "severity": severity, "message": message})

    ha = snap["ha"]
    if snap.get("cluster"):
        _assess_cluster(snap, add)
    elif ha["enabled"]:
        if not ha["active"]:
            add("no-active", "error", "No node holds the active role")
        live = [n for n in snap["nodes"] if n["role"] == "standby"]
        if not live:
            add(
                "no-standby", "warning", "No healthy standby node is ready to take over"
            )
        for n in snap["nodes"]:
            if n["role"] in ("unavailable", "silent"):
                add(
                    f"node-{n['node']}",
                    "error" if n["role"] == "unavailable" else "warning",
                    f"Node {n['node']} is {n['role']}",
                )
        releases = {n["release"] for n in snap["nodes"] if n["release"]}
        if len(releases) > 1:
            add("release-mismatch", "warning", "Nodes run different releases")
    d = snap["database"]
    if not d.get("writable", True):
        add("db-read-only", "error", "The database is a read-only replica")
    expected = snap["expected_replicas"]
    if expected and d.get("replicas") is not None:
        streaming = [r for r in d["replicas"] if r["state"] == "streaming"]
        if len(streaming) < expected:
            add(
                "replication",
                "error",
                f"{len(streaming)} of {expected} database replicas are streaming",
            )
        lagging = [r for r in streaming if (r["lag"] or 0) > snap["lag_limit"]]
        if lagging:
            add("replication-lag", "warning", "A database replica is falling behind")
    if (
        d.get("max_connections")
        and (d.get("connections") or 0) > 0.8 * d["max_connections"]
    ):
        add("db-connections", "warning", "Database connections are above 80%")
    if (d.get("longest_transaction") or 0) > 300:
        add(
            "db-long-transaction",
            "warning",
            "A database transaction is open over 5 minutes",
        )
    p = snap["polling"]
    if p.get("oldest_overdue_seconds", 0) > 2 * snap["interval"]:
        add("poll-backlog", "warning", "Polling is behind by more than two intervals")
    if p.get("disconnected_sites"):
        add(
            "connectors",
            "warning",
            f"{p['disconnected_sites']} of {p['remote_sites']} remote sites are disconnected",
        )
    r = snap["resources"]
    if (
        r.get("disk_total")
        and r.get("disk_free") is not None
        and r["disk_free"] < 0.1 * r["disk_total"]
    ):
        add("disk", "error", "Less than 10% disk space is free")
    if (
        r.get("memory_total")
        and r.get("memory_available") is not None
        and r["memory_available"] < 0.1 * r["memory_total"]
    ):
        add("memory", "warning", "Less than 10% memory is available")
    order = {"error": 0, "warning": 1}
    return sorted(problems, key=lambda x: order.get(x["severity"], 2))


def _assess_cluster(snap: dict, add) -> None:
    ha, members = snap["ha"], snap["cluster"]["members"]
    by_name = {n["node"]: n for n in snap["nodes"]}
    if not ha["active"]:
        add("no-active", "error", "No instance runs the cluster jobs (no leader)")
    serving = [n for n in snap["nodes"] if n["role"] in ("leader", "member")]
    if len(serving) < 2:
        add(
            "no-redundancy",
            "warning" if serving else "error",
            f"{len(serving)} instance serving: the cluster has no spare capacity",
        )
    for m in members:
        n = by_name.get(m["node"])
        if not n or n["role"] == "silent":
            add(f"node-{m['node']}", "warning", f"Instance {m['node']} is not running")
        elif n["role"] == "starting":
            add(f"node-{m['node']}", "warning", f"Instance {m['node']} is not ready")
    for n in snap["nodes"]:
        if n["role"] == "silent" or not n.get("peers"):
            continue
        for peer, age in n["peers"].items():
            other = by_name.get(peer)
            if other and other["role"] != "silent" and (age is None or age > 5):
                add(
                    f"link-{n['node']}-{peer}",
                    "warning",
                    f"{n['node']} does not hear {peer} on cluster port "
                    f"{snap['cluster']['port']}",
                )
    releases = {n["release"] for n in serving if n["release"]}
    if len(releases) > 1:
        add("release-mismatch", "warning", "Instances run different releases")


def members_of(c) -> list[dict]:
    import cluster_link

    try:
        with c.begin_nested():
            return cluster_link.members(c)
    except Exception:  # noqa: BLE001 - before migration 079
        return []


def snapshot() -> dict:
    import poll

    with db.engine.connect() as c:
        info = database(c)
        if c.dialect.name == "postgresql":
            members, lease = nodes(c)
            history = recent(c)
        else:
            members, lease, history = [], {"active": None, "expires_in": 0}, []
        joined = members_of(c)
    ha = {"enabled": bool(members or lease["active"]), **lease}
    snap = {
        "checked": now(),
        "ha": ha,
        "nodes": members,
        "database": info,
        "expected_replicas": int(os.getenv("STRATUM_DB_REPLICAS", "0") or 0),
        "lag_limit": int(os.getenv("STRATUM_DB_LAG_SECONDS", "30") or 30),
        "polling": poll.capacity(),
        "interval": interval(),
        "resources": resources(),
        "events": history,
        "cluster": cluster_info(joined),
    }
    snap["problems"] = assess(snap)
    return snap


def cluster_info(joined: list[dict]) -> dict | None:
    """Members of a scale-out cluster, or None for a single host or a pair."""
    if not joined:
        return None
    import cluster_link

    return {
        "members": [
            {"node": m["node"], "address": m["address"], "joined": m["joined"]}
            for m in joined
        ],
        "max": cluster_link.MAX_MEMBERS,
        "port": cluster_link.port(),
        "tunnel": os.getenv("CONNECTOR_TUNNEL", "0").strip().lower()
        in ("1", "true", "yes"),
        "this": os.getenv("STRATUM_HA_NODE") or None,
    }


def status(user) -> dict:
    from updates import require_platform

    require_platform(user)
    return snapshot()


async def watch(period: int = 30) -> None:
    """Raise cluster.degraded and cluster.recovered on transitions.

    Runs in the polling worker, so exactly one copy runs per installation (the
    active node in a pair). After a failover the new worker reports the
    problems that are still open once.
    """
    open_problems: dict[str, dict] = {}
    while True:
        try:
            snap = await asyncio.to_thread(snapshot)
            current = {p["code"]: p for p in snap["problems"]}
            for code, p in current.items():
                if code not in open_problems:
                    events.emit(
                        "cluster.degraded",
                        p["message"],
                        level=logging.ERROR
                        if p["severity"] == "error"
                        else logging.WARNING,
                        check=code,
                    )
            for code, p in open_problems.items():
                if code not in current:
                    events.emit("cluster.recovered", p["message"], check=code)
            open_problems = current
            await asyncio.to_thread(prune)
        except Exception as exc:  # noqa: BLE001 - keep watching
            LOG.warning("Cluster health check failed (%s)", type(exc).__name__)
        await asyncio.sleep(period)


def prune() -> None:
    with db.engine.begin() as c:
        run(c, "DELETE FROM ha_events WHERE stamp<:t", t=now() - EVENT_DAYS * 86400)


def main() -> None:
    print(json.dumps(snapshot(), indent=2, default=str))


if __name__ == "__main__":
    main()
