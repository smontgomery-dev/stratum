"""The external database: failover, the onboard fallback and preparing a new server.

Stratum keeps all of its data in one PostgreSQL database. In a redundant setup
that is a Patroni pair (or more) behind a virtual IP on the firewall, whose
health check probes Patroni's ``/primary`` endpoint so traffic only ever reaches
the server that accepts writes (docs/database.md). Patroni promotes the standby
when the primary fails; the firewall moves the virtual IP's traffic; Stratum
reconnects (``db.tcp_args``, ``db.watch_failover``) and records which server
answered.

Each app server also keeps a small **onboard fallback** database
(``DATABASE_URL`` when the external server was chosen in the console, otherwise
``STRATUM_FALLBACK_URL`` or a SQLite file in the state volume). This module,
running in the worker:

- **probes** the external database every few seconds and writes what it found
  to ``database-status.json`` (serving server, standby or primary, replication),
  noting a failover when the server behind the virtual IP changes;
- **mirrors** the configuration (every table except history) into the fallback
  every few minutes, so it is ready;
- **falls back** when the external database has been unreachable for
  ``STRATUM_FALLBACK_AFTER`` seconds: every process on this server switches to
  the onboard copy (``db.Router`` follows ``database-mode.json``), monitoring
  continues, and changes in the console are paused;
- **restores** once the external database has answered for ``RECOVER_AFTER``
  seconds: processes switch back, and the history collected during the outage
  (polls, syslog, firewall logs, events, audit) is copied into it exactly once
  (``fallback_replays``), then removed from the fallback;
- **prepares** a new external database from the console (``connect``): creates
  every table with the normal migrations, copies all data, verifies row counts,
  switches over and keeps the onboard database as the fallback.

In a cluster only one app server should take over during an outage
(``STRATUM_FALLBACK=on`` on that one; ``db.fallback_url_for``).
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import tempfile
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, SecretStr
from sqlalchemy import MetaData, create_engine, func, select, text
from sqlalchemy.engine import URL, make_url
from sqlalchemy.pool import NullPool

import db
import events
from db import now

LOG = logging.getLogger("stratum.database")

TICK = 5
FALLBACK_AFTER = max(10, int(os.getenv("STRATUM_FALLBACK_AFTER") or 45))
RECOVER_AFTER = max(10, int(os.getenv("STRATUM_RECOVER_AFTER") or 30))
MIRROR_EVERY = max(60, int(os.getenv("STRATUM_MIRROR_SECONDS") or 300))
SWITCH_GRACE = db.Router.REFRESH + 3  # every process follows a mode change by then
BATCH = 500
SETTLE = 120  # seconds a poll may take between stamping a sample and committing it
STATUS = db.root / "database-status.json"
JOB = db.root / "database-job.json"
CA_FILE = db.root / "database-ca.pem"  # saved as database-ca-<hash>.pem
HOST = re.compile(r"^[A-Za-z0-9.\-:\[\]]{1,253}$")
NAME = re.compile(r"^[A-Za-z0-9_.\-]{1,63}$")
READ_ONLY = re.compile(
    r"read-only|hot standby|in recovery|recovery is in progress", re.IGNORECASE
)


# ------------------------------------------------------------------ history tables


@dataclass(frozen=True)
class History:
    """A table that only grows: copied back after an outage, never mirrored."""

    table: str
    order: tuple[str, ...]
    column: str = "stamp"
    unit: int = 1  # 1000 when the time column is in milliseconds
    counters: tuple[str, ...] = ()  # aggregate columns: keep the larger value
    key: tuple[str, ...] = ()  # unique key of an aggregate table


HISTORY: tuple[History, ...] = (
    History("samples", ("stamp", "device")),
    History("syslog_messages", ("stamp", "id")),
    History("firewall_events", ("stamp", "id")),
    History("app_events", ("stamp", "id"), unit=1000),
    History("audit", ("stamp", "actor", "action")),
    History("talker_usage", ("stamp", "device", "client")),
    History("client_observations", ("stamp", "device", "station")),
    History("issue_changes", ("stamp", "device", "topic", "subject")),
    History("alert_events", ("stamp", "id")),
    History(
        "device_restarts",
        ("seen", "device"),
        column="seen",
        counters=("seen",),
        key=("device", "booted"),
    ),
    History(
        "firewall_flows",
        ("bucket", "firewall", "src", "dst", "dport", "proto", "action"),
        column="bucket",
        counters=("hits", "bytes", "sent"),
        key=("firewall", "bucket", "src", "dst", "dport", "proto", "action"),
    ),
    History(
        "firewall_dns",
        ("bucket", "firewall", "client", "name", "qtype", "blocked"),
        column="bucket",
        counters=("hits",),
        key=("firewall", "bucket", "client", "name", "qtype", "blocked"),
    ),
    History(
        "dns_lookups",
        ("bucket", "server", "client", "name"),
        column="bucket",
        counters=("hits", "failed", "last_seen"),
        key=("server", "bucket", "client", "name"),
    ),
    History(
        "dns_blocked",
        ("last_seen", "tenant", "site", "client", "name"),
        column="last_seen",
        counters=("last_seen", "hits"),
        key=("tenant", "site", "bucket", "client", "name"),
    ),
    History(
        "dns_counts",
        ("bucket", "tenant", "site"),
        column="bucket",
        counters=("queries", "blocked", "failed"),
        key=("tenant", "site", "bucket"),
    ),
    History(
        "firewall_apps",
        ("bucket", "firewall", "app", "source"),
        column="bucket",
        counters=("hits", "bytes"),
        key=("firewall", "bucket", "app", "source"),
    ),
    History(
        "connector_traffic",
        ("bucket", "connector"),
        column="bucket",
        counters=("exchanges", "bytes", "syslog", "traps", "firewall", "results"),
        key=("connector", "bucket"),
    ),
    History(
        "connector_days",
        ("bucket", "connector", "kind"),
        column="bucket",
        counters=("bytes", "sent", "exchanges", "replies", "spans", "seen"),
        key=("connector", "bucket", "kind"),
    ),
    History(
        "flow_usage",
        ("bucket", "exporter", "step", "client", "server", "port"),
        column="bucket",
        counters=("bytes", "packets", "flows"),
        key=(
            "exporter",
            "step",
            "bucket",
            "client",
            "server",
            "proto",
            "port",
            "app",
            "up",
            "in_if",
            "out_if",
            "echo",
        ),
    ),
    History(
        "decrypted_usage",
        ("bucket", "tenant", "site", "client", "host", "port"),
        column="bucket",
        counters=("requests", "sent", "received", "errors"),
        key=("tenant", "site", "bucket", "client", "host", "port", "kind"),
    ),
    History(
        "decrypted_findings",
        ("last_seen", "tenant", "site", "kind", "client", "host"),
        column="last_seen",
        counters=("last_seen", "hits"),
        key=("tenant", "site", "kind", "client", "host", "detail"),
    ),
    History(
        "intrusion_gaps",
        ("tenant", "site", "began", "ended", "why"),
        column="ended",
        key=("tenant", "site", "began"),
    ),
    History(
        "intrusion_matches",
        ("last_seen", "tenant", "site", "sid", "client", "host", "port"),
        column="last_seen",
        counters=("last_seen", "hits"),
        key=("tenant", "site", "sid", "client", "host", "port"),
    ),
    History(
        "wan_history",
        ("bucket", "device", "name"),
        column="bucket",
        counters=(
            "polls",
            "up",
            "drops",
            "latency_sum",
            "latency_polls",
            "latency_max",
            "jitter_sum",
            "jitter_polls",
            "loss_sum",
            "loss_polls",
        ),
        key=("device", "name", "bucket"),
    ),
    History(
        "link_history",
        ("bucket", "device", "step"),
        column="bucket",
        counters=("readings",),
        key=("device", "step", "bucket"),
    ),
    History(
        "esxi_traffic",
        ("stamp", "device"),
        counters=("seconds",),
        key=("device", "stamp"),
    ),
    History(
        "site_pings",
        ("at", "tenant", "site"),
        column="at",
        counters=("seconds",),
        key=("tenant", "site", "at"),
    ),
    History(
        "site_ping_history",
        ("bucket", "tenant", "site"),
        column="bucket",
        counters=(
            "seconds",
            "down",
            "sent",
            "lost",
            "latency_sum",
            "latency_count",
            "high",
            "jitter_sum",
            "jitter_count",
        ),
        key=("tenant", "site", "bucket"),
    ),
    # Hours and days are worked out again from the 5-minute rows, which are sent
    # with rolled=0 (history.py), so only their edges can meet a row that exists.
    History(
        "history",
        ("bucket", "device", "step"),
        column="bucket",
        counters=("online", "partial", "error"),
        key=("device", "step", "bucket"),
    ),
    History(
        "client_traffic",
        ("bucket", "device", "step", "client"),
        column="bucket",
        counters=("rx", "tx"),
        key=("device", "step", "bucket", "client"),
    ),
    History(
        "client_names",
        ("last_seen", "device", "client"),
        column="last_seen",
        counters=("last_seen",),
        key=("device", "client"),
    ),
    History(
        "dhcp_usage",
        ("bucket", "server", "scope"),
        column="bucket",
        counters=("used",),
        key=("server", "scope", "bucket"),
    ),
    History(
        "client_places",
        ("last_seen", "tenant", "site", "mac", "since"),
        column="last_seen",
        counters=("last_seen",),
        key=("tenant", "site", "mac", "since"),
    ),
    History(
        "synthetic_results",
        ("at", "check_id", "site"),
        column="at",
        counters=("ms",),
        key=("check_id", "site", "at"),
    ),
    History(
        "synthetic_hours",
        ("bucket", "check_id", "site"),
        column="bucket",
        counters=(
            "runs",
            "failed",
            "slow",
            "ms_sum",
            "ms_count",
            "ms_high",
            "quality_sum",
            "quality_count",
        ),
        key=("check_id", "site", "bucket"),
    ),
    History(
        "site_outages",
        ("started", "tenant", "site"),
        column="started",
        counters=("ended",),
        key=("tenant", "site", "started"),
    ),
    History(
        "radius_events",
        ("bucket", "site", "who", "mac"),
        column="bucket",
        counters=("hits", "seen_last"),
        key=(
            "tenant",
            "site",
            "bucket",
            "outcome",
            "who",
            "mac",
            "nas",
            "port",
            "reason",
            "server",
        ),
    ),
    History(
        "radius_checks",
        ("bucket", "server"),
        column="bucket",
        counters=("sent", "answered", "ms_sum", "ms_max"),
        key=("server", "bucket"),
    ),
    History("decoy_visits", ("at", "id"), column="at"),
    History(
        "decoy_hits",
        ("last_seen", "tenant", "site", "source", "service"),
        column="last_seen",
        counters=("last_seen", "hits", "signins", "handled"),
        key=("tenant", "site", "day", "source", "service"),
    ),
    History(
        "calls",
        ("last_at", "id"),
        column="last_at",
        counters=("last_at", "packets", "due"),
        key=("id",),
    ),
    History(
        "call_minutes",
        ("call_id", "at", "way", "media"),
        column="at",
        counters=("packets", "lost"),
        key=("call_id", "at", "way", "media"),
    ),
    History(
        "vpn_sessions",
        ("seen", "id"),
        column="seen",
        counters=("seen", "ended", "polled", "in_bytes", "out_bytes"),
        key=("id",),
    ),
    History(
        "radius_sessions",
        ("updated", "id"),
        column="updated",
        counters=("updated", "ended", "seconds", "rx", "tx"),
        key=("tenant", "site", "nas", "session"),
    ),
)
HISTORY_TABLES = {h.table for h in HISTORY}
# Never copied into the fallback: history (above), the HA lease that belongs to
# the shared database, the threat feeds (fetched again), the PDFs of
# weekly reports and bookkeeping.
NOT_MIRRORED = HISTORY_TABLES | {
    "migrations",
    "ha_epoch",
    "ha_lease",
    "ha_nodes",
    "ha_events",
    "threat_intel",
    "threat_indicators",
    "threat_sources",
    # Made again from the threat lists.
    "feed_files",
    # Downloaded again.
    "intrusion_rules",
    "fallback_replays",
    "history_progress",
    # Added up again from the traffic.
    "behavior_hours",
    "behavior_services",
    "behavior_turns",
    "report_files",
    "device_captures",
    "packet_files",
}


class Problem(ValueError):
    """str() is safe to show to an administrator."""


# ------------------------------------------------------------------ small helpers


def router() -> db.Router | None:
    return db.engine if isinstance(db.engine, db.Router) else None


def mode() -> str:
    r = router()
    if r is None:
        return "primary"
    r._refresh()
    return r.mode


def paused() -> bool:
    """Changes in the console wait while the fallback runs or a move is under way."""
    return mode() in ("fallback", "staging")


def _write(path: Path, data: dict):
    handle, temporary = tempfile.mkstemp(dir=str(path.parent), prefix=path.name + ".")
    with os.fdopen(handle, "w") as out:
        json.dump(data, out)
    os.replace(temporary, path)


def _read(path: Path) -> dict:
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return {}


def set_mode(value: str, reason: str = ""):
    _write(db.MODE, {"mode": value, "since": now(), "reason": reason})
    r = router()
    if r is not None:
        r._refresh(force=True)


def reason(exc: BaseException) -> str:
    """A short explanation that never contains the password or the URL."""
    raw = str(getattr(exc, "orig", None) or exc).strip()
    first = raw.splitlines()[0] if raw else type(exc).__name__
    first = re.sub(r"password=\S+", "password=***", first)
    first = re.sub(r"postgres(ql)?(\+\w+)?://\S+", "postgresql://…", first)
    state = ""
    for item in (exc, getattr(exc, "orig", None)):
        state = state or str(getattr(item, "sqlstate", None) or "")
    low = first.lower()
    if state in ("28P01", "28000") or "password authentication failed" in low:
        return "The server refused the user name or password, or pg_hba.conf has no entry for this app server."
    if "could not translate host name" in low or "failed to resolve" in low:
        return "The server name could not be found. Check the spelling, or use its IP address."
    if READ_ONLY.search(first):
        return "The virtual IP reached a read-only standby. Its health check must probe Patroni's /primary endpoint."
    if "does not exist" in low and "database" in low:
        return "That database does not exist on the server."
    if "timeout" in low or "timed out" in low:
        return "The server did not answer in time. Check the address and the firewall and, behind a virtual IP, its health check."
    if "refused" in low:
        return "The connection was refused. Check the address and port, and that PostgreSQL listens on the network (listen_addresses)."
    if "does not support ssl" in low:
        return "The server has TLS turned off. Turn it on (ssl = on in postgresql.conf), then try again."
    if "certificate" in low or "ssl" in low:
        return "TLS failed: " + first[:200]
    if isinstance(exc, Problem):
        return str(exc)
    return first[:300]


PROBE = """SELECT host(inet_server_addr()), inet_server_port(), pg_is_in_recovery(),
    current_setting('server_version'), current_setting('server_version_num'),
    COALESCE((SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()), false),
    current_setting('transaction_read_only'), CAST(pg_postmaster_start_time() AS TEXT)"""


def probe(c) -> dict:
    row = c.execute(text(PROBE)).one()
    info = {
        "node": f"{row[0] or 'local'}:{row[1] or ''}".rstrip(":"),
        "standby": bool(row[2]) or row[6] == "on",
        "version": row[3],
        "version_num": int(row[4]),
        "tls": bool(row[5]),
        "started": row[7],
        "standbys": None,
        "replay_lag": None,
    }
    try:
        with c.begin_nested() if c.in_transaction() else c.begin():
            rep = c.execute(
                text(
                    """SELECT count(*), EXTRACT(EPOCH FROM max(replay_lag)),
                    count(*) FILTER (WHERE sync_state IN ('sync','quorum'))
                    FROM pg_stat_replication"""
                )
            ).one()
        info["standbys"] = int(rep[0])
        info["replay_lag"] = None if rep[1] is None else round(float(rep[1]), 2)
        info["synchronous"] = int(rep[2])
    except Exception:  # noqa: BLE001, S110 - shown only when the role may read it
        pass
    return info


def probe_engine(url: str):
    """A connection that is never pooled, so each probe goes through the VIP afresh."""
    args = dict(db.tcp_args(url))
    args["connect_timeout"] = 3
    args["application_name"] = "stratum-probe"
    # Find out what the address reaches, standby included.
    args.pop("target_session_attrs", None)
    return create_engine(
        url, poolclass=NullPool, connect_args=args, hide_parameters=True
    )


def kind(url: str | None) -> str:
    if not url:
        return ""
    parsed = make_url(url)
    if parsed.get_backend_name() == "sqlite":
        return "SQLite file"
    host = str(parsed.host or parsed.query.get("host") or "")
    if host in db.LOCAL_HOSTS:
        return "Bundled PostgreSQL"
    return "PostgreSQL"


def where(url: str | None) -> str:
    """The location without credentials."""
    if not url:
        return ""
    parsed = make_url(url)
    if parsed.get_backend_name() == "sqlite":
        return parsed.database or ""
    host = parsed.host or parsed.query.get("host") or ""
    if isinstance(host, tuple):
        host = ",".join(host)
    return f"{host}:{parsed.port or 5432}/{parsed.database or ''}"


# ------------------------------------------------------------------ copying tables


def _coerce(value, wanted):
    # SQLite accepts any value in any column. PostgreSQL does not.
    if value is None:
        return None
    if wanted is str and not isinstance(value, str):
        return value.decode() if isinstance(value, bytes) else str(value)
    if wanted is int and isinstance(value, str):
        return int(value)
    if isinstance(value, str) and "\x00" in value:
        return value.replace("\x00", "")
    return value


def _python_type(column):
    try:
        return column.type.python_type
    except NotImplementedError:
        return None


_meta: dict = {}


def schema(engine) -> MetaData:
    key = (id(engine), str(engine.url))
    found = _meta.get(key)
    if found is None:
        found = MetaData()
        found.reflect(engine)
        _meta[key] = found
    return found


def _no_foreign_keys(c):
    """Load rows in any order (the copy is complete once the transaction ends)."""
    if c.dialect.name == "sqlite":
        c.exec_driver_sql("PRAGMA foreign_keys=OFF")
        c.commit()
        return True
    try:
        c.exec_driver_sql("SET session_replication_role = replica")
        c.commit()
        return True
    except Exception:  # noqa: BLE001 - not a superuser: copy in dependency order instead
        c.rollback()
        return False


def _foreign_keys_back(c):
    if c.dialect.name == "sqlite":
        c.commit()
        c.exec_driver_sql("PRAGMA foreign_keys=ON")
    else:
        try:
            c.rollback()
            c.exec_driver_sql("SET session_replication_role = DEFAULT")
            c.commit()
        except Exception:  # noqa: BLE001, S110 - the connection is closed next
            pass


def copy_tables(source, target, names, *, where_sql=None, progress=None) -> dict:
    """Replace `names` in target with the rows in source. One target transaction.

    The source is read in one REPEATABLE READ transaction on PostgreSQL, so the
    copy is a consistent snapshot. Returns row counts per table.
    """
    wanted = schema(target)
    found = schema(source)
    tables = [
        t for t in wanted.sorted_tables if t.name in names and t.name in found.tables
    ]
    counts: dict[str, int] = {}
    reader = source.connect()
    if source.dialect.name == "postgresql":
        reader = reader.execution_options(isolation_level="REPEATABLE READ")
    writer = target.connect()
    try:
        _no_foreign_keys(writer)
        with reader.begin(), writer.begin():
            for table in reversed(tables):
                writer.execute(table.delete())
            for table in tables:
                origin = found.tables[table.name]
                columns = [c.name for c in table.columns if c.name in origin.c]
                kinds = {c.name: _python_type(c) for c in table.columns}
                query = select(*(origin.c[n] for n in columns))
                if where_sql and table.name in where_sql:
                    query = query.where(text(where_sql[table.name]))
                result = reader.execution_options(yield_per=BATCH).execute(query)
                total = 0
                for part in result.partitions():
                    writer.execute(
                        table.insert(),
                        [
                            {k: _coerce(v, kinds[k]) for k, v in zip(columns, r)}
                            for r in part
                        ],
                    )
                    total += len(part)
                counts[table.name] = total
                if progress:
                    progress(table.name, total)
    finally:
        _foreign_keys_back(writer)
        writer.close()
        reader.close()
    return counts


def count_rows(engine, names) -> dict[str, int]:
    meta = schema(engine)
    with engine.connect() as c:
        return {
            n: c.execute(select(func.count()).select_from(meta.tables[n])).scalar_one()
            for n in names
            if n in meta.tables
        }


def sync_tables(source, target, names) -> dict:
    """Make `names` in target equal to source without deleting rows others refer to.

    Rows are updated in place by primary key and only rows that disappeared
    from the source are removed, so history that refers to a device or a site
    stays valid. Tables without a primary key are replaced. One transaction.
    """
    wanted = schema(target)
    found = schema(source)
    tables = [
        t for t in wanted.sorted_tables if t.name in names and t.name in found.tables
    ]
    if target.dialect.name == "postgresql":
        from sqlalchemy.dialects.postgresql import insert
    else:
        from sqlalchemy.dialects.sqlite import insert
    counts: dict[str, int] = {}
    reader = source.connect()
    if source.dialect.name == "postgresql":
        reader = reader.execution_options(isolation_level="REPEATABLE READ")
    keep: dict[str, set] = {}
    try:
        with reader.begin(), target.begin() as writer:
            for table in tables:
                origin = found.tables[table.name]
                columns = [c.name for c in table.columns if c.name in origin.c]
                kinds = {c.name: _python_type(c) for c in table.columns}
                key = [c.name for c in table.primary_key.columns]
                rows = reader.execute(select(*(origin.c[n] for n in columns))).all()
                values = [
                    {k: _coerce(v, kinds[k]) for k, v in zip(columns, r)} for r in rows
                ]
                counts[table.name] = len(values)
                if not key:
                    writer.execute(table.delete())
                    for start in range(0, len(values), BATCH):
                        writer.execute(table.insert(), values[start : start + BATCH])
                    continue
                statement = insert(table)
                rest = [n for n in columns if n not in key]
                statement = (
                    statement.on_conflict_do_update(
                        index_elements=key,
                        set_={n: statement.excluded[n] for n in rest},
                    )
                    if rest
                    else statement.on_conflict_do_nothing()
                )
                for start in range(0, len(values), BATCH):
                    writer.execute(statement, values[start : start + BATCH])
                keep[table.name] = {tuple(v[k] for k in key) for v in values}
            for table in reversed(tables):
                if table.name not in keep:
                    continue
                key = [c for c in table.primary_key.columns]
                present = writer.execute(select(*key)).all()
                gone = [tuple(r) for r in present if tuple(r) not in keep[table.name]]
                for row in gone:
                    writer.execute(
                        table.delete().where(*(c == v for c, v in zip(key, row)))
                    )
    finally:
        reader.close()
    return counts


def mirror_tables(engine) -> list[str]:
    return [t.name for t in schema(engine).sorted_tables if t.name not in NOT_MIRRORED]


# ------------------------------------------------------------------ copying history back


def _insert(target, table, h: History):
    if target.dialect.name == "postgresql":
        from sqlalchemy.dialects.postgresql import insert
    else:
        from sqlalchemy.dialects.sqlite import insert
    statement = insert(table)
    if h.counters:
        bigger = func.greatest if target.dialect.name == "postgresql" else func.max
        return statement.on_conflict_do_update(
            index_elements=list(h.key),
            set_={c: bigger(table.c[c], statement.excluded[c]) for c in h.counters},
        )
    return statement.on_conflict_do_nothing()


def _rowid(source) -> str:
    return "rowid" if source.dialect.name == "sqlite" else "ctid"


def send_history(
    source, target, run_id: str, *, after: dict | None = None, limit_seconds=None
) -> dict:
    """Copy every history row in `source` to `target` exactly once, then remove it from source.

    Each batch is inserted together with a marker row named after the batch's
    content, so a batch interrupted after its commit is skipped, not doubled,
    when this runs again. With `after`, only rows newer than after[table] are sent
    and nothing is removed (used while preparing a new database).
    """
    copied: dict[str, int] = {}
    target_meta = schema(target)
    source_meta = schema(source)
    started = time.monotonic()
    for h in HISTORY:
        if h.table not in target_meta.tables or h.table not in source_meta.tables:
            continue
        table = target_meta.tables[h.table]
        origin = source_meta.tables[h.table]
        columns = [c.name for c in table.columns if c.name in origin.c]
        kinds = {c.name: _python_type(c) for c in table.columns}
        floor = None if after is None else after.get(h.table)
        rowid = _rowid(source)
        done = 0
        last = None
        while True:
            if limit_seconds and time.monotonic() - started > limit_seconds:
                break
            sql = f"SELECT {rowid}, {', '.join(columns)} FROM {h.table}"
            clauses, params = [], {}
            if floor is not None:
                clauses.append(f"{h.column} > :floor")
                params["floor"] = floor
            if last is not None:  # keyset for the `after` mode, which deletes nothing
                clauses.append(
                    f"({', '.join(h.order)}) > ({', '.join(':k' + str(i) for i in range(len(h.order)))})"
                )
                params.update({f"k{i}": v for i, v in enumerate(last)})
            if clauses:
                sql += " WHERE " + " AND ".join(clauses)
            sql += f" ORDER BY {', '.join(h.order)} LIMIT {BATCH}"
            with source.connect() as c:
                rows = c.execute(text(sql), params).all()
            if not rows:
                break
            values = [
                {k: _coerce(v, kinds[k]) for k, v in zip(columns, r[1:])} for r in rows
            ]
            marker = hashlib.sha256(
                json.dumps(
                    [run_id, h.table, values], default=str, sort_keys=True
                ).encode()
            ).hexdigest()
            with target.begin() as c:
                seen = c.execute(
                    text("SELECT 1 FROM fallback_replays WHERE id=:i"), {"i": marker}
                ).first()
                if not seen:
                    c.execute(_insert(target, table, h), values)
                    c.execute(
                        text("INSERT INTO fallback_replays(id,stamp) VALUES(:i,:t)"),
                        {"i": marker, "t": now()},
                    )
                    done += len(values)
            if after is None:
                ids = [r[0] for r in rows]
                with source.begin() as c:
                    if rowid == "ctid":
                        c.execute(
                            text(
                                f"DELETE FROM {h.table} WHERE ctid = ANY(CAST(:ids AS tid[]))"
                            ),
                            {"ids": [str(i) for i in ids]},
                        )
                    else:
                        for start in range(0, len(ids), 400):
                            part = ids[start : start + 400]
                            marks = ",".join(f":r{i}" for i in range(len(part)))
                            c.execute(
                                text(f"DELETE FROM {h.table} WHERE rowid IN ({marks})"),
                                {f"r{i}": v for i, v in enumerate(part)},
                            )
            else:
                last = tuple(rows[-1][1 + columns.index(o)] for o in h.order)
            if len(rows) < BATCH:
                break
        copied[h.table] = done
    return copied


def pending_history(source) -> int:
    meta = schema(source)
    total = 0
    with source.connect() as c:
        for h in HISTORY:
            if h.table in meta.tables:
                total += (
                    c.execute(text(f"SELECT COUNT(*) FROM {h.table}")).scalar() or 0
                )
    return total


# ------------------------------------------------------------------ the watcher


class Watcher:
    """Runs in the worker of every app server that has an onboard fallback or an external primary."""

    def __init__(self):
        self.status = _read(STATUS)
        self.failing_since = int(self.status.get("failing_since") or 0)
        self.healthy_since = 0
        self.mirrored = float((_read(db.MIRRORED) or {}).get("at") or 0)
        self.node = (self.status.get("primary") or {}).get("node", "")
        self.started = (self.status.get("primary") or {}).get("started", "")
        self.failovers = list(self.status.get("failovers") or [])
        self.fallback_ready = False

    def turn(self):
        r = router()
        if r is None:
            return
        r._refresh(force=True)
        if _read(JOB).get("state") == "queued":
            prepare()
            r._refresh(force=True)
        external = r.primary.dialect.name == "postgresql"
        primary = self._probe(r) if external else {"ok": True}
        moment = now()
        if primary["ok"]:
            self.failing_since = 0
            self.healthy_since = self.healthy_since or moment
        else:
            self.healthy_since = 0
            if not self.failing_since:
                self.failing_since = moment
                events.emit(
                    "database.unavailable",
                    reason=primary.get("error", ""),
                    node=self.node,
                )
        current = r.mode
        if r.fallback is not None and r.fallback is not r.primary:
            if not self.fallback_ready:
                try:
                    db.init(r.fallback)
                    self.fallback_ready = True
                except Exception:  # noqa: BLE001 - reported in the status
                    LOG.warning("The onboard fallback database could not be prepared")
            if current == "primary" and not primary["ok"] and self.failing_since:
                if (
                    moment - self.failing_since >= FALLBACK_AFTER
                    and db.MIRRORED.exists()
                ):
                    set_mode("fallback", primary.get("error", ""))
                    events.emit(
                        "database.fallback",
                        reason=primary.get("error", ""),
                        mirrored=int(self.mirrored),
                    )
                    current = "fallback"
            elif (
                current == "fallback"
                and primary["ok"]
                and moment - self.healthy_since >= RECOVER_AFTER
            ):
                self._restore(r)
                current = r.mode
            if current == "primary" and primary["ok"] and self.fallback_ready:
                try:
                    self.mirrored = float(_read(db.MIRRORED).get("at") or 0)
                    if pending_history(r.fallback):
                        self._restore(r, switch=False)
                    elif time.time() - self.mirrored >= MIRROR_EVERY:
                        self._mirror(r)
                except Exception as exc:  # noqa: BLE001 - retried next turn
                    self.status["mirror_error"] = reason(exc)
                    LOG.warning(
                        "Onboard fallback copy failed: %s",
                        reason(exc),
                        extra={"event": "database.mirror.failed"},
                    )
        elif current == "fallback" and primary["ok"]:
            set_mode("primary", "no fallback configured")
        self._save(r, primary)

    def _probe(self, r) -> dict:
        engine = probe_engine(r.primary_url)
        try:
            with engine.connect() as c:
                info = probe(c)
            if info["standby"]:
                result = {
                    "ok": False,
                    "error": "The virtual IP reached a read-only standby. Its health check must probe Patroni's /primary endpoint.",
                    **info,
                }
                if not self.status.get("read_only_reported"):
                    events.emit("database.read_only", node=info["node"])
                    self.status["read_only_reported"] = True
                return result
            self.status["read_only_reported"] = False
            if self.node and info["node"] != self.node:
                self.failovers = (
                    self.failovers
                    + [{"at": now(), "from": self.node, "to": info["node"]}]
                )[-10:]
                events.emit("database.failover", previous=self.node, node=info["node"])
            if self.failing_since:
                events.emit(
                    "database.recovered",
                    node=info["node"],
                    outage_seconds=now() - self.failing_since,
                )
            self.node, self.started = info["node"], info["started"]
            return {"ok": True, **info}
        except Exception as exc:  # noqa: BLE001 - reported in the status
            return {"ok": False, "error": reason(exc)}
        finally:
            engine.dispose()

    def _mirror(self, r):
        started = time.monotonic()
        names = mirror_tables(r.fallback)
        counts = copy_tables(r.primary, r.fallback, names)
        self.mirrored = time.time()
        _write(
            db.MIRRORED,
            {
                "at": int(self.mirrored),
                "tables": len(counts),
                "rows": sum(counts.values()),
                "seconds": round(time.monotonic() - started, 1),
            },
        )
        self.status.pop("mirror_error", None)

    def _restore(self, r, switch=True):
        """Back to the external database, then send it the history held onboard."""
        if switch:
            set_mode("primary", "external database answered again")
            time.sleep(
                SWITCH_GRACE
            )  # every process writes to the external database now
        run_id = self.status.get("outage_id") or str(uuid.uuid4())
        self.status["outage_id"] = run_id
        held = pending_history(r.fallback)
        copied = send_history(r.fallback, r.primary, run_id, limit_seconds=120)
        left = pending_history(r.fallback)
        self.status["restore"] = {
            "at": now(),
            "copied": sum(copied.values()),
            "left": left,
        }
        if not left:
            self.status.pop("outage_id", None)
            events.emit(
                "database.restored",
                node=self.node,
                rows=held,
            )

    def _save(self, r, primary):
        mirror = _read(db.MIRRORED)
        self.status.update(
            {
                "checked": now(),
                "mode": r.mode,
                "mode_since": r.mode_since,
                "failing_since": self.failing_since,
                "primary": {k: v for k, v in primary.items()},
                "failovers": self.failovers,
                "mirror": mirror,
            }
        )
        try:
            _write(STATUS, self.status)
        except OSError:
            LOG.warning("Database status could not be saved")


async def worker():
    """The worker's database loop (poll.main)."""
    import asyncio

    watcher = Watcher()
    while True:
        try:
            await asyncio.to_thread(watcher.turn)
        except Exception:
            LOG.exception("Database watch failed")
        await asyncio.sleep(TICK)


# ------------------------------------------------------------------ preparing a new external database


class Connection(BaseModel):
    host: str = Field(min_length=1, max_length=800)
    port: int = Field(default=5432, ge=1, le=65535)
    database: str = Field(min_length=1, max_length=63)
    user: str = Field(min_length=1, max_length=63)
    password: SecretStr = Field(max_length=512)
    sslmode: Literal["verify-full", "verify-ca", "require", "prefer", "disable"] = (
        "verify-full"
    )
    ca_pem: str | None = Field(default=None, max_length=65536)


def save_ca(pem: str) -> Path:
    """Keep a CA certificate in the state volume. The name follows the content,
    so testing another server never changes the file the current one uses."""
    if "BEGIN CERTIFICATE" not in pem:
        raise Problem("The CA certificate must be in PEM format.")
    pem = pem.strip() + "\n"
    mark = hashlib.sha256(pem.encode()).hexdigest()[:12]
    path = CA_FILE.with_name(f"{CA_FILE.stem}-{mark}.pem")
    handle = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
    with os.fdopen(handle, "w") as out:
        out.write(pem)
    return path


def build_url(data: Connection) -> str:
    hosts = [h.strip().strip("[]") for h in data.host.split(",") if h.strip()]
    if not hosts or len(hosts) > 3:
        raise Problem(
            "Enter the virtual IP, or up to three server addresses separated by commas."
        )
    for h in hosts:
        if h.startswith("/") or not HOST.match(h):
            raise Problem(f"{h[:60]} is not a host name or address.")
    if not NAME.match(data.database) or not NAME.match(data.user):
        raise Problem("Database and user names use letters, digits, _ . and -.")
    if (
        data.sslmode in ("prefer", "disable")
        and os.getenv("STRATUM_DATABASE_PLAINTEXT") != "1"
    ):
        raise Problem(
            "Use TLS for the database. For an isolated lab, set STRATUM_DATABASE_PLAINTEXT=1 in .env."
        )
    query = {"sslmode": data.sslmode}
    if data.ca_pem and data.ca_pem.strip():
        query["sslrootcert"] = str(save_ca(data.ca_pem))
    elif data.sslmode == "verify-full":
        query["sslrootcert"] = "system"
    elif data.sslmode == "verify-ca":
        # libpq accepts the system trust store only with verify-full.
        raise Problem("Paste the CA certificate to verify the server with it.")
    if len(hosts) == 1:
        return URL.create(
            "postgresql+psycopg",
            username=data.user,
            password=data.password.get_secret_value(),
            host=hosts[0],
            port=data.port,
            database=data.database,
            query=query,
        ).render_as_string(hide_password=False)
    query["host"] = ",".join(hosts)
    query["port"] = ",".join([str(data.port)] * len(hosts))
    return URL.create(
        "postgresql+psycopg",
        username=data.user,
        password=data.password.get_secret_value(),
        database=data.database,
        query=query,
    ).render_as_string(hide_password=False)


def _this_installation(c) -> bool:
    """The database at `c` carries this running installation's identity."""
    theirs = c.execute(text("SELECT id FROM installation LIMIT 1")).scalar()
    with db.engine.connect() as local:
        ours = local.execute(text("SELECT id FROM installation LIMIT 1")).scalar()
    return bool(theirs) and theirs == ours


def _opens_with_our_key(c) -> bool:
    """During an install there is nothing local to compare with: the database is
    ours when our key opens what is stored in it."""
    try:
        with c.begin_nested():
            sealed = c.execute(text("SELECT secret FROM devices LIMIT 1")).scalar()
    except Exception:  # noqa: BLE001 - the first start stopped before that table
        return True
    if not sealed:
        return True
    try:
        db.vault().decrypt(sealed.encode())
    except Exception:  # noqa: BLE001
        return False
    return True


def _stratum_schema(c, tables) -> bool:
    if "migrations" not in tables:
        return False
    names = [r[0] for r in c.execute(text("SELECT * FROM migrations"))]
    return all(re.fullmatch(r"\d{3}\.sql", str(n)) for n in names)


def inspect_target(url: str, installing: bool = False) -> dict:
    """What is at `url`: reachable, primary, version, empty or whose Stratum.

    With `installing`, for a first start straight on this database (main())."""
    checks: list[dict] = []
    result = {"checks": checks, "ok": False, "empty": False, "same": False}
    engine = create_engine(
        url,
        poolclass=NullPool,
        connect_args=db.tcp_args(url) | {"connect_timeout": 5},
        hide_parameters=True,
    )
    try:
        began = time.monotonic()
        with engine.connect() as c:
            info = probe(c)
            took = int((time.monotonic() - began) * 1000)
            checks.append(
                {
                    "name": "Connection",
                    "ok": True,
                    "detail": f"PostgreSQL {info['version']} on {info['node']}, {took} ms",
                }
            )
            plain = make_url(url).query.get("sslmode") in ("prefer", "disable")
            checks.append(
                {
                    "name": "Encryption",
                    "ok": info["tls"] or plain,
                    "detail": "TLS" if info["tls"] else "Not encrypted",
                }
            )
            checks.append(
                {
                    "name": "Primary",
                    "ok": not info["standby"],
                    "detail": "Accepts writes"
                    if not info["standby"]
                    else "This is a read-only standby. Point the virtual IP at the primary only.",
                }
            )
            version = info["version_num"] // 10000
            checks.append(
                {
                    "name": "Version",
                    "ok": 13 <= version <= 17,
                    "detail": f"PostgreSQL {version}"
                    + (
                        ""
                        if version <= 17
                        else ". Backups in the in-app updater use pg_dump 17: use 13 to 17."
                    ),
                }
            )
            tables = {
                r[0]
                for r in c.execute(
                    text(
                        "SELECT tablename FROM pg_tables WHERE schemaname = current_schema()"
                    )
                )
            }
            create = c.execute(
                text("SELECT has_schema_privilege(current_schema(), 'CREATE')")
            ).scalar()
            if "installation" in tables or (installing and _stratum_schema(c, tables)):
                result["same"] = (
                    _opens_with_our_key(c) if installing else _this_installation(c)
                )
                result["empty"] = False
                checks.append(
                    {
                        "name": "Contents",
                        "ok": result["same"],
                        "detail": "Already holds this installation's data. Stratum uses it as it is."
                        if result["same"]
                        else "Holds another Stratum installation. Use an empty database.",
                    }
                )
            elif tables:
                checks.append(
                    {
                        "name": "Contents",
                        "ok": False,
                        "detail": f"Not empty ({len(tables)} tables). Use an empty database.",
                    }
                )
            else:
                result["empty"] = True
                checks.append(
                    {
                        "name": "Contents",
                        "ok": bool(create),
                        "detail": "Empty. Stratum creates every table"
                        + ("." if installing else " and copies your data.")
                        if create
                        else "Empty, but this user cannot create tables. Make it the database owner.",
                    }
                )
            if info.get("standbys") is None:
                checks.append(
                    {
                        "name": "Replication",
                        "ok": True,
                        "warning": True,
                        "detail": "Not visible to this user. Grant pg_monitor to see the standby here.",
                    }
                )
            elif info["standbys"] == 0:
                checks.append(
                    {
                        "name": "Replication",
                        "ok": True,
                        "warning": True,
                        "detail": "No standby. That is fine for a single server; there is nothing to fail over to.",
                    }
                )
            else:
                lag = info.get("replay_lag")
                checks.append(
                    {
                        "name": "Replication",
                        "ok": True,
                        "detail": f"{info['standbys']} standby streaming"
                        + (f", {lag} s behind" if lag is not None else ""),
                    }
                )
    except Exception as exc:  # noqa: BLE001 - shown to the administrator
        checks.append({"name": "Connection", "ok": False, "detail": reason(exc)})
    finally:
        engine.dispose()
    result["ok"] = all(c["ok"] or c.get("warning") for c in checks)
    return result


def _job(**update):
    job = _read(JOB)
    job.update(update)
    job["updated"] = now()
    _write(JOB, job)
    return job


def _step(name: str, state: str, detail: str = ""):
    job = _read(JOB)
    steps = job.get("steps") or []
    for item in steps:
        if item["name"] == name:
            item.update(state=state, detail=detail)
            break
    else:
        steps.append({"name": name, "state": state, "detail": detail})
    return _job(steps=steps)


def prepare():
    """Prepare the external database chosen in the console and switch to it.

    Runs in the worker. Steps: check, create tables, copy history (while
    Stratum runs), pause changes, copy everything else, verify, switch, send
    the history that arrived meanwhile, then keep the onboard database as the
    fallback.
    """
    job = _job(state="running", started=now())
    actor = job.get("actor", "")
    try:
        url = db.vault().decrypt(job["url"].encode()).decode()
    except Exception:  # noqa: BLE001
        _job(
            state="failed", error="The saved connection could not be read. Start again."
        )
        return
    r = router()
    source = r.primary if r else db.engine
    old_url = r.primary_url if r else ""
    target = create_engine(url, connect_args=db.tcp_args(url), hide_parameters=True)
    switched = False
    created = False
    found: dict = {}
    cuts: dict = {}
    events.emit("database.staging", target=where(url), actor=actor)
    try:
        _step("Check the database", "running")
        found = inspect_target(url)
        if not found["ok"]:
            bad = next(
                c for c in found["checks"] if not c["ok"] and not c.get("warning")
            )
            raise Problem(bad["detail"])
        _step(
            "Check the database",
            "passed",
            "Primary reachable"
            + (", empty" if found["empty"] else ", this installation"),
        )
        if found["same"]:
            _step("Copy data", "passed", "Already holds this installation's data")
        else:
            _step("Create tables", "running")
            created = True
            db.init(target)
            _meta.clear()
            _step("Create tables", "passed", "All migrations applied")
            # Rows older than SETTLE are committed before the snapshot is read;
            # newer ones are sent after the switch, so nothing is copied twice.
            cut = now() - SETTLE
            cuts = {h.table: cut * h.unit for h in HISTORY}
            _step("Copy all data", "running", "Stratum keeps running meanwhile")
            everything = [
                t.name
                for t in schema(target).sorted_tables
                if t.name not in ("migrations", "fallback_replays")
            ]
            first = copy_tables(
                source,
                target,
                everything,
                where_sql={h.table: f"{h.column} <= {cuts[h.table]}" for h in HISTORY},
                progress=lambda name, total: _step(
                    "Copy all data", "running", f"{name}: {total:,} rows"
                ),
            )
            _step(
                "Copy all data",
                "passed",
                f"{len(first)} tables, {sum(first.values()):,} rows",
            )
            _step("Pause changes", "running")
            set_mode("staging", "preparing the external database")
            time.sleep(SWITCH_GRACE)
            _step(
                "Pause changes",
                "passed",
                "Console changes and polling paused for the last step",
            )
            _step("Bring settings and inventory up to date", "running")
            names = [n for n in everything if n not in HISTORY_TABLES]
            synced = sync_tables(source, target, names)
            expected = count_rows(source, names)
            actual = count_rows(target, names)
            wrong = [n for n in names if expected.get(n) != actual.get(n)]
            if wrong:
                raise Problem("Row counts differ for " + ", ".join(wrong[:5]))
            _step(
                "Bring settings and inventory up to date",
                "passed",
                f"{len(synced)} tables, {sum(synced.values()):,} rows, counts verified",
            )
            with target.connect() as c:
                ours = c.execute(text("SELECT id FROM installation")).scalar()
            if db.vault().decrypt(db.vault().encrypt(b"check")) != b"check" or not ours:
                raise Problem("The copied database failed verification")
        _step("Switch", "running")
        _write(
            db.CHOSEN,
            {
                "url": db.vault().encrypt(url.encode()).decode(),
                "set": now(),
                "by": actor,
            },
        )
        set_mode("primary", "switched to the external database")
        switched = True
        time.sleep(SWITCH_GRACE)
        _step("Switch", "passed", f"Stratum now uses {where(url)}")
        r = router()
        # Moving from one external server to another leaves the onboard copy as
        # the fallback; the old external server is only read, never emptied.
        onboard = r is not None and r.fallback_url == old_url
        if r is not None and not found["same"]:
            _step("Send the latest history", "running")
            late = send_history(
                source, r.primary, "staging-" + job.get("id", ""), after=cuts
            )
            if onboard:
                # It now only holds what an outage leaves there.
                with r.fallback.begin() as c:
                    for h in HISTORY:
                        if h.table in schema(r.fallback).tables:
                            c.execute(text(f"DELETE FROM {h.table}"))
            _step("Send the latest history", "passed", f"{sum(late.values()):,} rows")
        if onboard and not found["same"]:
            _write(
                db.MIRRORED,
                {"at": now(), "tables": 0, "rows": 0, "seconds": 0, "source": "move"},
            )
        elif db.MIRRORED.exists():
            _write(db.MIRRORED, {**_read(db.MIRRORED), "at": 0})
        _job(state="succeeded", finished=now())
        events.emit("database.connected", target=where(url), actor=actor)
    except Exception as exc:  # noqa: BLE001 - reported to the administrator
        detail = reason(exc)
        job = _read(JOB)
        for item in job.get("steps") or []:
            if item["state"] == "running":
                item.update(state="failed", detail=detail)
        _job(steps=job.get("steps") or [], state="failed", error=detail, finished=now())
        events.emit("database.staging.failed", reason=detail, target=where(url))
        if not switched:
            if created and found.get("empty"):
                try:
                    leftover = MetaData()
                    leftover.reflect(target)
                    leftover.drop_all(target)
                except Exception:  # noqa: BLE001
                    LOG.warning(
                        "Could not empty the external database after a failed move"
                    )
            set_mode("primary", "move failed; staying on the current database")
    finally:
        target.dispose()
        _meta.clear()


# ------------------------------------------------------------------ console API


def _require(user):
    from tenancy import require_admin

    require_admin(user, platform=True)


def public() -> dict:
    r = router()
    status = _read(STATUS)
    job = _read(JOB)
    job.pop("url", None)
    info = {
        "mode": r.mode if r else "primary",
        "mode_since": r.mode_since if r else 0,
        "external": bool(r and r.primary.dialect.name == "postgresql"),
        "chosen": bool(r and db.CHOSEN.exists()),
        "primary": {
            "kind": kind(r.primary_url if r else str(db.engine.url)),
            "where": where(r.primary_url if r else str(db.engine.url)),
        },
        "fallback": {"kind": kind(r.fallback_url), "where": where(r.fallback_url)}
        if r and r.fallback_url
        else None,
        "status": status,
        "job": job,
        "fallback_after": FALLBACK_AFTER,
        "recover_after": RECOVER_AFTER,
        "mirror_every": MIRROR_EVERY,
        "plaintext_allowed": os.getenv("STRATUM_DATABASE_PLAINTEXT") == "1",
        "cluster": bool(os.getenv("STRATUM_HA_NODE")),
        "now": now(),
    }
    return info


def test(user, data: Connection) -> dict:
    _require(user)
    try:
        url = build_url(data)
    except Problem as exc:
        return {
            "ok": False,
            "checks": [{"name": "Settings", "ok": False, "detail": str(exc)}],
        }
    found = inspect_target(url)
    events.emit("database.test", ok=found["ok"], target=where(url))
    return found


def queue_move(user, url: str):
    """Ask the worker to prepare `url` and switch to it (prepare())."""
    from tenancy import audit

    _write(
        JOB,
        {
            "id": str(uuid.uuid4()),
            "state": "queued",
            "url": db.vault().encrypt(url.encode()).decode(),
            "target": where(url),
            "actor": user["name"],
            "queued": now(),
            "steps": [],
        },
    )
    with db.engine.begin() as c:
        audit(c, user, "Database", f"move to {where(url)}")


def connect(user, data: Connection) -> dict:
    from fastapi import HTTPException

    _require(user)
    if _read(JOB).get("state") in ("queued", "running"):
        raise HTTPException(409, "A move is already under way.")
    if paused():
        raise HTTPException(409, "Wait until Stratum is back on its main database.")
    try:
        url = build_url(data)
    except Problem as exc:
        raise HTTPException(422, str(exc)) from None
    found = inspect_target(url)
    if not found["ok"]:
        bad = [c for c in found["checks"] if not c["ok"] and not c.get("warning")]
        if bad:
            raise HTTPException(422, bad[0]["detail"])
    if router() is None:
        raise HTTPException(
            409, "This installation cannot switch databases from the console."
        )
    queue_move(user, url)
    return public()


def mirror_now(user) -> dict:
    from fastapi import HTTPException

    from tenancy import audit

    _require(user)
    r = router()
    if r is None or r.fallback is None or r.fallback is r.primary:
        raise HTTPException(409, "This server has no onboard fallback.")
    if mode() != "primary":
        raise HTTPException(409, "Stratum is not on its main database right now.")
    # The worker copies on its next turn.
    _write(db.MIRRORED, {**_read(db.MIRRORED), "at": 0})
    with db.engine.begin() as c:
        audit(c, user, "Database", "refresh the onboard fallback")
    return public()


# ---------------------------------------------------------- install.sh, stratumctl


def show(checks):
    for c in checks:
        mark = "ok  " if c["ok"] and not c.get("warning") else "note"
        mark = mark if c["ok"] or c.get("warning") else "FAIL"
        print(f"  {mark}  {c['name']}: {c['detail']}", flush=True)


def _create_database(url: str):
    """Create the database when it is missing and this user may. Best effort:
    the test that follows says what is wrong otherwise."""
    wanted = make_url(url)
    for place, sql in (
        (wanted, None),
        (wanted.set(database="postgres"), "CREATE"),
    ):
        engine = create_engine(
            place,
            poolclass=NullPool,
            isolation_level="AUTOCOMMIT",
            connect_args=db.tcp_args(url) | {"connect_timeout": 5},
        )
        try:
            with engine.connect() as c:
                if sql is None:
                    return
                name = engine.dialect.identifier_preparer.quote(wanted.database)
                c.execute(
                    text(f"CREATE DATABASE {name} ENCODING 'UTF8' TEMPLATE template0")
                )
                print(f"  ok    Database {wanted.database} created")
        except Exception as exc:  # noqa: BLE001
            if sql is None and "does not exist" not in str(exc):
                return
        finally:
            engine.dispose()


def follow(limit=6 * 3600) -> int:
    """Print the move's steps as the worker finishes them."""
    shown = set()
    started = time.monotonic()
    while time.monotonic() - started < limit:
        job = _read(JOB)
        for item in job.get("steps") or []:
            if item["state"] != "running" and item["name"] not in shown:
                shown.add(item["name"])
                show([{**item, "ok": item["state"] == "passed"}])
        if job.get("state") == "succeeded":
            return 0
        if job.get("state") == "failed":
            print(f"The move stopped: {job.get('error', '')}")
            return 1
        if job.get("state") == "queued" and time.monotonic() - started > 90:
            job.pop("url", None)
            _write(
                JOB, {**job, "state": "failed", "error": "The worker is not running"}
            )
            print("The worker did not start the move. See: docker compose logs worker")
            return 1
        time.sleep(1)
    print("Still copying. Follow it in Settings > Database.")
    return 1


def main(argv) -> int:
    """`python dbfailover.py ca|check|move`, run inside the app's container.

    ca     save the CA certificate on standard input and print its path
    check  test DATABASE_URL before the first start
    move   prepare TARGET_DATABASE_URL and switch to it while Stratum runs
    URLs come from the environment, so no password is on a command line.
    """
    import sys

    command = argv[0] if argv else ""
    try:
        if command == "ca":
            print(save_ca(sys.stdin.read()))
            return 0
        if command == "check":
            url = db.chosen_url() or db.database_url
            _create_database(url)
            found = inspect_target(url, installing=True)
            show(found["checks"])
            return 0 if found["ok"] else 1
        if command == "move":
            url = os.environ["TARGET_DATABASE_URL"]
            if _read(JOB).get("state") in ("queued", "running"):
                raise Problem("A move is already under way.")
            if paused():
                raise Problem("Wait until Stratum is back on its main database.")
            _create_database(url)
            found = inspect_target(url)
            show(found["checks"])
            if not found["ok"]:
                return 1
            queue_move({"name": "stratumctl", "tenant": "default"}, url)
            print("Preparing the database. Stratum keeps running meanwhile.")
            return follow()
    except Exception as exc:  # noqa: BLE001 - one safe line, never the URL
        print(f"  FAIL  {reason(exc)}")
        return 1
    print(main.__doc__)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(os.sys.argv[1:]))
