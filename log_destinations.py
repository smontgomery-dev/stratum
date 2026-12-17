"""Where Stratum keeps its own logs, as chosen in Settings → Logging.

Besides the container output and the System log page (events.py), every
service (api, worker, hub) can also write each record to:

- a **journal directory**: JSON lines in ``stratum-<service>.jsonl``, rotated
  by size and count. The directory must be inside the state volume or a root
  listed in ``STRATUM_LOG_ROOTS``, so an administrator cannot make Stratum
  write anywhere else on the host.
- an **external PostgreSQL** database, over TLS only: ``sslmode`` is
  ``require``, ``verify-ca`` or ``verify-full`` (default), host names only (no
  Unix sockets), and every new connection is checked with ``pg_stat_ssl``
  before anything is written. The password and an optional CA certificate are
  stored encrypted with the installation key. Stratum creates the table
  (``stratum_events`` by default) if it is missing.

The settings live in ``log_settings``. Each service reloads them within
``RELOAD`` seconds of a change. Writes happen on a background thread; records
for an unreachable database are held (up to ``HOLD`` records) and retried, and
the outage is reported once as ``log.destination.failed`` and again as
``log.destination.recovered``.
"""

from __future__ import annotations

import json
import logging
import os
import queue
import re
import socket
import tempfile
import threading
import time
from collections import deque
from pathlib import Path
from typing import TYPE_CHECKING, Literal, TextIO

if TYPE_CHECKING:
    from sqlalchemy.engine import Engine

from pydantic import BaseModel, Field, SecretStr

RELOAD = 30
HOLD = 20000
TABLE = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")
HOST = re.compile(r"^[A-Za-z0-9.:\-\[\]]{1,253}$")
DEFAULTS: dict = {
    "level": "info",
    "journal": {"enabled": False, "directory": "", "max_mb": 50, "keep": 10},
    "postgres": {
        "enabled": False,
        "host": "",
        "port": 5432,
        "database": "",
        "user": "",
        "sslmode": "verify-full",
        "table": "stratum_events",
    },
}


class Journal(BaseModel):
    enabled: bool = False
    directory: str = Field(default="", max_length=400)
    max_mb: int = Field(default=50, ge=1, le=1024)
    keep: int = Field(default=10, ge=1, le=100)


class Postgres(BaseModel):
    enabled: bool = False
    host: str = Field(default="", max_length=253)
    port: int = Field(default=5432, ge=1, le=65535)
    database: str = Field(default="", max_length=63)
    user: str = Field(default="", max_length=63)
    sslmode: Literal["require", "verify-ca", "verify-full"] = "verify-full"
    table: str = Field(default="stratum_events", max_length=63)
    # Blank keeps the stored value.
    password: SecretStr | None = Field(default=None, max_length=512)
    ca_pem: str | None = Field(default=None, max_length=65536)
    clear_ca: bool = False


class Settings(BaseModel):
    level: Literal["debug", "info", "warning", "error"] = "info"
    journal: Journal = Journal()
    postgres: Postgres = Postgres()


class Problem(ValueError):
    """A setting that cannot be used. str() is safe to show."""


# ------------------------------------------------------------------ settings


def roots() -> list[Path]:
    import db

    found = [Path(db.root).resolve()]
    for item in os.getenv("STRATUM_LOG_ROOTS", "").split(","):
        if item.strip():
            found.append(Path(item.strip()).resolve())
    return found


def directory_for(value: str) -> Path:
    """The journal directory, which must sit inside an allowed root."""
    allowed = roots()
    raw = (value or "").strip()
    path = Path(raw) if raw else allowed[0] / "logs"
    if not path.is_absolute():
        path = allowed[0] / path
    path = path.resolve()
    if not any(path == r or r in path.parents for r in allowed):
        raise Problem(
            "Choose a folder inside "
            + " or ".join(str(r) for r in allowed)
            + ". Add more with STRATUM_LOG_ROOTS."
        )
    return path


def read(c) -> tuple[dict, dict, int]:
    """(config, secrets, updated) with defaults filled in."""
    import db
    from db import run

    row = run(
        c, "SELECT config,secret,updated FROM log_settings WHERE name='destinations'"
    ).first()
    config = json.loads(json.dumps(DEFAULTS))
    secret: dict = {}
    updated = 0
    if row:
        stored = json.loads(row[0] or "{}")
        config["level"] = stored.get("level", config["level"])
        for part in ("journal", "postgres"):
            config[part].update(stored.get(part) or {})
        if row[1]:
            secret = json.loads(db.vault().decrypt(row[1].encode()))
        updated = int(row[2])
    return config, secret, updated


def validate(config: dict, secret: dict):
    j, p = config["journal"], config["postgres"]
    if j["enabled"]:
        directory_for(j["directory"])
    if p["enabled"]:
        if not p["host"] or p["host"].startswith("/") or not HOST.match(p["host"]):
            raise Problem(
                "Enter the database host name or address (Unix sockets are not allowed)."
            )
        if not p["database"] or not p["user"]:
            raise Problem("Enter the database name and user.")
        if not TABLE.match(p["table"]):
            raise Problem("Table names use lowercase letters, digits and underscores.")
        if not secret.get("password"):
            raise Problem("Enter the database password.")


def merge(data: Settings, secret: dict) -> tuple[dict, dict]:
    """The submitted form applied over the stored secrets."""
    config = {
        "level": data.level,
        "journal": data.journal.model_dump(),
        "postgres": data.postgres.model_dump(
            exclude={"password", "ca_pem", "clear_ca"}
        ),
    }
    secret = dict(secret)
    if data.postgres.password and data.postgres.password.get_secret_value():
        secret["password"] = data.postgres.password.get_secret_value()
    if data.postgres.clear_ca:
        secret.pop("ca", None)
    if data.postgres.ca_pem and data.postgres.ca_pem.strip():
        if "BEGIN CERTIFICATE" not in data.postgres.ca_pem:
            raise Problem("The CA certificate must be in PEM format.")
        secret["ca"] = data.postgres.ca_pem.strip() + "\n"
    validate(config, secret)
    return config, secret


def public(c) -> dict:
    """Settings for the console: no password or certificate text."""
    from db import run

    config, secret, updated = read(c)
    config["postgres"]["has_password"] = bool(secret.get("password"))
    config["postgres"]["has_ca"] = bool(secret.get("ca"))
    status = {}
    for name, value, stamp in run(
        c, "SELECT name,config,updated FROM log_settings WHERE name LIKE 'status:%'"
    ):
        status[name[7:]] = dict(json.loads(value), at=stamp)
    return {
        "settings": config,
        "updated": updated,
        "roots": [str(r) for r in roots()],
        "default_directory": str(roots()[0] / "logs"),
        "status": status,
        "forward": _forward_target(),
    }


def _forward_target() -> str:
    from urllib.parse import urlsplit

    target = os.getenv("STRATUM_LOG_FORWARD", "").strip()
    if not target:
        return ""
    parts = urlsplit(target)
    return f"{parts.scheme}://{parts.hostname}:{parts.port or ''}".rstrip(":")


def save(user, data: Settings) -> dict:
    import db
    import events
    from db import now, run
    from tenancy import audit, require_admin

    require_admin(user, platform=True)
    with db.engine.begin() as c:
        _, stored, _ = read(c)
        try:
            config, secret = merge(data, stored)
        except Problem as exc:
            from fastapi import HTTPException

            raise HTTPException(422, str(exc)) from None
        run(c, "DELETE FROM log_settings WHERE name='destinations'")
        run(
            c,
            """INSERT INTO log_settings(name,config,secret,updated)
            VALUES('destinations',:cfg,:s,:t)""",
            cfg=json.dumps(config),
            s=db.vault().encrypt(json.dumps(secret).encode()).decode()
            if secret
            else None,
            t=now(),
        )
        audit(c, user, "Log destinations", describe(config))
    events.emit(
        "log.destination.changed",
        journal=config["journal"]["enabled"],
        postgres=config["postgres"]["enabled"],
        log_level=config["level"],
    )
    if manager is not None:
        manager.reload_now()
    with db.engine.connect() as c:
        return public(c)


def describe(config: dict) -> str:
    parts = []
    if config["journal"]["enabled"]:
        parts.append("journal " + str(directory_for(config["journal"]["directory"])))
    if config["postgres"]["enabled"]:
        p = config["postgres"]
        parts.append(f"postgres {p['host']}:{p['port']}/{p['database']}")
    return ", ".join(parts) or "none"


def test(user, data: Settings) -> dict:
    """Write one test event to each enabled destination without saving."""
    import db
    import events
    from tenancy import require_admin

    require_admin(user, platform=True)
    with db.engine.connect() as c:
        _, stored, _ = read(c)
    try:
        config, secret = merge(data, stored)
    except Problem as exc:
        return {"ok": False, "results": {"settings": str(exc)}}
    record = logging.LogRecord(
        "stratum.event", logging.INFO, __file__, 0, "Log destination test", (), None
    )
    record.event = "log.destination.test"
    record.fields = {"actor": user["name"]}
    entry = events.describe(record)
    results = {}
    if config["journal"]["enabled"]:
        writer = JournalWriter(config["journal"], "test")
        try:
            writer.write([entry])
            results["journal"] = "ok"
        except OSError as exc:
            results["journal"] = _reason(exc)
        finally:
            writer.close()
    if config["postgres"]["enabled"]:
        writer_pg = PostgresWriter(config["postgres"], secret)
        try:
            writer_pg.write([entry])
            results["postgres"] = "ok"
        except Exception as exc:  # noqa: BLE001 - reported to the administrator
            results["postgres"] = _reason(exc)
        finally:
            writer_pg.close()
    if not results:
        results["settings"] = "Turn on a destination to test it."
    events.emit(
        "log.destination.test",
        journal=results.get("journal"),
        postgres=results.get("postgres"),
    )
    return {"ok": all(v == "ok" for v in results.values()), "results": results}


def _reason(exc: BaseException) -> str:
    """A short, safe explanation (no password: libpq never echoes it)."""
    text = str(exc).strip().splitlines()[0] if str(exc).strip() else ""
    text = re.sub(r"password=\S+", "password=***", text)
    return (type(exc).__name__ + (": " + text if text else ""))[:300]


# ------------------------------------------------------------------ writers


class JournalWriter:
    def __init__(self, config: dict, service: str):
        self.directory = directory_for(config["directory"])
        self.limit = int(config["max_mb"]) * 1048576
        self.keep = int(config["keep"])
        self.path = (
            self.directory / f"stratum-{re.sub(r'[^a-z0-9-]', '', service)}.jsonl"
        )
        self.handle: TextIO | None = None

    def _open(self):
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o750)
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
        self.handle = os.fdopen(fd, "a", encoding="utf-8")

    def rotate(self):
        self.close()
        for n in range(self.keep - 1, 0, -1):
            older = self.path.with_name(f"{self.path.name}.{n}")
            if older.exists():
                older.replace(self.path.with_name(f"{self.path.name}.{n + 1}"))
        if self.path.exists():
            self.path.replace(self.path.with_name(f"{self.path.name}.1"))
        last = self.path.with_name(f"{self.path.name}.{self.keep + 1}")
        last.unlink(missing_ok=True)

    def write(self, batch: list[dict]):
        if self.handle is None:
            self._open()
        assert self.handle is not None
        for entry in batch:
            self.handle.write(
                json.dumps(entry, separators=(",", ":"), default=str) + "\n"
            )
        self.handle.flush()
        if self.path.stat().st_size >= self.limit:
            self.rotate()

    def close(self):
        if self.handle is not None:
            try:
                self.handle.close()
            finally:
                self.handle = None


class PostgresWriter:
    def __init__(self, config: dict, secret: dict, service: str = "test"):
        self.config = config
        self.secret = secret
        self.service = service
        self.engine: Engine | None = None
        self.ca_file: str | None = None
        self.ready = False

    def _engine(self):
        from sqlalchemy import create_engine, event
        from sqlalchemy.engine import URL

        p = self.config
        args = {
            "sslmode": p["sslmode"],
            "connect_timeout": 5,
            "application_name": f"stratum-{self.service}"[:63],
        }
        if self.secret.get("ca"):
            handle, self.ca_file = tempfile.mkstemp(
                prefix="stratum-log-ca-", suffix=".pem"
            )
            with os.fdopen(handle, "w") as out:
                out.write(self.secret["ca"])
            args["sslrootcert"] = self.ca_file
        elif p["sslmode"] != "require":
            args["sslrootcert"] = "system"
        engine = create_engine(
            URL.create(
                "postgresql+psycopg",
                username=p["user"],
                password=self.secret.get("password"),
                host=p["host"].strip("[]"),
                port=int(p["port"]),
                database=p["database"],
            ),
            connect_args=args,
            pool_size=1,
            max_overflow=0,
            pool_pre_ping=True,
            hide_parameters=True,
        )

        @event.listens_for(engine, "connect")
        def encrypted_only(dbapi_connection, _):
            cursor = dbapi_connection.cursor()
            try:
                cursor.execute(
                    "SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()"
                )
                row = cursor.fetchone()
            finally:
                cursor.close()
            if not row or not row[0]:
                raise Problem(
                    "The database connection is not encrypted. Turn on TLS on the server."
                )

        return engine

    def write(self, batch: list[dict]):
        from sqlalchemy import text

        if self.engine is None:
            self.engine = self._engine()
        table = self.config["table"]
        if not TABLE.match(table):
            raise Problem("Invalid table name")
        host = socket.gethostname()
        rows = [
            {
                "ts": entry["ts"],
                "event_id": entry["event_id"],
                "event": entry["event"],
                "level": entry["level"],
                "category": entry["category"],
                "service": entry["service"],
                "host": host,
                "message": entry["message"],
                "request_id": entry.get("request_id"),
                "actor": entry.get("actor"),
                "tenant": entry.get("tenant"),
                "fields": json.dumps(entry.get("fields") or {}),
                "error": entry.get("error"),
            }
            for entry in batch
        ]
        assert self.engine is not None
        with self.engine.begin() as c:
            if not self.ready:
                c.execute(
                    text(
                        f"""CREATE TABLE IF NOT EXISTS {table} (
                        id BIGSERIAL PRIMARY KEY, ts TIMESTAMPTZ NOT NULL, event_id INTEGER NOT NULL,
                        event TEXT NOT NULL, level TEXT NOT NULL, category TEXT NOT NULL,
                        service TEXT NOT NULL, host TEXT, message TEXT NOT NULL, request_id TEXT,
                        actor TEXT, tenant TEXT, fields JSONB, error TEXT)"""
                    )
                )
                c.execute(text(f"CREATE INDEX IF NOT EXISTS {table}_ts ON {table}(ts)"))
                c.execute(
                    text(
                        f"CREATE INDEX IF NOT EXISTS {table}_event ON {table}(event_id,ts)"
                    )
                )
                self.ready = True
            c.execute(
                text(
                    f"""INSERT INTO {table}(ts,event_id,event,level,category,service,host,message,
                    request_id,actor,tenant,fields,error) VALUES(CAST(:ts AS TIMESTAMPTZ),:event_id,
                    :event,:level,:category,:service,:host,:message,:request_id,:actor,:tenant,
                    CAST(:fields AS JSONB),:error)"""
                ),
                rows,
            )

    def close(self):
        if self.engine is not None:
            self.engine.dispose()
            self.engine = None
        if self.ca_file:
            Path(self.ca_file).unlink(missing_ok=True)
            self.ca_file = None


# ------------------------------------------------------------------ the handler


class Manager(logging.Handler):
    """One per service: queues records and writes them to the chosen destinations."""

    def __init__(self, service: str):
        super().__init__(logging.DEBUG)
        self.service = service
        self.queue: queue.Queue = queue.Queue(maxsize=10000)
        self.held: deque = deque(maxlen=HOLD)
        self.journal: JournalWriter | None = None
        self.postgres: PostgresWriter | None = None
        self.threshold = logging.INFO
        self.version = -1
        self.checked = 0.0
        self.failing: dict[str, str] = {}
        self.dropped = 0
        self.stopped = False
        self.wake = threading.Event()
        self.thread = threading.Thread(
            target=self._run, daemon=True, name="log-destinations"
        )
        self.thread.start()

    def emit(self, record):
        if record.levelno < self.threshold or record.name.startswith("sqlalchemy"):
            return
        if not (self.journal or self.postgres) and self.version >= 0:
            return
        import events

        try:
            self.queue.put_nowait(events.describe(record))
        except queue.Full:
            self.dropped += 1

    def reload_now(self):
        self.checked = 0.0
        self.wake.set()

    def _reload(self):
        import db

        self.checked = time.monotonic()
        try:
            with db.engine.connect() as c:
                config, secret, updated = read(c)
        except Exception:  # noqa: BLE001 - the table may not exist yet during startup
            return
        if updated == self.version:
            return
        self.version = updated
        self._close()
        self.threshold = {"debug": 10, "info": 20, "warning": 30, "error": 40}.get(
            config["level"], 20
        )
        self.failing.clear()
        if config["journal"]["enabled"]:
            try:
                self.journal = JournalWriter(config["journal"], self.service)
            except Problem as exc:
                self._failed("journal", exc)
        if config["postgres"]["enabled"] and secret.get("password"):
            self.postgres = PostgresWriter(config["postgres"], secret, self.service)
        self._status()

    def _close(self):
        for writer in (self.journal, self.postgres):
            if writer is not None:
                writer.close()
        self.journal = self.postgres = None
        self.held.clear()

    def _failed(self, name, exc):
        reason = _reason(exc)
        if name not in self.failing:
            self.failing[name] = reason
            import events

            events.emit(
                "log.destination.failed",
                f"Log destination {name} unavailable. Records are retried.",
                destination=name,
                error=reason,
            )
            self._status()

    def _recovered(self, name):
        if self.failing.pop(name, None) is not None:
            import events

            events.emit("log.destination.recovered", destination=name)
            self._status()

    def _status(self):
        import db
        from db import now, run

        state = {
            "journal": None
            if self.journal is None
            else self.failing.get("journal", "ok"),
            "postgres": None
            if self.postgres is None
            else self.failing.get("postgres", "ok"),
            "held": len(self.held),
            "dropped": self.dropped,
        }
        if "journal" in self.failing and self.journal is None:
            state["journal"] = self.failing["journal"]
        try:
            with db.engine.begin() as c:
                key = "status:" + self.service
                run(c, "DELETE FROM log_settings WHERE name=:n", n=key)
                run(
                    c,
                    "INSERT INTO log_settings(name,config,updated) VALUES(:n,:cfg,:t)",
                    n=key,
                    cfg=json.dumps(state),
                    t=now(),
                )
        except Exception:  # noqa: BLE001, S110 - status is informational
            pass

    def _run(self):
        delay = 1.0
        retry_at = 0.0
        while not self.stopped:
            if time.monotonic() - self.checked > RELOAD:
                self._reload()
            batch = []
            try:
                batch.append(self.queue.get(timeout=1))
                while len(batch) < 500:
                    batch.append(self.queue.get_nowait())
            except queue.Empty:
                pass
            if self.wake.is_set():
                self.wake.clear()
                self._reload()
            if batch and self.journal is not None:
                try:
                    self.journal.write(batch)
                    self._recovered("journal")
                except OSError as exc:
                    self.dropped += len(batch)
                    self.journal.close()
                    self._failed("journal", exc)
            if self.postgres is not None:
                self.held.extend(batch)
                if self.held and time.monotonic() >= retry_at:
                    pending = list(self.held)
                    try:
                        self.postgres.write(pending)
                        for _ in pending:
                            self.held.popleft()
                        delay = 1.0
                        self._recovered("postgres")
                    except Exception as exc:  # noqa: BLE001 - retried with backoff
                        self.postgres.close()
                        self.postgres.engine = None
                        self.postgres.ready = False
                        retry_at = time.monotonic() + delay
                        delay = min(60.0, delay * 2)
                        self._failed("postgres", exc)

    def flush(self, timeout=10.0):
        end = time.monotonic() + timeout
        while time.monotonic() < end and (not self.queue.empty() or self.held):
            time.sleep(0.05)
        time.sleep(0.1)

    def stop(self):
        self.stopped = True
        self.thread.join(5)
        self._close()


manager: Manager | None = None


def start(root: logging.Logger):
    global manager
    import events

    if manager is None:
        manager = Manager(events._service)
        manager.addFilter(events.Redactor())
        root.addHandler(manager)


def stop():
    global manager
    if manager is not None:
        logging.getLogger().removeHandler(manager)
        manager.stop()
        manager = None
