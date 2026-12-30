import getpass
import hashlib
import os
import secrets
import sqlite3
import time
from pathlib import Path

from cryptography.fernet import Fernet
from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import Engine


@event.listens_for(Engine, "connect")
def enable_foreign_keys(connection, _):
    if isinstance(connection, sqlite3.Connection):
        connection.execute("PRAGMA foreign_keys=ON")


root = Path(os.getenv("STATE", "state"))
root.mkdir(exist_ok=True)
database_url = os.getenv("DATABASE_URL", f"sqlite:///{root}/stratum.db")
if os.getenv("STRATUM_FLEET") == "1":
    from fleet_init import credentials

    os.environ["STRATUM_KEY"], database_url = credentials(root)


def tcp_args(url: str) -> dict:
    """Connection settings for a PostgreSQL server reached over TCP.

    Behind a firewall virtual IP (docs/database.md) a failed server often goes
    silent instead of closing connections. Keepalives and a TCP user timeout
    notice that within seconds instead of the operating system's two hours.
    ``target_session_attrs=read-write`` makes libpq refuse a server that is a
    read-only standby, so writes never land on a replica while the virtual IP
    still points at one. Values given in the URL win; Unix sockets and SQLite
    get none.
    """
    from sqlalchemy.engine import make_url

    parsed = make_url(url)
    if parsed.get_backend_name() != "postgresql":
        return {}
    host = parsed.host or parsed.query.get("host") or ""
    if not host or str(host).startswith("/"):
        return {}
    defaults = {
        "connect_timeout": 5,
        "keepalives": 1,
        "keepalives_idle": 10,
        "keepalives_interval": 5,
        "keepalives_count": 3,
        "tcp_user_timeout": 20000,
        "target_session_attrs": "read-write",
    }
    return {k: v for k, v in defaults.items() if k not in parsed.query}


# Errors after which no pooled connection can be trusted: the server went away,
# is shutting down or starting, or was demoted to a read-only standby.
FAILOVER_STATES = {"25006", "57P01", "57P02", "57P03", "53300"}


def failover_error(exc) -> bool:
    for item in (exc, getattr(exc, "orig", None)):
        state = str(getattr(item, "sqlstate", None) or "")
        if state in FAILOVER_STATES or state.startswith("08"):
            return True
    return bool(getattr(exc, "connection_invalidated", False))


def watch_failover(target):
    """Drop the whole pool when a connection hits a failover error.

    SQLAlchemy already treats a broken socket as a disconnect. A server that
    was demoted to a standby still answers, so its read-only errors are
    marked as disconnects too, and the next checkout connects again through
    the virtual IP to whichever server is primary now.
    """

    @event.listens_for(target, "handle_error")
    def failover(context):
        if failover_error(context.original_exception):
            context.is_disconnect = True
            context.invalidate_pool_on_disconnect = True


def make_engine(url: str, *, primary: bool = True):
    made = create_engine(
        url,
        pool_pre_ping=True,
        connect_args=tcp_args(url),
        # Error messages and logs never carry bound values (secrets, device data).
        hide_parameters=True,
    )
    watch_failover(made)
    if primary and os.getenv("STRATUM_HA_TOKEN"):

        @event.listens_for(made, "begin")
        def require_leader(connection):
            fence(connection, os.environ["STRATUM_HA_TOKEN"])

    return made


# The external primary chosen in Settings > Database (dbfailover.py), stored
# encrypted with the installation key. When present it wins over DATABASE_URL,
# which then becomes the onboard fallback.
CHOSEN = root / "database.json"
# primary, fallback or staging, written by the worker's failover watcher.
MODE = root / "database-mode.json"
# When the onboard fallback last received a copy of the configuration.
MIRRORED = root / "database-mirror.json"
LOCAL_HOSTS = {"db", "localhost", "127.0.0.1", "::1"}


def chosen_url() -> str | None:
    import json

    try:
        data = json.loads(CHOSEN.read_text())
    except (OSError, ValueError):
        return None
    try:
        return vault().decrypt(data["url"].encode()).decode()
    except Exception:  # noqa: BLE001 - no key yet, or a key mismatch: ignore the file
        return None


def remote(url: str) -> bool:
    """A PostgreSQL server reached over the network, not the bundled one."""
    from sqlalchemy.engine import make_url

    parsed = make_url(url)
    host = str(parsed.host or parsed.query.get("host") or "")
    return (
        parsed.get_backend_name() == "postgresql"
        and bool(host)
        and not host.startswith("/")
        and host not in LOCAL_HOSTS
    )


def fallback_url_for(primary_url: str) -> str | None:
    """The onboard fallback for an external primary given by DATABASE_URL.

    STRATUM_FALLBACK=off turns it off, =on forces it. By default it is on for a
    PostgreSQL server reached over the network and off for the bundled server,
    and in a cluster it is off unless this node is the one chosen to take over.
    """
    from sqlalchemy.engine import make_url

    setting = os.getenv("STRATUM_FALLBACK", "auto").strip().lower()
    if setting == "off":
        return None
    parsed = make_url(primary_url)
    if parsed.get_backend_name() != "postgresql":
        return None
    if setting != "on" and (
        not remote(primary_url)
        or os.getenv("STRATUM_HA_NODE")
        or os.getenv("STRATUM_FLEET") == "1"
    ):
        return None
    return os.getenv("STRATUM_FALLBACK_URL") or f"sqlite:///{root}/fallback.db"


class Router:
    """``db.engine``: the external primary, or the onboard fallback while the
    primary is unreachable (dbfailover.py decides; this only follows MODE).

    Every ``engine.connect()`` and ``engine.begin()`` goes to the database in use
    now, so all code keeps using one engine. Settings files are checked at most
    every two seconds.
    """

    REFRESH = 2.0

    def __init__(self, base_url: str):
        import threading

        self.base_url = base_url
        self.primary = None
        self.fallback = None
        self.primary_url = ""
        self.fallback_url: str | None = None
        self.mode = "primary"
        self.mode_since = 0
        self._checked = 0.0
        self._stamps = None
        self._lock = threading.Lock()
        self._refresh(force=True)

    def _stamp(self, path):
        try:
            return path.stat().st_mtime_ns
        except OSError:
            return None

    def _refresh(self, force=False):
        import json

        moment = time.monotonic()
        if not force and moment - self._checked < self.REFRESH:
            return
        with self._lock:
            self._checked = moment
            stamps = (self._stamp(CHOSEN), self._stamp(MODE))
            if not force and stamps == self._stamps and self.primary is not None:
                return
            chosen = chosen_url() if stamps[0] else None
            if chosen:
                primary_url, fallback_url = chosen, self.base_url
                if remote(self.base_url):
                    # Installed on one external server and moved to another: the
                    # fallback is still the onboard copy, not the old server.
                    fallback_url = fallback_url_for(chosen)
            else:
                primary_url = self.base_url
                fallback_url = fallback_url_for(self.base_url)
            if primary_url != self.primary_url or self.primary is None:
                old = self.primary
                self.primary = make_engine(primary_url)
                self.primary_url = primary_url
                if old is not None and old is not self.fallback:
                    old.dispose()
            if fallback_url != self.fallback_url:
                old = self.fallback
                self.fallback = (
                    None
                    if not fallback_url
                    else self.primary
                    if fallback_url == primary_url
                    else make_engine(fallback_url, primary=False)
                )
                self.fallback_url = fallback_url
                if old is not None and old is not self.primary:
                    old.dispose()
            mode, since = "primary", 0
            if stamps[1]:
                try:
                    data = json.loads(MODE.read_text())
                    mode, since = data.get("mode", "primary"), int(data.get("since", 0))
                except (OSError, ValueError):
                    pass
            self.mode, self.mode_since = mode, since
            self._stamps = stamps

    @property
    def active(self):
        self._refresh()
        if self.mode == "fallback" and self.fallback is not None:
            return self.fallback
        return self.primary

    def connect(self):
        return self.active.connect()

    def begin(self):
        return self.active.begin()

    def dispose(self):
        for item in {id(e): e for e in (self.primary, self.fallback) if e}.values():
            item.dispose()

    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)
        return getattr(self.active, name)


engine = Router(database_url)


def now() -> int:
    return int(time.time())


def run(c, q, **kw):
    return c.execute(text(q), kw)


def like(term: str) -> str:
    """A LIKE pattern for a term anywhere in a value, with its % and _ taken as typed.
    The query needs ESCAPE '\\'."""
    for sign in ("\\", "%", "_"):
        term = term.replace(sign, "\\" + sign)
    return "%" + term.lower() + "%"


def fence(connection, token):
    # Lock the epoch for this transaction only. Renewals update the separate
    # lease row, while a takeover must wait for existing transactions to drain.
    if not run(
        connection,
        """SELECT e.id FROM ha_epoch e JOIN ha_lease l ON e.id=l.id
            WHERE e.id=1 AND e.holder=:k AND l.holder=:k
            AND l.expires>EXTRACT(EPOCH FROM clock_timestamp()) FOR SHARE OF e""",
        k=token,
    ).first():
        raise RuntimeError("HA leadership expired")


def installation_key():
    key = os.getenv("STRATUM_KEY") or (root / "key").read_text().strip()
    return key.encode()


def vault():
    return Fernet(installation_key())


def digest(password, salt=None):
    salt = salt or secrets.token_hex(16)
    return (
        salt
        + "."
        + hashlib.scrypt(
            password.encode(), salt=salt.encode(), n=32768, r=8, p=3, maxmem=67108864
        ).hex()
    )


def init(target=None):
    """Run the migrations and make sure the key exists.

    With an onboard fallback, the fallback's schema is kept current too, and a
    primary that cannot be reached at startup is replaced by the fallback when
    it holds a copy of the configuration (dbfailover.py takes it from there).
    """
    if target is not None:
        return _init(target)
    if not isinstance(engine, Router):
        return _init(engine)
    engine._refresh(force=True)
    if engine.fallback is not None and engine.fallback is not engine.primary:
        try:
            _init(engine.fallback)
        except Exception:  # noqa: BLE001 - the primary may still work
            import logging

            logging.getLogger("stratum.database").warning(
                "The onboard fallback database could not be prepared"
            )
    try:
        _init(engine.primary)
    except Exception as exc:
        if (
            engine.fallback is None
            or not failover_error(exc)
            and "connection" not in str(exc).lower()
            or not MIRRORED.exists()
        ):
            raise
        import json

        MODE.write_text(
            json.dumps({"mode": "fallback", "since": now(), "reason": "startup"})
        )
        engine._refresh(force=True)
        import logging

        logging.getLogger("stratum.database").error(
            "The external database is unreachable. Starting on the onboard fallback.",
            extra={"event": "database.fallback", "fields": {"reason": "startup"}},
        )


def _init(target):
    if (
        target.dialect.name == "postgresql"
        and not os.getenv("STRATUM_KEY")
        and not (root / "key").exists()
    ):
        raise RuntimeError("PostgreSQL requires a shared STRATUM_KEY")
    if os.getenv("KUBERNETES_SERVICE_HOST") and target.dialect.name != "postgresql":
        raise RuntimeError("Configure PostgreSQL before starting Stratum in Kubernetes")
    with target.begin() as c:
        if target.dialect.name == "postgresql":
            run(c, "SELECT pg_advisory_xact_lock(712341)")
        else:
            run(c, "BEGIN IMMEDIATE")
        run(c, "CREATE TABLE IF NOT EXISTS migrations(version TEXT PRIMARY KEY)")
        for f in sorted(Path(__file__).parent.glob("[0-9][0-9][0-9].sql")):
            if run(
                c, "SELECT version FROM migrations WHERE version=:v", v=f.name
            ).first():
                continue
            for sql in f.read_text().split(";"):
                if sql.strip():
                    run(c, sql)
            run(c, "INSERT INTO migrations VALUES(:v)", v=f.name)
        # Stratum Relays from before 166.sql get their serial number here, once.
        import connector_serial

        connector_serial.fill(c, run)
        if (
            not os.getenv("STRATUM_HA_NODE")
            and run(c, "SELECT 1 FROM ha_epoch WHERE identity_data IS NOT NULL").first()
        ):
            raise RuntimeError("This database belongs to an HA deployment")
        if not os.getenv("STRATUM_KEY") and not (root / "key").exists():
            if run(c, "SELECT id FROM devices LIMIT 1").first():
                raise RuntimeError("Restore encryption key")
            # Created owner-only, never briefly readable under the default umask.
            fd = os.open(root / "key", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, "w") as out:
                out.write(Fernet.generate_key().decode())
            (root / "key").chmod(0o600)
        if not run(c, "SELECT id FROM installation").first():
            import uuid

            run(
                c,
                "INSERT INTO installation(id,created) VALUES(:i,:t)",
                i=str(uuid.uuid4()),
                t=now(),
            )
        vault()


if __name__ == "__main__":
    import sys

    init()
    if sys.argv[1:2] and (
        sys.argv[1].startswith("--access-")
        or sys.argv[1] in ("--disable-account", "--enable-account")
    ):
        # Cloudflare Access from the server console (cf_access.USAGE), including
        # the way out of enforced mode: --access-mode off.
        import cf_access

        raise SystemExit(cf_access.cli(sys.argv[1:]))
    if sys.argv[1:] == ["--sso-off"]:
        # Break glass: turn single sign-on off from the host and allow every
        # local account to sign in with its password again.
        import json

        with engine.begin() as c:
            row = run(c, "SELECT config FROM sso_settings WHERE name='sso'").scalar()
            if row:
                config = json.loads(row)
                for item in config.get("connections", []):
                    item["enabled"] = False
                for provider in ("duo", "entra"):  # settings saved before connections
                    if provider in config:
                        config[provider]["enabled"] = False
                config["local"] = "everyone"
                run(
                    c,
                    "UPDATE sso_settings SET config=:cfg,updated=:t,actor='local' WHERE name='sso'",
                    cfg=json.dumps(config),
                    t=now(),
                )
            for table in ("sessions", "push_phones"):
                run(
                    c,
                    f"DELETE FROM {table} WHERE owner IN (SELECT name FROM users WHERE sso_provider IS NOT NULL)",
                )
            run(
                c,
                "INSERT INTO audit(stamp,actor,action,subject) VALUES(:t,'local','update single sign-on','turned off from the host')",
                t=now(),
            )
        print("Single sign-on is off. Local accounts sign in with their passwords.")
    elif len(sys.argv) == 3 and sys.argv[1] == "--approvals-off":
        # Break glass: nobody is left to approve (approvals.py).
        import approvals

        approvals.turn_off_from_host(sys.argv[2])
        print("Change approvals are off for this organization.")
    elif len(sys.argv) == 3 and sys.argv[1] == "--reset-mfa":
        with engine.begin() as c:
            if not run(
                c,
                """UPDATE users SET mfa_secret=NULL,mfa_pending=NULL,mfa_step=NULL,
                mfa_recovery=NULL WHERE name=:n""",
                n=sys.argv[2],
            ).rowcount:
                raise SystemExit("Unknown account")
            run(c, "DELETE FROM sessions WHERE owner=:n", n=sys.argv[2])
            run(c, "DELETE FROM push_phones WHERE owner=:n", n=sys.argv[2])
            run(c, "DELETE FROM passkeys WHERE owner=:n", n=sys.argv[2])
            run(
                c,
                "INSERT INTO audit(stamp,actor,action,subject) VALUES(:t,'local','reset two-step sign-in',:n)",
                t=now(),
                n=sys.argv[2],
            )
        print(
            "Two-step sign-in is off. The account sets it up again at its next sign-in."
        )
    elif len(sys.argv) == 3:
        name, role = sys.argv[1:]
        password = getpass.getpass("New password (14+ characters): ")
        if len(password) < 14 or role not in ("admin", "viewer"):
            raise SystemExit("Invalid password or role")
        import security

        if problem := security.password_problem(password, name):
            raise SystemExit(problem)
        with engine.begin() as c:
            run(
                c,
                """INSERT INTO users(name,digest,role,admin_source) VALUES(:n,:d,:r,:s)
                ON CONFLICT(name) DO UPDATE SET digest=excluded.digest,role=excluded.role,
                admin_source=excluded.admin_source,disabled=NULL""",
                n=name,
                d=digest(password),
                r=role,
                s="direct" if role == "admin" else None,
            )
            run(c, "DELETE FROM sessions WHERE owner=:n", n=name)
            run(c, "DELETE FROM push_phones WHERE owner=:n", n=name)
            run(c, "DELETE FROM passkeys WHERE owner=:n", n=name)
            run(c, "DELETE FROM site_access WHERE username=:n", n=name)
            run(c, "DELETE FROM tag_access WHERE username=:n", n=name)
            run(c, "DELETE FROM memberships WHERE username=:n", n=name)
            if role == "viewer":
                run(
                    c,
                    "INSERT INTO memberships(username, tenant, role) VALUES(:n,'default','viewer')",
                    n=name,
                )
            run(
                c,
                "INSERT INTO audit(stamp,actor,action,subject) VALUES(:t,'local','set account',:n)",
                t=now(),
                n=name,
            )
