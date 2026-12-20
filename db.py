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
engine = create_engine(
    database_url,
    pool_pre_ping=True,
    # Error messages and logs never carry bound values (secrets, device data).
    hide_parameters=True,
)


def now() -> int:
    return int(time.time())


def run(c, q, **kw):
    return c.execute(text(q), kw)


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


if os.getenv("STRATUM_HA_TOKEN"):

    @event.listens_for(engine, "begin")
    def require_leader(connection):
        fence(connection, os.environ["STRATUM_HA_TOKEN"])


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


def init():
    if engine.dialect.name == "postgresql" and not os.getenv("STRATUM_KEY"):
        raise RuntimeError("PostgreSQL requires a shared STRATUM_KEY")
    if os.getenv("KUBERNETES_SERVICE_HOST") and engine.dialect.name != "postgresql":
        raise RuntimeError("Configure PostgreSQL before starting Stratum in Kubernetes")
    with engine.begin() as c:
        if engine.dialect.name == "postgresql":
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
            run(
                c,
                "DELETE FROM sessions WHERE owner IN (SELECT name FROM users WHERE sso_provider IS NOT NULL)",
            )
            run(
                c,
                "INSERT INTO audit(stamp,actor,action,subject) VALUES(:t,'local','update single sign-on','turned off from the host')",
                t=now(),
            )
        print("Single sign-on is off. Local accounts sign in with their passwords.")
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
