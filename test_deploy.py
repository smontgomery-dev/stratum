"""One-line install (install.sh, stratumctl) and moving to another database."""

import os
import shutil
import stat
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

import migrate_database

HERE = Path(__file__).parent


@pytest.fixture
def key(monkeypatch):
    value = Fernet.generate_key().decode()
    monkeypatch.setenv("STRATUM_KEY", value)
    monkeypatch.delenv("KUBERNETES_SERVICE_HOST", raising=False)
    return value


def populated(url, key):
    """A migrated database with an encrypted device, as a real install has."""
    import db

    original = db.engine
    db.engine = create_engine(url)
    try:
        db.init()
        with db.engine.begin() as c:
            db.run(
                c, "INSERT INTO users(name,digest,role) VALUES('admin','x.y','admin')"
            )
            db.run(c, "INSERT INTO sites(tenant,name) VALUES('default','HQ')")
            db.run(
                c,
                "INSERT INTO devices(id,tenant,collector,site,name,address,platform,secret)"
                " VALUES('d1','default','local','HQ','core-1','192.0.2.10','nxos',:s)",
                s=Fernet(key.encode()).encrypt(b"switch-password").decode(),
            )
            for stamp in range(2500):  # More than one copy batch.
                db.run(
                    c,
                    "INSERT INTO samples(device,stamp,payload) VALUES('d1',:t,'{}')",
                    t=stamp,
                )
            db.run(
                c,
                "INSERT INTO audit(stamp,actor,action,subject) VALUES(1,'local','set account','admin')",
            )
    finally:
        db.engine.dispose()
        db.engine = original


def rows(url, query):
    engine = create_engine(url)
    try:
        with engine.connect() as c:
            return c.execute(text(query)).all()
    finally:
        engine.dispose()


def test_copy_keeps_every_row_and_the_key_still_decrypts(tmp_path, key):
    source = f"sqlite:///{tmp_path}/source.db"
    target = f"sqlite:///{tmp_path}/target.db"
    populated(source, key)
    logged = []
    counts = migrate_database.copy(source, target, log=logged.append)
    assert counts["samples"] == 2500 and counts["devices"] == 1
    assert "migrations" not in counts
    assert rows(target, "SELECT name, role FROM users") == [("admin", "admin")]
    secret = rows(target, "SELECT secret FROM devices")[0][0]
    assert Fernet(key.encode()).decrypt(secret.encode()) == b"switch-password"
    # Seeded rows are replaced, not duplicated.
    assert rows(target, "SELECT COUNT(*) FROM organizations") == [(1,)]
    assert rows(source, "SELECT COUNT(*) FROM samples") == [(2500,)]
    assert not any("switch-password" in line or "192.0.2" in line for line in logged)


def test_copy_refuses_a_target_that_is_not_empty(tmp_path, key):
    source = f"sqlite:///{tmp_path}/source.db"
    target = f"sqlite:///{tmp_path}/target.db"
    populated(source, key)
    engine = create_engine(target)
    with engine.begin() as c:
        c.execute(text("CREATE TABLE unrelated(x INTEGER)"))
        c.execute(text("INSERT INTO unrelated VALUES(7)"))
    engine.dispose()
    with pytest.raises(migrate_database.Refused, match="empty"):
        migrate_database.copy(source, target)
    assert rows(target, "SELECT x FROM unrelated") == [(7,)]


def test_copy_refuses_an_out_of_date_source(tmp_path, key):
    source = f"sqlite:///{tmp_path}/source.db"
    target = f"sqlite:///{tmp_path}/target.db"
    populated(source, key)
    engine = create_engine(source)
    with engine.begin() as c:
        c.execute(text("DELETE FROM migrations WHERE version='012.sql'"))
    engine.dispose()
    with pytest.raises(migrate_database.Refused, match="migrations"):
        migrate_database.copy(source, target)


def test_failed_verification_leaves_the_target_empty(tmp_path, key, monkeypatch):
    source = f"sqlite:///{tmp_path}/source.db"
    target = f"sqlite:///{tmp_path}/target.db"
    populated(source, key)
    # A different key cannot decrypt the copied credentials.
    monkeypatch.setenv("STRATUM_KEY", Fernet.generate_key().decode())
    with pytest.raises(migrate_database.Refused, match="verification"):
        migrate_database.copy(source, target)
    engine = create_engine(target)
    from sqlalchemy import inspect

    assert inspect(engine).get_table_names() == []
    engine.dispose()


def test_cli_requires_postgres_target_and_hides_urls(tmp_path, key):
    env = {**os.environ, "DATABASE_URL": f"sqlite:///{tmp_path}/s.db"}
    env["TARGET_DATABASE_URL"] = f"sqlite:///{tmp_path}/t.db"
    done = subprocess.run(
        [sys.executable, "migrate_database.py"],
        cwd=HERE,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode != 0 and "PostgreSQL" in done.stderr
    env["TARGET_DATABASE_URL"] = "postgres://u:hunter2-secret@127.0.0.1:1/none"
    populated(env["DATABASE_URL"], key)
    done = subprocess.run(
        [sys.executable, "migrate_database.py"],
        cwd=HERE,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert done.returncode != 0
    assert "hunter2" not in done.stdout + done.stderr


@pytest.mark.skipif(
    os.getenv("STRATUM_TEST_POSTGRES") != "1", reason="PostgreSQL tests"
)
def test_sqlite_and_bundled_postgres_move_to_external_postgres(tmp_path, key):
    import pgserver

    server = pgserver.get_server(tmp_path / "pg", cleanup_mode="stop")
    try:
        base = server.get_uri().replace("postgresql://", "postgresql+psycopg://", 1)
        admin = create_engine(base, isolation_level="AUTOCOMMIT")
        with admin.connect() as c:
            for name in ("bundled", "external_a", "external_b"):
                c.execute(text(f"CREATE DATABASE {name}"))
        admin.dispose()

        def url(name):
            # pgserver can encode a Unix socket path in the host query parameter.
            return make_url(base).set(database=name).render_as_string(hide_password=False)

        sqlite = f"sqlite:///{tmp_path}/stratum.db"
        populated(sqlite, key)
        migrate_database.copy(sqlite, url("external_a"))
        assert rows(url("external_a"), "SELECT COUNT(*) FROM samples") == [(2500,)]

        populated(url("bundled"), key)
        migrate_database.copy(url("bundled"), url("external_b"))
        secret = rows(url("external_b"), "SELECT secret FROM devices")[0][0]
        assert Fernet(key.encode()).decrypt(secret.encode()) == b"switch-password"
    finally:
        server.cleanup()


# install.sh and stratumctl, with stub docker and git commands.

BASH = shutil.which("bash")


def stub(folder, name, body):
    path = folder / name
    path.write_text("#!/bin/sh\n" + textwrap.dedent(body), newline="\n")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


@pytest.fixture
def sandbox(tmp_path):
    if not BASH:
        pytest.skip("needs a POSIX shell")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "docker.log"
    stub(
        bin_dir,
        "docker",
        f"""\
        echo "$*" >> '{log.as_posix()}'
        case "$*" in
          "compose version --short") echo 2.29.1 ;;
          "compose exec -T api python -c"*) exit 1 ;;
        esac
        exit 0
    """,
    )
    # "git clone" makes a minimal checkout from this repository's files.
    stub(
        bin_dir,
        "git",
        f"""\
        [ "$1" = clone ] || exit 0
        for last; do :; done
        mkdir -p "$last/.git"
        cp '{(HERE / "compose.yaml").as_posix()}' '{(HERE / "stratumctl").as_posix()}' "$last/"
    """,
    )
    env = {
        "PATH": bin_dir.as_posix() + ":/usr/bin:/bin",
        "HOME": tmp_path.as_posix(),
    }
    return tmp_path, env, log


def run_install(sandbox, *args):
    tmp_path, env, _ = sandbox
    target = tmp_path / "stratum"
    done = subprocess.run(
        [
            BASH,
            (HERE / "install.sh").as_posix(),
            "--dir",
            target.as_posix(),
            "--no-admin",
            *args,
        ],
        env=env,
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
        check=False,
        timeout=60,
    )
    return done, target


def settings(target):
    lines = (target / ".env").read_text().splitlines()
    return dict(line.split("=", 1) for line in lines if not line.startswith("#"))


def test_install_writes_bundled_postgres_settings_once(sandbox):
    done, target = run_install(sandbox, "--networks", "10.20.0.0/16, 10.30.0.0/16")
    assert done.returncode == 0, done.stderr
    values = settings(target)
    assert values["COMPOSE_PROFILES"] == "postgres"
    assert values["MANAGEMENT_CIDRS"] == "10.20.0.0/16,10.30.0.0/16"
    assert values["STRATUM_DIR"] == target.as_posix()
    password = values["POSTGRES_PASSWORD"].strip("'")
    assert len(password) == 48
    assert (
        values["DATABASE_URL"]
        == f"'postgresql+psycopg://stratum:{password}@db:5432/stratum'"
    )
    Fernet(values["STRATUM_KEY"].strip("'").encode())  # A valid key.
    if os.name == "posix":
        assert stat.S_IMODE((target / ".env").stat().st_mode) == 0o600
    # No secret is printed.
    assert password not in done.stdout + done.stderr
    assert values["STRATUM_KEY"].strip("'") not in done.stdout + done.stderr
    log = sandbox[2].read_text()
    assert "compose up -d --build --wait" in log

    # A second run keeps the secrets.
    again, _ = run_install(sandbox, "--sqlite")
    assert again.returncode == 0, again.stderr
    assert settings(target) == values
    assert "move-database" in again.stdout


def test_install_with_sqlite_and_updater(sandbox):
    done, target = run_install(sandbox, "--sqlite", "--updater", "--networks", "")
    assert done.returncode == 0, done.stderr
    values = settings(target)
    assert values["COMPOSE_PROFILES"] == "updater"
    assert values["DATABASE_URL"] == "sqlite:////state/stratum.db"
    assert "POSTGRES_PASSWORD" not in values
    assert "Set MANAGEMENT_CIDRS" in done.stdout


def test_install_with_external_database_from_environment(sandbox):
    sandbox[1]["STRATUM_DATABASE_URL"] = (
        "postgres://app:s3cret%27x@db.example.net:5432/stratum?sslmode=require"
    )
    done, target = run_install(sandbox, "--networks", "10.0.0.0/8")
    assert done.returncode == 0, done.stderr
    values = settings(target)
    assert values["COMPOSE_PROFILES"] == ""
    assert (
        values["DATABASE_URL"]
        == "'postgresql+psycopg://app:s3cret%27x@db.example.net:5432/stratum?sslmode=require'"
    )
    assert "s3cret" not in done.stdout + done.stderr


def test_install_rejects_bad_input(sandbox):
    sandbox[1]["STRATUM_DATABASE_URL"] = "mysql://db/stratum"
    done, target = run_install(sandbox)
    assert done.returncode != 0 and "postgresql://" in done.stderr
    assert not (target / ".env").exists()
    del sandbox[1]["STRATUM_DATABASE_URL"]
    done, _ = run_install(sandbox, "--networks", "10.0.0.0/8; rm -rf /")
    assert done.returncode != 0


def test_old_compose_is_refused(sandbox):
    tmp_path = sandbox[0]
    stub(
        tmp_path / "bin",
        "docker",
        """\
        [ "$*" = "compose version --short" ] && echo v2.17.0
        exit 0
    """,
    )
    done, _ = run_install(sandbox)
    assert done.returncode != 0 and "too old" in done.stderr


def test_stratumctl_profiles_keep_other_settings(sandbox):
    done, target = run_install(sandbox, "--networks", "10.0.0.0/8")
    assert done.returncode == 0, done.stderr
    before = settings(target)
    env = sandbox[1]
    ctl = (target / "stratumctl").as_posix()
    subprocess.run(
        [BASH, ctl, "set-profile", "updater", "on"],
        env=env,
        check=True,
        capture_output=True,
    )
    assert settings(target)["COMPOSE_PROFILES"] == "postgres,updater"
    subprocess.run(
        [BASH, ctl, "set-profile", "updater", "off"],
        env=env,
        check=True,
        capture_output=True,
    )
    assert settings(target) == before


def test_a_profile_that_cannot_start_is_left_off(sandbox):
    # The core services start; then the updater build fails (for example, no
    # access to its package mirror). Stratum keeps running without it.
    stub(
        sandbox[0] / "bin",
        "docker",
        """\
        case "$*" in
          "compose version --short") echo 2.29.1 ;;
          "compose exec -T api python -c"*) exit 1 ;;
          "compose up"*) grep -q '^COMPOSE_PROFILES=.*updater' .env && exit 1 ;;
        esac
        exit 0
    """,
    )
    done, target = run_install(sandbox, "--networks", "10.0.0.0/8", "--updater")
    assert done.returncode == 0, done.stderr
    assert "without the updater" in done.stdout
    assert settings(target)["COMPOSE_PROFILES"] == "postgres"
    ctl = (target / "stratumctl").as_posix()
    again = subprocess.run(
        [BASH, ctl, "set-profile", "updater", "on"],
        env=sandbox[1],
        capture_output=True,
        text=True,
        check=False,
    )
    assert again.returncode != 0 and "stays off" in again.stderr
    assert settings(target)["COMPOSE_PROFILES"] == "postgres"


def tunnel_docker(sandbox, restarts):
    stub(
        sandbox[0] / "bin",
        "docker",
        f"""\
        case "$*" in
          "compose version --short") echo 2.29.1 ;;
          "compose exec -T api python -c"*) exit 1 ;;
          "compose ps -q cloudflared") echo cid ;;
          "inspect -f"*) echo "true {restarts}" ;;
          "logs cid") echo "INF Registered tunnel connection connIndex=0" ;;
        esac
        exit 0
    """,
    )


def test_tunnel_off_restores_direct_access(sandbox):
    done, target = run_install(
        sandbox, "--networks", "10.0.0.0/8", "--hub", "hub.example.net"
    )
    assert done.returncode == 0, done.stderr
    before = settings(target)
    tunnel_docker(sandbox, 0)
    env = {**sandbox[1], "CLOUDFLARE_TUNNEL_TOKEN": "eyJhIjoiZmFrZSJ9"}
    ctl = (target / "stratumctl").as_posix()
    on = subprocess.run(
        [BASH, ctl, "set-tunnel", "stratum.example.net"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert on.returncode == 0, on.stderr
    assert "published at https://stratum.example.net" in on.stdout
    values = settings(target)
    assert values["STRATUM_PUBLIC_URL"] == "https://stratum.example.net"
    assert values["CONNECTOR_BIND"] == "127.0.0.1"
    off = subprocess.run(
        [BASH, ctl, "tunnel", "off"],
        env=sandbox[1],
        capture_output=True,
        text=True,
        check=False,
    )
    assert off.returncode == 0, off.stderr
    values = settings(target)
    assert values["STRATUM_PUBLIC_URL"] == ""
    assert values["CONNECTOR_HOST"] == before["CONNECTOR_HOST"] == "hub.example.net"
    assert values["CONNECTOR_BIND"] == ""
    assert values["COMPOSE_PROFILES"] == before["COMPOSE_PROFILES"]


def test_tunnel_that_keeps_restarting_is_reported(sandbox):
    done, target = run_install(sandbox, "--networks", "10.0.0.0/8")
    assert done.returncode == 0, done.stderr
    tunnel_docker(sandbox, 3)
    env = {**sandbox[1], "CLOUDFLARE_TUNNEL_TOKEN": "eyJhIjoiZmFrZSJ9"}
    on = subprocess.run(
        [BASH, (target / "stratumctl").as_posix(), "set-tunnel", "stratum.example.net"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert on.returncode != 0
    assert "keeps stopping" in on.stderr
    assert "published" not in on.stdout


def test_install_turns_on_the_hub(sandbox):
    done, target = run_install(
        sandbox, "--networks", "10.0.0.0/8", "--hub", "hub.example.net"
    )
    assert done.returncode == 0, done.stderr
    values = settings(target)
    assert values["COMPOSE_PROFILES"] == "postgres,connectors"
    assert values["CONNECTOR_HOST"] == "hub.example.net"
    assert "Sites > Connectors" in done.stdout
    done, _ = run_install(sandbox, "--hub", "https://hub.example.net:443")
    assert done.returncode != 0 and "DNS name" in done.stderr


def test_stratumctl_set_hub(sandbox):
    done, target = run_install(sandbox, "--sqlite", "--networks", "10.0.0.0/8")
    assert done.returncode == 0, done.stderr
    assert settings(target)["COMPOSE_PROFILES"] == ""
    ctl = (target / "stratumctl").as_posix()
    done = subprocess.run(
        [BASH, ctl, "set-hub", "192.0.2.10"],
        env=sandbox[1],
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    values = settings(target)
    assert values["CONNECTOR_HOST"] == "192.0.2.10"
    assert values["COMPOSE_PROFILES"] == "connectors"
    bad = subprocess.run(
        [BASH, ctl, "set-hub", "a b"], env=sandbox[1], capture_output=True, check=False
    )
    assert bad.returncode != 0
    assert settings(target)["CONNECTOR_HOST"] == "192.0.2.10"


def test_missing_docker_needs_sudo_to_install(sandbox):
    (sandbox[0] / "bin" / "docker").unlink()
    done, target = run_install(sandbox, "--networks", "")
    if shutil.which("docker", path="/usr/bin:/bin"):
        pytest.skip("docker is installed system-wide")
    assert done.returncode != 0
    assert "sudo" in done.stderr or "Docker Desktop" in done.stderr
    assert not (target / ".env").exists()
