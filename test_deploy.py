"""One-line install (install.sh, stratumctl) and moving to another database."""

import functools
import os
import re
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
            return (
                make_url(base).set(database=name).render_as_string(hide_password=False)
            )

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
          "compose version --short") echo "${{FAKE_COMPOSE:-2.29.1}}" ;;
          *site_install.enabled*) exit 0 ;;
          "compose exec -T api python -c"*) exit 1 ;;
          "volume inspect "*) [ -n "${{FAKE_VOLUMES:-}}" ] && exit 0; exit 1 ;;
          *"system_backup.py probe"*) echo '{{"engine": "postgresql", "ok": true, "version": 170002}}' ;;
        esac
        exit 0
    """,
    )
    # Never install packages or plugins on the test host, even in a root container.
    stub(bin_dir, "id", 'if [ "$1" = -u ]; then echo 1000; else echo tester; fi\n')
    # Host checks in ./stratumctl doctor see a quiet, synchronized host.
    stub(bin_dir, "ss", "exit 0\n")
    stub(bin_dir, "timedatectl", "echo yes\n")
    if os.name == "nt":  # Windows has no file modes; .env would look public.
        stub(
            bin_dir,
            "stat",
            '[ "$2" = %a ] && echo 600 && exit; exec /usr/bin/stat "$@"\n',
        )
    # "git clone" makes a minimal checkout from this repository's files.
    stub(
        bin_dir,
        "git",
        f"""\
        [ "$1" = clone ] || exit 0
        for last; do :; done
        mkdir -p "$last/.git"
        cp '{(HERE / "compose.yaml").as_posix()}' '{(HERE / "compose.lab.yaml").as_posix()}' '{(HERE / "stratumctl").as_posix()}' '{(HERE / "database_prompt.sh").as_posix()}' "$last/"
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


@pytest.mark.skipif(sys.platform != "linux", reason="Linux HA installer")
def test_install_witness_preserves_existing_bundle(sandbox):
    root, env, log = sandbox
    env["FAKE_COMPOSE"] = "2.40.3"
    stub(root / "bin", "ip", 'echo "1: ens0 inet 192.0.2.3/24"\n')
    bundle = root / "c"
    bundle.mkdir()
    (bundle / "cluster-ca.pem").write_text("fixture")
    config = "COMPOSE_FILE=compose.witness.yaml\nHA_BIND=192.0.2.3\n"
    source = bundle / ".env"
    source.write_text(config.replace(".3", ".4"))
    args = ("--ha-bundle", str(bundle))
    rejected, target = run_install(sandbox, *args)
    assert rejected.returncode and not (target / ".env").exists()
    source.write_text(config)
    for _ in range(2):
        result, _ = run_install(sandbox, *args)
        assert result.returncode == 0, result.stderr
    source.write_text(config + "CHANGED=1\n")
    conflict, _ = run_install(sandbox, *args)
    assert conflict.returncode and "differs" in conflict.stderr
    assert (target / ".env").read_text() == config
    assert log.read_text().count("compose up -d --build --wait") == 2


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


def test_lab_installs_once_without_exposing_services(sandbox):
    result, target = run_install(sandbox, "--lab", "--networks", "192.0.2.0/24")
    assert result.returncode == 0, result.stderr
    values = settings(target)
    assert values["COMPOSE_PROFILES"] == "postgres"
    assert values["COMPOSE_FILE"] == "compose.yaml:compose.lab.yaml"
    assert values["COMPOSE_PARALLEL_LIMIT"] == "1"
    assert values["STRATUM_POLL_CONCURRENCY"] == "2"
    assert values["CONNECTOR_HOST"] == ""
    assert values["MANAGEMENT_CIDRS"] == "192.0.2.0/24"
    assert (
        "Lab service limits" in result.stdout
        or "RAM for the lab" in result.stdout
        or "Cannot read the memory size" in result.stdout
    )
    saved = (target / ".env").read_bytes()
    again, _ = run_install(sandbox)
    assert again.returncode == 0 and "Lab preset" in again.stdout
    assert (target / ".env").read_bytes() == saved


def test_lab_does_not_convert_existing_installation(sandbox):
    result, target = run_install(sandbox, "--sqlite")
    assert result.returncode == 0
    saved = (target / ".env").read_bytes()
    result, _ = run_install(sandbox, "--lab")
    assert result.returncode != 0 and "fresh installation" in result.stderr
    assert (target / ".env").read_bytes() == saved


@pytest.mark.parametrize(
    "args",
    [
        ("--sqlite",),
        ("--hub", "test.invalid"),
        ("--tunnel", "test.invalid"),
        ("--updater",),
        ("--dependencies-only",),
    ],
)
def test_lab_rejects_conflicting_options(sandbox, args):
    result, target = run_install(sandbox, "--lab", *args)
    assert result.returncode != 0 and "--lab" in result.stderr
    assert not (target / ".env").exists()


def test_install_refuses_volumes_from_an_earlier_installation(sandbox):
    tmp_path, env, _ = sandbox
    done = subprocess.run(
        [
            BASH,
            (HERE / "install.sh").as_posix(),
            "--dir",
            (tmp_path / "stratum").as_posix(),
            "--no-admin",
            "--networks",
            "10.0.0.0/8",
        ],
        env={**env, "FAKE_VOLUMES": "1"},
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
        check=False,
        timeout=120,
    )
    assert done.returncode != 0 and "earlier Stratum installation" in done.stdout
    assert "docker volume rm stratum_data stratum_pgdata" in done.stdout
    assert not (tmp_path / "stratum" / ".env").exists()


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


def answer_install(sandbox, answers, *args, checks="exit 0"):
    """install.sh with the terminal replaced by a list of answers. It stops at
    the prerequisite check, after every question and the database test."""
    tmp_path, env, _ = sandbox
    for name in ("install.sh", "database_prompt.sh"):
        script = (HERE / name).read_text(encoding="utf-8")
        script = script.replace("(exec </dev/tty) 2>/dev/null", "true")
        script = script.replace("</dev/tty", "<&3").replace(">/dev/tty", ">&2")
        (tmp_path / name).write_text(script, encoding="utf-8", newline="\n")
    script = tmp_path / "install.sh"
    script.write_text(
        script.read_text(encoding="utf-8").replace("./stratumctl doctor", "exit 0"),
        encoding="utf-8",
        newline="\n",
    )
    git = tmp_path / "bin" / "git"
    git.write_text(
        git.read_text().replace(
            (HERE / "database_prompt.sh").as_posix(),
            (tmp_path / "database_prompt.sh").as_posix(),
        ),
        newline="\n",
    )
    docker = tmp_path / "bin" / "docker"
    body = docker.read_text().replace(
        'case "$*" in',
        f"""case "$*" in
          *"dbfailover.py check"*) {checks} ;;
          *"dbfailover.py ca"*) cat >/dev/null; echo /state/database-ca-1.pem ;;""",
        1,
    )
    docker.write_text(body, newline="\n")
    (tmp_path / "answers").write_text("\n".join(answers) + "\n", newline="\n")
    target = tmp_path / "stratum"
    done = subprocess.run(
        [
            BASH,
            "-c",
            'exec 3<"$1"; shift; exec sh "$@"',
            "sh",
            (tmp_path / "answers").as_posix(),
            script.as_posix(),
            "--dir",
            target.as_posix(),
            "--networks",
            "",
            "--no-tunnel",
            "--no-hub",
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


def test_first_install_keeps_the_data_here_on_enter(sandbox):
    done, target = answer_install(sandbox, [""])
    assert done.returncode == 0, done.stderr
    assert "Where should Stratum keep its data?" in done.stdout
    values = settings(target)
    assert values["COMPOSE_PROFILES"] == "postgres"
    assert "@db:5432/" in values["DATABASE_URL"]
    assert "dbfailover.py check" not in sandbox[2].read_text()


def test_first_install_on_an_external_server(sandbox):
    ca = sandbox[0] / "ca.pem"
    ca.write_text("-----BEGIN CERTIFICATE-----\n")
    answers = [
        "2",
        "localhost",
        "db.example.net",
        "",
        "",
        "app",
        "p'@s $x%",
        ca.as_posix(),
    ]
    done, target = answer_install(sandbox, answers)
    assert done.returncode == 0, done.stderr
    values = settings(target)
    assert values["COMPOSE_PROFILES"] == "" and "POSTGRES_PASSWORD" not in values
    url = make_url(values["DATABASE_URL"].strip("'"))
    assert (url.host, url.port, url.database) == ("db.example.net", 5432, "stratum")
    assert (url.username, url.password) == ("app", "p'@s $x%")
    assert dict(url.query) == {
        "sslmode": "verify-full",
        "sslrootcert": "/state/database-ca-1.pem",
    }
    log = sandbox[2].read_text()
    assert log.index("compose build api") < log.index("dbfailover.py check")
    assert "p'@s" not in done.stdout + done.stderr + log


def test_first_install_retries_and_can_fall_back_to_local(sandbox):
    flag = (sandbox[0] / "tried").as_posix()
    # Fails once, then passes with the corrected server.
    checks = f"[ -e '{flag}' ] && exit 0; touch '{flag}'; exit 1"
    entry = ["", "", "", "pw", ""]
    done, target = answer_install(
        sandbox,
        ["2", "wrong.example", *entry, "2", "right.example", *entry],
        checks=checks,
    )
    assert done.returncode == 0, done.stderr
    assert "@right.example:" in settings(target)["DATABASE_URL"]

    shutil.rmtree(target)
    done, target = answer_install(
        sandbox, ["2", "down.example", *entry, "3"], checks="exit 1"
    )
    assert done.returncode == 0, done.stderr
    values = settings(target)
    assert values["COMPOSE_PROFILES"] == "postgres"
    assert values["POSTGRES_PASSWORD"].strip("'") in values["DATABASE_URL"]
    assert "@db:5432/" in values["DATABASE_URL"]


def test_move_database_runs_the_live_move(tmp_path):
    if not BASH:
        pytest.skip("needs a POSIX shell")
    tools = tmp_path / "bin"
    tools.mkdir()
    log = (tmp_path / "docker.log").as_posix()
    stub(
        tools,
        "docker",
        f"""\
        echo "$*" >> '{log}'
        case "$*" in *"dbfailover.py move"*) echo "url=$TARGET_DATABASE_URL" >> '{log}.env'; exit "${{MOVE:-0}}" ;; esac
    """,
    )
    for name in ("stratumctl", "database_prompt.sh"):
        shutil.copy(HERE / name, tmp_path / name)
    before = "COMPOSE_PROFILES=postgres\nDATABASE_URL='postgresql+psycopg://stratum:x@db:5432/stratum'\n"
    (tmp_path / ".env").write_text(before, newline="\n")
    env = {
        "PATH": tools.as_posix() + ":/usr/bin:/bin",
        "STRATUM_TARGET_DATABASE_URL": "postgres://app:s3cret@db.example.net/stratum",
    }

    def move(**extra):
        return subprocess.run(
            [BASH, "stratumctl", "move-database"],
            cwd=tmp_path,
            env=env | extra,
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            check=False,
            timeout=60,
        )

    done = move()
    assert done.returncode == 0, done.stderr
    assert "stays as a fallback" in done.stdout
    commands = Path(log).read_text()
    assert "s3cret" not in commands + done.stdout + done.stderr
    # Nothing stops, and the bundled database stays the fallback.
    assert " stop" not in commands and (tmp_path / ".env").read_text() == before
    assert "postgresql+psycopg://app:s3cret@" in Path(log + ".env").read_text()
    failed = move(MOVE="1")
    assert failed.returncode != 0 and "did not finish" in failed.stderr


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
    assert "2.17.0" in done.stderr and "2.20.2" in done.stderr


@pytest.mark.skipif(sys.platform != "linux", reason="Linux HA installer")
def test_ha_needs_recent_compose_before_installing(sandbox):
    root, env, _ = sandbox
    stub(root / "bin", "ip", "exit 0\n")
    done, target = run_install(sandbox, "--dependencies-only")
    assert done.returncode != 0 and "2.40.0" in done.stderr
    env["FAKE_COMPOSE"] = "v5.8.1"
    done, target = run_install(sandbox, "--dependencies-only")
    assert done.returncode == 0 and not target.exists()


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
          "volume inspect "*) exit 1 ;;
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


def test_install_with_a_connector_hostname(sandbox):
    """Dashboard and site connectors on their own hostnames and ports."""
    first, _ = run_install(sandbox, "--networks", "10.0.0.0/8", "--no-hub")
    assert first.returncode == 0, first.stderr
    tunnel_docker(sandbox, 0)
    sandbox[1]["CLOUDFLARE_TUNNEL_TOKEN"] = "eyJhIjoiZmFrZSJ9"
    done, target = run_install(
        sandbox,
        *("--tunnel", "app.example.net"),
        *("--connector-host", "connect.example.net"),
    )
    assert done.returncode == 0, done.stderr
    values = settings(target)
    assert values["STRATUM_PUBLIC_URL"] == "https://app.example.net"
    assert values["CONNECTOR_HOST"] == "connect.example.net"
    assert values["CONNECTOR_DEDICATED"] == values["CONNECTOR_TUNNEL"] == "1"
    assert values["CONNECTOR_ALIASES"] == ""
    assert "http://api:8001" in done.stdout
    assert "They connect to https://connect.example.net." in done.stdout
    off = subprocess.run(
        [BASH, (target / "stratumctl").as_posix(), "tunnel", "off"],
        env=sandbox[1],
        capture_output=True,
        text=True,
        check=False,
    )
    assert off.returncode == 0, off.stderr
    assert settings(target)["CONNECTOR_DEDICATED"] == "0"


def test_tunnel_with_own_cloudflared(sandbox):
    """Sam's case: a cloudflared outside Compose already publishes the console."""
    done, target = run_install(
        sandbox, "--networks", "10.0.0.0/8", "--hub", "hub.example.net"
    )
    assert done.returncode == 0, done.stderr
    before = settings(target)
    stub(sandbox[0] / "bin", "curl", "printf 403\n")
    ctl = (target / "stratumctl").as_posix()
    run = functools.partial(
        subprocess.run, env=sandbox[1], capture_output=True, text=True, check=False
    )
    on = run(
        [BASH, ctl, "set-tunnel", "https://Stratum.Example.NET", "--own-cloudflared"]
    )
    assert on.returncode == 0, on.stderr
    assert (
        "Windows app (0.5.0 or later) now connect through stratum.example.net"
        in on.stdout
    )
    assert "https://stratum.example.net" in on.stdout
    values = settings(target)
    assert values["CONNECTOR_TUNNEL"] == "1"
    assert values["CONNECTOR_HOST"] == "stratum.example.net"
    assert values["CONNECTOR_BIND"] == "127.0.0.1"
    # No token asked for and no second cloudflared started.
    assert "CLOUDFLARE_TUNNEL_TOKEN" not in values
    assert values["COMPOSE_PROFILES"] == before["COMPOSE_PROFILES"]
    # A Cloudflare error page is reported with what to check.
    stub(sandbox[0] / "bin", "curl", "printf 530\n")
    again = run([BASH, ctl, "set-tunnel", "stratum.example.net", "--own-cloudflared"])
    assert again.returncode == 0 and "answered 530" in again.stdout
    assert "/stratum/" in again.stdout
    bad = run([BASH, ctl, "set-tunnel", "stratum.example.net", "--own"])
    assert bad.returncode != 0 and "--own-cloudflared" in bad.stderr
    off = run([BASH, ctl, "tunnel", "off"])
    assert off.returncode == 0, off.stderr
    values = settings(target)
    assert values["CONNECTOR_HOST"] == "hub.example.net"
    assert values["CONNECTOR_TUNNEL"] == "0"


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
    assert "Sites > Stratum Sensors" in done.stdout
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
    # A public name with the LAN address as a second name for the same hub.
    done = subprocess.run(
        [BASH, ctl, "set-hub", "hub.example.net", "192.0.2.10"],
        env=sandbox[1],
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    values = settings(target)
    assert values["CONNECTOR_HOST"] == "hub.example.net"
    assert values["CONNECTOR_ALIASES"] == "192.0.2.10"
    assert "(also 192.0.2.10)" in done.stdout
    subprocess.run([BASH, ctl, "set-hub", "192.0.2.10"], env=sandbox[1], check=True)
    assert settings(target)["CONNECTOR_ALIASES"] == ""
    bad = subprocess.run(
        [BASH, ctl, "set-hub", "a b"], env=sandbox[1], capture_output=True, check=False
    )
    assert bad.returncode != 0
    assert settings(target)["CONNECTOR_HOST"] == "192.0.2.10"


def test_set_hub_refuses_a_busy_port_and_reverts_a_failed_start(sandbox):
    done, target = run_install(sandbox, "--sqlite", "--networks", "10.0.0.0/8")
    assert done.returncode == 0, done.stderr
    ctl = (target / "stratumctl").as_posix()
    bin_dir = sandbox[0] / "bin"
    # Another program listens on 443: nothing changes.
    stub(bin_dir, "ss", "echo 'LISTEN 0 511 0.0.0.0:443 0.0.0.0:*'\n")
    busy = subprocess.run(
        [BASH, ctl, "set-hub", "192.0.2.10"],
        env=sandbox[1],
        capture_output=True,
        text=True,
        check=False,
    )
    assert busy.returncode != 0 and "TCP 443 is used by another program" in busy.stderr
    assert settings(target)["CONNECTOR_HOST"] == ""
    # The hub cannot start: CONNECTOR_HOST goes back and the profile stays off.
    stub(bin_dir, "ss", "exit 0\n")
    stub(
        bin_dir,
        "docker",
        """\
        case "$*" in
          "compose up"*) grep -q '^COMPOSE_PROFILES=.*connectors' .env && exit 1 ;;
        esac
        exit 0
    """,
    )
    failed = subprocess.run(
        [BASH, ctl, "set-hub", "192.0.2.10"],
        env=sandbox[1],
        capture_output=True,
        text=True,
        check=False,
    )
    assert failed.returncode != 0 and "did not start" in failed.stderr
    values = settings(target)
    assert (
        values["CONNECTOR_HOST"] == ""
        and "connectors" not in values["COMPOSE_PROFILES"]
    )


def test_stratumctl_set_networks(sandbox):
    done, target = run_install(sandbox, "--sqlite", "--networks", "")
    assert done.returncode == 0, done.stderr
    assert settings(target)["MANAGEMENT_CIDRS"] == ""
    ctl = (target / "stratumctl").as_posix()
    done = subprocess.run(
        [BASH, ctl, "set-networks", "10.42.50.0/24, 10.42.60.0/24"],
        env=sandbox[1],
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    assert settings(target)["MANAGEMENT_CIDRS"] == "10.42.50.0/24,10.42.60.0/24"
    assert "compose up -d --wait" in sandbox[2].read_text()
    for bad in ("10.42.50.0/33", "0.0.0.0", "a,b"):
        refused = subprocess.run(
            [BASH, ctl, "set-networks", bad],
            env=sandbox[1],
            capture_output=True,
            check=False,
        )
        assert refused.returncode != 0
    assert settings(target)["MANAGEMENT_CIDRS"] == "10.42.50.0/24,10.42.60.0/24"


def test_stratumctl_updates_on_and_private_repository(sandbox):
    done, target = run_install(sandbox, "--lab")
    assert done.returncode == 0, done.stderr
    ctl = (target / "stratumctl").as_posix()
    # The repository can be read without a stored token: turn the updater on.
    done = subprocess.run(
        [BASH, ctl, "updates", "on"],
        env=sandbox[1],
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    assert settings(target)["COMPOSE_PROFILES"].split(",")[-1] == "updater"
    assert "Update now" in done.stdout
    subprocess.run([BASH, ctl, "updates", "off"], env=sandbox[1], check=True)
    assert "updater" not in settings(target)["COMPOSE_PROFILES"]

    # A private repository without a token needs a terminal to enter one,
    # and nothing changes without it.
    stub(sandbox[0] / "bin", "git", '[ "$1" = ls-remote ] && exit 128; exit 0\n')
    done = subprocess.run(
        [BASH, ctl, "updates", "on"],
        env=sandbox[1],
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
        start_new_session=True,
        check=False,
    )
    assert done.returncode != 0
    assert "terminal" in done.stderr
    assert "updater" not in settings(target)["COMPOSE_PROFILES"]


def test_cloudflare_addresses_are_recognised():
    text = (HERE / "stratumctl").read_text()
    functions = "\n".join(
        re.search(rf"^{name}\(\) {{.*?^}}", text, re.MULTILINE | re.DOTALL).group(0)
        for name in ("in_cidrs",)
    )
    ranges = re.search(r'^CLOUDFLARE_V4="(.*)"', text, re.MULTILINE).group(1)
    for address, inside in (
        ("104.21.3.4", True),
        ("172.67.1.1", True),
        ("188.114.97.1", True),
        ("10.10.10.254", False),
        ("8.8.8.8", False),
    ):
        done = subprocess.run(
            [BASH, "-c", f'{functions}\nin_cidrs {address} "{ranges}"'], check=False
        )
        assert (done.returncode == 0) == inside, address


def test_missing_docker_needs_sudo_to_install(sandbox):
    (sandbox[0] / "bin" / "docker").unlink()
    done, target = run_install(sandbox, "--networks", "")
    if shutil.which("docker", path="/usr/bin:/bin"):
        pytest.skip("docker is installed system-wide")
    assert done.returncode != 0
    assert "sudo" in done.stderr or "Docker Desktop" in done.stderr
    assert not (target / ".env").exists()


# stratumctl doctor, upgrade and restore with a fake Docker -------------------

FAKE_DOCKER = """\
echo "$*" >> "$DOCKER_LOG"
case "$*" in
  "compose version --short") echo "${FAKE_COMPOSE:-2.40.0}" ;;
  "info -f"*) ;;
  info) ;;
  "compose ps --services --status running") printf 'api\\nworker\\n' ;;
  "compose port api 8000") echo "$(sed -n 's/^STRATUM_LISTEN=//p' "$DOCKER_LOG.listener"):8000" ;;
  "compose up -d --no-deps"*)
    [ -n "${FAKE_BIND_FAIL:-}" ] && [ "${STRATUM_LISTEN:-}" = 0.0.0.0 ] && exit 1
    echo "STRATUM_LISTEN=${STRATUM_LISTEN:-127.0.0.1}" > "$DOCKER_LOG.listener" ;;
  "compose ps -q") echo cid1 ;;
  "compose ps -q api") echo cid1 ;;
  "compose ps --format"*) [ -n "${FAKE_OWN_PORT:-}" ] && echo "5432/tcp, 127.0.0.1:${FAKE_OWN_PORT}->${FAKE_OWN_PORT}/tcp" ;;
  "inspect -f {{.Config.Image}} {{.Image}} cid1") echo "stratum-api sha256:old" ;;
  "inspect -f {{.Image}} cid1") echo sha256:old ;;
  *"system_backup.py probe"*) echo "${FAKE_PROBE:-}" ;;
  *"system_backup.py offsite passphrase"*) echo AAAAA-BBBBB-CCCCC-DDDDD-EEEEE-FFFFF ;;
  *"system_backup.py offsite test"*) exit "${FAKE_OFFSITE_TEST:-0}" ;;
  *"system_backup.py create"*) echo "release $STRATUM_RELEASE" >> "$DOCKER_LOG"; echo 20261217-000000.000000001-pre ;;
  *"system_backup.py applied"*) [ -n "${FAKE_APPLIED:-}" ] && printf '%s\n' $FAKE_APPLIED ;;
  "compose build backup") echo "#1 building the backup tools" ;;
  *"system_backup.py list"*) echo "20261216-manual  manual  sqlite" ;;
  *"system_backup.py check-restore"*)
    [ -f 002.sql ] && [ -n "${FAKE_TARGET_CHECK:-}" ] && exit "$FAKE_TARGET_CHECK"
    echo "${FAKE_COMMIT:-}"; exit "${FAKE_CHECK:-0}" ;;
  *"python update_check.py"*) [ -f 002.sql ] && [ -n "${FAKE_NEW_BROKEN:-}" ] && exit 1 ;;
esac
exit 0
"""


@pytest.fixture
def ctl(tmp_path):
    """A Git checkout with stratumctl, an origin with a newer commit and stub tools."""
    if not BASH or not shutil.which("git"):
        pytest.skip("needs a POSIX shell and git")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    stub(bin_dir, "docker", FAKE_DOCKER)
    stub(bin_dir, "ss", "exit 0\n")
    stub(bin_dir, "timedatectl", "echo yes\n")
    stub(bin_dir, "getent", "exit 0\n")

    def git(cwd, *args):
        return subprocess.run(
            [
                "git",
                "-c",
                "user.name=Lab",
                "-c",
                "user.email=lab@example.invalid",
                *args,
            ],
            cwd=cwd,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()

    origin = tmp_path / "origin.git"
    git(tmp_path, "init", "-q", "--bare", "-b", "main", str(origin))
    repo = tmp_path / "stratum"
    git(tmp_path, "clone", "-q", str(origin), str(repo))
    git(repo, "checkout", "-q", "-b", "main")
    shutil.copy(HERE / "stratumctl", repo / "stratumctl")
    (repo / "001.sql").write_text("SELECT 1;\n")
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "first")
    git(repo, "push", "-q", "origin", "main")
    first = git(repo, "rev-parse", "HEAD")
    other = tmp_path / "other"
    git(tmp_path, "clone", "-q", str(origin), str(other))
    (other / "002.sql").write_text("SELECT 2;\n")
    git(other, "add", ".")
    git(other, "commit", "-q", "-m", "second")
    git(other, "push", "-q", "origin", "main")
    second = git(other, "rev-parse", "HEAD")
    env_file = repo / ".env"
    env_file.write_text(
        "COMPOSE_PROFILES=\nSTRATUM_UPDATE_BRANCH=main\nMANAGEMENT_CIDRS=10.0.0.0/8\n"
        "DATABASE_URL=sqlite:////state/stratum.db\n"
    )
    env_file.chmod(0o600)
    log = tmp_path / "docker.log"
    env = {
        "PATH": bin_dir.as_posix() + ":/usr/bin:/bin",
        "HOME": tmp_path.as_posix(),
        "DOCKER_LOG": log.as_posix(),
    }

    def run(*args, **extra):
        return subprocess.run(
            [BASH, (repo / "stratumctl").as_posix(), *args],
            env={**env, **extra},
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            check=False,
            timeout=120,
        )

    return {
        "repo": repo,
        "run": run,
        "log": log,
        "first": first,
        "second": second,
        "git": lambda *a: git(repo, *a),
        "bin": bin_dir,
    }


def test_console_binding_can_be_changed_and_reverted(ctl):
    before = settings(ctl["repo"])
    for mode, address in [("all", "0.0.0.0"), ("local", "127.0.0.1")]:
        result = ctl["run"]("set-listen", mode)
        assert result.returncode == 0, result.stderr
        assert settings(ctl["repo"]) == {**before, "STRATUM_LISTEN": address}
        assert f"{address}:8000" in result.stdout
    calls = ctl["log"].read_text().splitlines()
    assert (
        calls.count("compose up -d --no-deps --no-build --wait --wait-timeout 120 api")
        == 2
    )


def test_console_binding_failure_keeps_previous_settings(ctl):
    before = (ctl["repo"] / ".env").read_bytes()
    failed = ctl["run"]("set-listen", "all", FAKE_BIND_FAIL="1")
    assert failed.returncode and "Restored" in failed.stderr
    assert (ctl["repo"] / ".env").read_bytes() == before
    assert ctl["log"].read_text().count("compose up -d --no-deps") == 2


def test_console_binding_does_not_override_managed_endpoints(ctl):
    for mode, extra in [
        ("unknown", {}),
        ("all", {"COMPOSE_FILE": "compose.redundant.yaml"}),
        ("all", {"COMPOSE_PROFILES": "tunnel"}),
        ("all", {"STRATUM_PUBLIC_URL": "https://example.invalid"}),
        ("all", {"STRATUM_LISTEN": "192.0.2.1"}),
    ]:
        assert ctl["run"]("set-listen", mode, **extra).returncode != 0
    assert not ctl["log"].exists()


def test_doctor_passes_warns_and_fails(ctl):
    done = ctl["run"]("doctor")
    assert done.returncode == 0, done.stdout + done.stderr
    assert "PASS  Docker Compose 2.40.0" in done.stdout
    assert "PASS  .env is private" in done.stdout
    assert "PASS  The clock is synchronized" in done.stdout
    assert "0 failed" in done.stdout

    # Old Compose is a warning on the default stack and a failure for the fleet.
    done = ctl["run"]("doctor", FAKE_COMPOSE="2.29.1")
    assert done.returncode == 0 and "WARN  Docker Compose 2.29.1" in done.stdout
    done = ctl["run"](
        "doctor", FAKE_COMPOSE="2.29.1", COMPOSE_FILE="compose.fleet.yaml"
    )
    assert done.returncode == 1 and "FAIL  Docker Compose 2.29.1" in done.stdout

    env_file = ctl["repo"] / ".env"
    env_file.chmod(0o644)
    done = ctl["run"]("doctor")
    assert done.returncode == 1 and "chmod 600 .env" in done.stdout
    env_file.chmod(0o600)

    # The connectors profile needs a connector host and valid networks.
    done = ctl["run"](
        "doctor", COMPOSE_PROFILES="connectors", MANAGEMENT_CIDRS="10.0.0.0/33"
    )
    assert done.returncode == 1
    assert "FAIL  Set CONNECTOR_HOST" in done.stdout
    assert "FAIL  MANAGEMENT_CIDRS must be" in done.stdout

    # A port held by another program fails; one held by this stack passes.
    stub(ctl["bin"], "ss", "echo 'LISTEN 0 4096 127.0.0.1:8000 0.0.0.0:*'\n")
    done = ctl["run"]("doctor")
    assert (
        done.returncode == 1 and "TCP 8000 is in use by another program" in done.stdout
    )
    done = ctl["run"]("doctor", FAKE_OWN_PORT="8000")
    assert done.returncode == 0 and "used by this Stratum installation" in done.stdout
    # Docker shows neighboring published ports as one range.
    stub(
        ctl["bin"],
        "ss",
        "echo 'LISTEN 0 0 0.0.0.0:8000'; echo 'LISTEN 0 0 0.0.0.0:8001'\n",
    )
    done = ctl["run"]("doctor", FAKE_OWN_PORT="8000-8001")
    assert done.returncode == 0
    assert done.stdout.count("used by this Stratum installation") == 2
    done = ctl["run"]("doctor", FAKE_OWN_PORT="8001-8002")
    assert done.returncode == 1 and "TCP 8000 is in use by another" in done.stdout
    assert "TCP 8001 is used by this Stratum installation" in done.stdout
    stub(ctl["bin"], "ss", "exit 0\n")

    # External PostgreSQL: unreachable, too new, then fine. The URL is never printed.
    url = "postgresql+psycopg://app:s3cret@pg.example.net:5432/stratum"
    done = ctl["run"]("doctor", DATABASE_URL=url)
    assert done.returncode == 1 and "not reachable" in done.stdout
    done = ctl["run"](
        "doctor",
        DATABASE_URL=url,
        FAKE_PROBE='{"engine": "postgresql", "ok": true, "version": 180001}',
    )
    assert done.returncode == 1 and "PostgreSQL 18" in done.stdout
    done = ctl["run"](
        "doctor",
        DATABASE_URL=url,
        FAKE_PROBE='{"engine": "postgresql", "ok": true, "version": 170002}',
    )
    assert done.returncode == 0 and "External PostgreSQL 17 is reachable" in done.stdout
    assert "s3cret" not in done.stdout + done.stderr

    # Failover node: the key, a shared PostgreSQL and a local HA_BIND are required.
    done = ctl["run"]("doctor", STRATUM_HA_NODE="node-a", CONNECTOR_HOST="10.1.1.1")
    assert done.returncode == 1
    assert "Failover needs DATABASE_URL to be the shared PostgreSQL" in done.stdout
    assert "Set STRATUM_KEY" in done.stdout and "HA_BIND" in done.stdout


def docker_calls(ctl):
    # "compose build" alone (every service) is told apart from "compose build backup".
    return [
        c + "\n" if c == "compose build" else c
        for c in ctl["log"].read_text().splitlines()
    ]


def test_upgrade_backs_up_then_keeps_a_healthy_version(ctl):
    done = ctl["run"]("upgrade")
    assert done.returncode == 0, done.stdout + done.stderr
    assert ctl["git"]("rev-parse", "HEAD") == ctl["second"]
    calls = docker_calls(ctl)
    order = [
        next(i for i, c in enumerate(calls) if p in c)
        for p in (
            "compose build backup",
            "compose stop api worker",
            "system_backup.py create",
            "compose build\n",
            "compose up -d --wait",
        )
    ]
    assert order == sorted(order)
    # Build output never leaks into the captured backup name.
    assert "#1 building" not in done.stdout.split("Upgraded to")[-1]
    assert "The backup from before is 20261217-000000.000000001-pre." in done.stdout
    create = next(c for c in calls if "system_backup.py create" in c)
    assert "--kind pre-upgrade" in create
    assert any(
        "system_backup.py verify 20261217-000000.000000001-pre" in c for c in calls
    )
    assert any("system_backup.py kept 20261217" in c for c in calls)
    assert not any("system_backup.py restore" in c for c in calls)
    assert not (ctl["repo"] / ".upgrade-images").exists()
    assert stat.S_IMODE((ctl["repo"] / "backups").stat().st_mode) == 0o700


def test_failed_upgrade_restores_backup_and_previous_image(ctl):
    done = ctl["run"]("upgrade", FAKE_NEW_BROKEN="1")
    assert done.returncode != 0
    assert "rolled back" in done.stderr
    assert ctl["git"]("rev-parse", "HEAD") == ctl["first"]
    calls = docker_calls(ctl)
    assert "image tag sha256:old stratum-api" in calls
    restore = [
        i
        for i, c in enumerate(calls)
        if "system_backup.py restore 20261217-000000.000000001-pre" in c
    ]
    tag = calls.index("image tag sha256:old stratum-api")
    assert restore and tag < restore[0]
    # The previous version starts after the restore.
    assert any(c.startswith("compose up -d --wait") for c in calls[restore[0] :])


def test_upgrade_after_git_pull_starts_from_the_running_release(ctl):
    # "git pull" without restarting: the database still matches the first commit.
    ctl["git"]("pull", "-q", "--ff-only")
    assert ctl["git"]("rev-parse", "HEAD") == ctl["second"]
    done = ctl["run"]("upgrade", FAKE_APPLIED="001.sql", FAKE_CHECK="3")
    assert done.returncode == 0, done.stdout + done.stderr
    assert f"database still matches {ctl['first'][:7]}" in done.stdout
    assert ctl["git"]("rev-parse", "HEAD") == ctl["second"]
    calls = docker_calls(ctl)
    assert f"release {ctl['first']}" in calls
    assert any("system_backup.py kept" in c for c in calls)


def test_failed_upgrade_after_git_pull_returns_to_the_running_release(ctl):
    ctl["git"]("pull", "-q", "--ff-only")
    done = ctl["run"](
        "upgrade", FAKE_APPLIED="001.sql", FAKE_CHECK="3", FAKE_NEW_BROKEN="1"
    )
    assert done.returncode != 0 and "rolled back" in done.stderr
    assert ctl["git"]("rev-parse", "HEAD") == ctl["first"]
    calls = docker_calls(ctl)
    # The older backup is restored with this checkout's tools, before the code goes back.
    restore = next(
        i for i, c in enumerate(calls) if "system_backup.py restore --allow-older" in c
    )
    tag = calls.index("image tag sha256:old stratum-api")
    assert restore < tag
    assert any(c.startswith("compose up -d --wait") for c in calls[tag:])
    # The previous images were held by a second tag and released again.
    assert "image tag sha256:old stratum-rollback:old" in calls
    assert "image rm stratum-rollback:old" in calls


@pytest.mark.parametrize("target_check", ["0", "3"])
def test_ha_peer_never_restarts_old_code_on_a_newer_schema(ctl, target_check):
    done = ctl["run"](
        "upgrade",
        "--yes",
        "--skip-doctor",
        STRATUM_HA_NODE="node-b",
        FAKE_CHECK="4",
        FAKE_TARGET_CHECK=target_check,
        FAKE_NEW_BROKEN="1",
    )
    assert done.returncode != 0 and "node is stopped" in done.stderr
    assert ctl["git"]("rev-parse", "HEAD") == ctl["first"]
    calls = docker_calls(ctl)
    assert sum("system_backup.py check-restore" in c for c in calls) == 2
    assert not any("system_backup.py restore" in c for c in calls)
    assert sum(c.startswith("compose up -d --wait") for c in calls) == int(
        target_check == "0"
    )


def test_upgrade_stops_before_changes_when_checks_fail(ctl):
    (ctl["repo"] / ".env").chmod(0o644)
    done = ctl["run"]("upgrade")
    assert done.returncode != 0 and "Nothing was changed" in done.stderr
    assert ctl["git"]("rev-parse", "HEAD") == ctl["first"]
    assert not any(
        "stop" in c or "run" in c for c in docker_calls(ctl) if c.startswith("compose")
    )
    (ctl["repo"] / ".env").chmod(0o600)
    # A database that does not match the checkout cannot be rolled back to.
    ctl["log"].write_text("")
    done = ctl["run"]("upgrade", FAKE_CHECK="3")
    assert done.returncode != 0 and "does not match the migrations" in done.stderr
    assert ctl["git"]("rev-parse", "HEAD") == ctl["first"]
    assert "compose build\n" not in docker_calls(ctl)


def test_restore_latest_keeps_selection_across_safety_backup(ctl):
    done = ctl["run"]("restore", "latest", "--yes")
    assert done.returncode == 0, done.stderr
    calls = docker_calls(ctl)
    steps = [
        next(i for i, c in enumerate(calls) if part in c)
        for part in (
            "system_backup.py list",
            "check-restore 20261216-manual",
            "compose stop",
            "create --kind pre-restore",
            "system_backup.py restore 20261216-manual",
            "system_backup.py kept 20261216-manual",
        )
    ]
    assert steps == sorted(steps)


def test_restore_across_migrations_needs_the_code_rolled_back(ctl):
    backups = ctl["repo"] / "backups"
    backups.mkdir()
    (backups / "20261201-000000-old").mkdir()
    done = ctl["run"](
        "restore",
        "20261201-000000-old",
        "--yes",
        FAKE_CHECK="3",
        FAKE_COMMIT=ctl["first"],
    )
    assert done.returncode != 0 and "--with-code" in done.stderr
    calls = docker_calls(ctl)
    assert not any(c.startswith("compose stop") for c in calls)
    assert not any("system_backup.py restore" in c for c in calls)
    # Without confirmation nothing happens either.
    done = ctl["run"]("restore", "20261201-000000-old")
    assert done.returncode != 0 and "--yes" in done.stderr
    # A path outside the backups folder is not accepted.
    done = ctl["run"]("restore", "/tmp/elsewhere/x")
    assert done.returncode != 0
    # Confirmed and compatible: stop, safety backup, restore, start, verify.
    done = ctl["run"]("restore", "backups/20261201-000000-old", "--yes")
    assert done.returncode == 0, done.stderr
    calls = docker_calls(ctl)
    steps = [
        next(i for i, c in enumerate(calls) if p in c)
        for p in (
            "compose stop",
            "create --kind pre-restore",
            "system_backup.py restore 20261201-000000-old",
            "compose up -d --wait",
            "system_backup.py kept",
        )
    ]
    assert steps == sorted(steps)


def test_ha_setup_validates_and_never_prints_secrets(ctl):
    if not shutil.which("python3"):
        pytest.skip("needs python3")
    shutil.copy(HERE / "ha_setup.py", ctl["repo"] / "ha_setup.py")
    base = [
        "ha-setup",
        "--edge",
        "10.80.0.10",
        "--node-a",
        "10.80.0.11",
        "--node-b",
        "10.80.0.12",
        "--host",
        "stratum.example.net",
        "--networks",
        "10.40.0.0/16",
    ]
    for change in (
        {"--node-b": "10.80.0.11"},
        {"--edge": "8.8.8.8"},
        {"--networks": "10.40.0.1/16"},
        {"--networks": "10.40.0.0/40"},
        {"--host": "stratum"},
    ):
        args = list(base)
        for flag, value in change.items():
            args[args.index(flag) + 1] = value
        done = ctl["run"](*args)
        assert done.returncode != 0, change
        assert not (ctl["repo"] / "ha-secrets").exists()
    done = ctl["run"](*base)
    assert done.returncode == 0, done.stderr
    folder = ctl["repo"] / "ha-secrets"
    secrets = []
    for name in ("edge.env", "node-a.env", "node-b.env"):
        assert stat.S_IMODE((folder / name).stat().st_mode) == 0o600
        for line in (folder / name).read_text().splitlines():
            key, _, value = line.partition("=")
            if key in ("STRATUM_KEY", "POSTGRES_PASSWORD", "DATABASE_URL"):
                secrets.append(value)
    assert secrets and not any(s in done.stdout + done.stderr for s in secrets)
    for host in ("Edge 10.80.0.10", "Node A 10.80.0.11", "Node B 10.80.0.12"):
        assert host in done.stdout
    again = ctl["run"](*base)
    assert again.returncode != 0 and "Keep your existing keys" in again.stderr


def test_backup_now_and_on_a_schedule(ctl):
    done = ctl["run"]("backup")
    assert done.returncode == 0, done.stderr
    assert "20261217-000000.000000001-pre" in done.stdout
    assert any("system_backup.py create --kind manual" in c for c in docker_calls(ctl))
    before = settings(ctl["repo"])
    done = ctl["run"]("backup", "schedule", "on", "--every", "12", "--keep", "7")
    assert done.returncode == 0, done.stderr
    values = settings(ctl["repo"])
    assert (
        values["STRATUM_BACKUP_HOURS"] == "12" and values["STRATUM_BACKUP_KEEP"] == "7"
    )
    assert values["COMPOSE_PROFILES"] == "backup"
    assert values["DATABASE_URL"] == before["DATABASE_URL"]
    assert stat.S_IMODE((ctl["repo"] / ".env").stat().st_mode) == 0o600
    done = ctl["run"]("backup", "schedule", "off")
    assert done.returncode == 0 and settings(ctl["repo"])["COMPOSE_PROFILES"] == ""
    assert ctl["run"]("backup", "schedule", "on", "--keep", "0").returncode != 0


def test_api_image_contains_every_imported_module():
    """A new module that the API, worker, hub or HA supervisor imports must be
    copied into the image, or the container fails at startup."""
    import ast

    copied = set()
    for line in Path("Dockerfile").read_text().splitlines():
        if line.startswith("COPY") and "--from" not in line:
            copied.update(line.split()[1:-1])
    local = {p.stem for p in Path(".").glob("*.py") if not p.stem.startswith("test")}
    seen, todo = set(), ["serve", "api", "poll", "ha", "connector_hub", "update_check"]
    while todo:
        name = todo.pop()
        if name in seen:
            continue
        seen.add(name)
        for node in ast.walk(ast.parse(Path(name + ".py").read_text())):
            if isinstance(node, ast.Import):
                todo += [a.name.split(".")[0] for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                todo.append(node.module.split(".")[0])
            todo = [t for t in todo if t in local]
    assert sorted(m + ".py" for m in seen if m + ".py" not in copied) == []


def test_api_image_contains_every_file_that_the_console_loads():
    """The image holds only what its Dockerfile names. A script that is missing there
    works in every other test and stops the console on a real server."""
    import re
    from fnmatch import fnmatch

    copied = set()
    for line in Path("Dockerfile").read_text().splitlines():
        if line.startswith("COPY") and "--from" not in line:
            copied.update(line.split()[1:-1])
    pages = "".join(p.read_text() for p in (Path("index.html"), Path("mobile.html")))
    code = "".join(p.read_text() for p in (Path("api.py"), Path("connector_hub.py")))
    named = set(re.findall(r"""(?:src|href)=["']\./([\w.-]+)["'?]""", pages))
    named |= set(re.findall(r"""["']([\w-]+\.[\w.]+)["']""", code))
    needed = {n for n in named if Path(n).is_file() and not n.endswith(".md")}
    assert "sensor.js" in needed and "app.js" in needed
    assert sorted(needed - copied) == []
    kept = [
        line[1:]
        for line in Path(".dockerignore").read_text().splitlines()
        if line.startswith("!")
    ]
    assert not [n for n in needed if not any(fnmatch(n, k) for k in kept)]


# Device writes stay off unless an operator turns them on ----------------------

WRITE_FLAGS = ("STRATUM_CHANGEGUARD", "STRATUM_REMOTE_CHANGEGUARD")
WRITE_SETTINGS = WRITE_FLAGS + ("STRATUM_VPC_LAB_PLAN", "STRATUM_VPC_LAB_MANIFEST")


def test_shipped_defaults_keep_device_writes_off(tmp_path):
    """Compose presets, the Helm chart, k8s.yaml, install.sh and ha_setup.py
    must never turn on ChangeGuard, remote ChangeGuard or the vPC lab writer."""
    import re

    import yaml

    import ha_setup

    class Loader(yaml.SafeLoader):
        pass

    def plain(loader, suffix, node):
        # Compose merge tags (!reset, !override) keep their plain value.
        if isinstance(node, yaml.SequenceNode):
            return loader.construct_sequence(node)
        if isinstance(node, yaml.MappingNode):
            return loader.construct_mapping(node)
        return loader.construct_scalar(node)

    Loader.add_multi_constructor("!", plain)
    for path in sorted(HERE.glob("compose*.yaml")):
        spec = yaml.load(path.read_text(), Loader=Loader) or {}
        for name, service in (spec.get("services") or {}).items():
            env = service.get("environment") or {}
            if isinstance(env, list):
                env = dict(item.partition("=")[::2] for item in env)
            for key, value in env.items():
                if key in WRITE_FLAGS:
                    # Only an operator's own .env may set these.
                    assert re.fullmatch(rf"\$\{{{key}:-0\}}|0", str(value)), (
                        path.name,
                        name,
                        key,
                    )
                else:
                    assert key not in WRITE_SETTINGS, (path.name, name, key)
    for path in [
        HERE / "k8s.yaml",
        HERE / "install.sh",
        HERE / "ha_setup.py",
        *sorted((HERE / "chart").rglob("*.y*ml")),
        *sorted((HERE / "chart").rglob("*.tpl")),
    ]:
        if not path.exists():
            continue
        text = path.read_text()
        for key in WRITE_SETTINGS:
            assert not re.search(
                rf"{key}\b\W+['\"]?(1|true|yes)", text, re.IGNORECASE
            ), (
                path.name,
                key,
            )
    # The Helm runtime allow-list can never carry a write flag.
    runtime = (HERE / "chart" / "templates" / "runtime.yaml").read_text()
    assert not any(key in runtime for key in WRITE_SETTINGS)
    # Generated failover settings leave writes off (ha.py forces them off too).
    folder = tmp_path / "ha"
    ha_setup.generate(
        folder,
        "10.80.0.10",
        "10.80.0.11",
        "10.80.0.12",
        "stratum.example.net",
        "10.40.0.0/16",
    )
    for path in folder.iterdir():
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert not any(key in path.read_text() for key in WRITE_SETTINGS)
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700


def test_stratumctl_reads_settings_without_eval(tmp_path):
    """Settings are read by name, never evaluated, and the printed failover
    steps work from a folder whose path has spaces."""
    if not BASH or not shutil.which("python3"):
        pytest.skip("needs a POSIX shell and python3")
    text = (HERE / "stratumctl").read_text()
    assert not re.search(r"(?m)^[^#]*\beval\b", text)
    folder = tmp_path / "my stratum"
    folder.mkdir()
    shutil.copy(HERE / "stratumctl", folder / "stratumctl")
    shutil.copy(HERE / "ha_setup.py", folder / "ha_setup.py")
    done = subprocess.run(
        [
            BASH,
            (folder / "stratumctl").as_posix(),
            "ha-setup",
            "--edge",
            "10.80.0.10",
            "--node-a",
            "10.80.0.11",
            "--node-b",
            "10.80.0.12",
            "--host",
            "stratum.example.net",
            "--networks",
            "10.40.0.0/16",
        ],
        env={
            "PATH": "/usr/bin:/bin",
            "HOME": tmp_path.as_posix(),
        },
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
        check=False,
        timeout=60,
    )
    assert done.returncode == 0, done.stderr
    assert f"cd '{folder}' &&" in done.stdout
    assert f'"USER@10.80.0.11:{folder}/.env"' in done.stdout


def pretend_terminal(ctl):
    """Prompts go to stderr and every answer is Enter."""
    script = ctl["repo"] / "stratumctl"
    source = script.read_text(encoding="utf-8")
    source = source.replace("(exec </dev/tty) 2>/dev/null", "true")
    source = source.replace("</dev/tty", "</dev/null").replace(">/dev/tty", ">&2")
    script.write_text(source, encoding="utf-8")


@pytest.mark.parametrize("hub", ["", "CONNECTOR_HOST=10.10.10.254\n"])
def test_upgrade_in_a_terminal_asks_nothing(ctl, hub):
    """No management networks in .env, the updater off and no public hub name are
    all valid, so an upgrade must not stop and ask about them."""
    pretend_terminal(ctl)
    ctl["git"]("commit", "-qam", "terminal")
    env = ctl["repo"] / ".env"
    env.write_text(env.read_text().replace("MANAGEMENT_CIDRS=10.0.0.0/8\n", "") + hub)
    done = ctl["run"]("upgrade", "--no-fetch")
    assert done.returncode == 0, done.stdout + done.stderr
    said = done.stdout + done.stderr
    assert "Upgraded to" in said
    for prompt in ("Networks Stratum may manage", "in-app updates?", "Enter "):
        assert prompt not in said
    # A configured hub that is down is still repaired, without a question.
    assert ("Restarting it" in said) == bool(hub)
    assert "updater" not in env.read_text()


def test_restarting_the_hub_keeps_its_other_names(ctl):
    pretend_terminal(ctl)
    env = ctl["repo"] / ".env"
    with env.open("a") as f:
        f.write("CONNECTOR_HOST=hub.example.net\nCONNECTOR_ALIASES=10.10.10.254\n")
    done = ctl["run"]("setup")
    assert "Restarting it" in done.stdout
    assert "CONNECTOR_ALIASES=10.10.10.254\n" in env.read_text()


def test_setup_leaves_an_own_tunnel_alone(ctl):
    """set-tunnel --own-cloudflared has no tunnel profile and no hub service. Setup
    must not start the direct hub on TCP 443."""
    pretend_terminal(ctl)
    env = ctl["repo"] / ".env"
    with env.open("a") as f:
        f.write("CONNECTOR_HOST=connect.example.net\nCONNECTOR_TUNNEL=1\n")
    before = env.read_text()
    done = ctl["run"]("setup")
    assert done.returncode == 0, done.stdout + done.stderr
    assert "Stratum Sensor hub" not in done.stdout and env.read_text() == before
    env.write_text(before.replace("CONNECTOR_TUNNEL=1", "CONNECTOR_TUNNEL=0"))
    assert "The connector hub for connect.example.net" in ctl["run"]("setup").stdout


def test_offsite_copies_are_set_up_tested_and_turned_off(ctl, tmp_path):
    """./stratumctl backup offsite: the passphrase is made once and shown, the
    destination is tested before anything depends on it, and secrets stay in .env."""
    done = ctl["run"]("backup", "offsite")
    assert done.returncode == 0 and "Off-box copies are off" in done.stdout
    assert "backup offsite s3 BUCKET" in done.stdout
    for refused in (
        ("backup", "offsite", "now"),
        ("backup", "offsite", "verify"),
        ("backup", "offsite", "folder", "relative/path"),
        ("backup", "offsite", "folder", str(tmp_path / "not-there")),
        ("backup", "offsite", "s3", "bucket; rm -rf /"),
        ("backup", "offsite", "sftp", "no-folder@host"),
        # Keys are typed into a terminal, never given as arguments.
        ("backup", "offsite", "s3", "bucket/stratum"),
    ):
        done = ctl["run"](*refused)
        assert done.returncode != 0, refused
        assert "STRATUM_OFFSITE" not in (ctl["repo"] / ".env").read_text()
    share = tmp_path / "share"
    share.mkdir()
    # A destination that fails its test is not kept.
    done = ctl["run"]("backup", "offsite", "folder", str(share), FAKE_OFFSITE_TEST="1")
    assert done.returncode != 0 and "stay off" in done.stderr
    kept = settings(ctl["repo"])
    assert not kept.get("STRATUM_OFFSITE") and not kept.get("STRATUM_OFFSITE_DIR")
    assert "backup" not in kept["COMPOSE_PROFILES"]
    # The passphrase was shown once and is kept for the next try.
    assert "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE-FFFFF" in done.stdout
    assert "WRITE IT DOWN" in done.stdout

    # A rebuilt server connects to fetch, and sends nothing of its own.
    ctl["log"].write_text("")
    done = ctl["run"]("backup", "offsite", "folder", str(share), "--connect-only")
    assert done.returncode == 0 and "Nothing was sent" in done.stdout
    assert settings(ctl["repo"])["STRATUM_OFFSITE"] == "file:///offsite"
    assert "backup" not in settings(ctl["repo"])["COMPOSE_PROFILES"]
    assert not any("create" in c or "offsite push" in c for c in docker_calls(ctl))
    assert ctl["run"]("backup", "offsite", "fetch").returncode == 0
    assert any("system_backup.py offsite fetch latest" in c for c in docker_calls(ctl))

    ctl["log"].write_text("")
    done = ctl["run"]("backup", "offsite", "folder", str(share))
    assert done.returncode == 0, done.stderr
    assert "AAAAA-BBBBB" not in done.stdout  # not shown again
    kept = settings(ctl["repo"])
    assert kept["STRATUM_OFFSITE"] == "file:///offsite"
    assert kept["STRATUM_OFFSITE_DIR"] == str(share)
    assert kept["STRATUM_OFFSITE_PASSPHRASE"] == "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE-FFFFF"
    assert "backup" in kept["COMPOSE_PROFILES"]  # the schedule is turned on with it
    calls = docker_calls(ctl)
    steps = [
        next(i for i, c in enumerate(calls) if part in c)
        for part in (
            "system_backup.py offsite test",
            "system_backup.py create --kind manual",
            "system_backup.py offsite push 20261217-000000.000000001-pre",
        )
    ]
    assert steps == sorted(steps)
    # No secret travels in a command line.
    assert "AAAAA-BBBBB" not in ctl["log"].read_text()
    done = ctl["run"]("backup", "offsite", "passphrase")
    assert done.stdout.strip() == "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE-FFFFF"
    assert ctl["run"]("backup", "offsite", "verify").returncode == 0
    assert any("system_backup.py offsite check latest" in c for c in docker_calls(ctl))
    done = ctl["run"]("doctor")
    assert "Encrypted copies of the backups go off this server" in done.stdout

    done = ctl["run"]("backup", "offsite", "off")
    assert done.returncode == 0
    kept = settings(ctl["repo"])
    assert not kept["STRATUM_OFFSITE"] and not kept["STRATUM_OFFSITE_DIR"]
    # The passphrase stays: the copies already out there still need it.
    assert kept["STRATUM_OFFSITE_PASSPHRASE"]
