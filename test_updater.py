"""In-app updates with real local git repositories and a simulated Docker host.

No network, registry or Docker daemon is used.
"""

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

import updater
from test_app import login

GIT = shutil.which("git")


def git(path, *args):
    return subprocess.run(
        ["git", "-C", str(path), *args], check=True, capture_output=True, text=True
    ).stdout.strip()


def commit(path, name, text, message):
    (path / name).write_text(text)
    git(path, "add", name)
    git(
        path,
        "-c",
        "user.name=Lab",
        "-c",
        "user.email=lab@example.invalid",
        "commit",
        "-q",
        "-m",
        message,
    )
    return git(path, "rev-parse", "HEAD")


class Host:
    """Records Docker commands and plays the new version's behavior."""

    def __init__(self, database, check_ok=True):
        self.calls = []
        self.database = database
        self.repo = database.parent.parent / "repo"
        self.check_ok = check_ok

    def __call__(self, argv, **options):
        if argv[0] == "git":
            return updater.run_command(argv, **{**options, "user": None})
        self.calls.append(argv[argv.index("-p") + 2 :] if "-p" in argv else argv)
        command = self.calls[-1]
        out = ""
        if command[:1] == ["up"] and (self.repo / "002.sql").exists():
            # The new API applies its migrations when it starts.
            self.database.write_text("migrated")
        if command[:1] == ["ps"]:
            out = "\n".join(
                json.dumps({"Service": s, "State": "running"})
                for s in ("api", "worker")
            )
        if command[:1] == ["exec"]:
            ok = self.check_ok
            out = json.dumps({"ok": ok, "missing": [] if ok else ["011.sql"]})
            return subprocess.CompletedProcess(argv, 0 if ok else 1, out, "")
        return subprocess.CompletedProcess(argv, 0, out, "")


def page(url, timeout=5):
    return (200, b'{"ready": true}') if url.endswith("/health") else (200, b"STRATUM")


@pytest.fixture
def install(tmp_path):
    if not GIT:
        pytest.skip("git is required")
    origin = tmp_path / "origin.git"
    subprocess.run(
        ["git", "init", "-q", "--bare", "-b", "main", str(origin)], check=True
    )
    repo = tmp_path / "repo"
    subprocess.run(["git", "clone", "-q", str(origin), str(repo)], check=True)
    git(repo, "checkout", "-q", "-b", "main")
    first = commit(repo, "001.sql", "CREATE TABLE a(x INT);", "Initial")
    git(repo, "push", "-q", "origin", "main")
    other = tmp_path / "other"
    subprocess.run(["git", "clone", "-q", str(origin), str(other)], check=True)
    second = commit(other, "002.sql", "CREATE TABLE b(x INT);", "Add table b")
    git(other, "push", "-q", "origin", "main")
    state = tmp_path / "state"
    state.mkdir()
    database = state / "stratum.db"
    database.write_text("original")
    (state / "key").write_text("fixture-key")
    settings = updater.Settings(
        state=state,
        repo=repo,
        branch="main",
        remote="origin",
        api="http://api:8000",
        database="sqlite:///" + str(database),
        project="stratum",
        keep=5,
        check_hours=0,
        health_timeout=5,
        health_interval=0,
    )
    return {
        "repo": repo,
        "state": state,
        "database": database,
        "settings": settings,
        "first": first,
        "second": second,
    }


def request(target, folder):
    folder.mkdir(exist_ok=True)
    (folder / "request.json").write_text(
        json.dumps(
            {
                "id": "0123456789abcdef",
                "action": "apply",
                "commit": target,
                "actor": "admin",
            }
        )
    )


def build(install, host):
    service = updater.Updater(
        install["settings"], runner=host, fetch=page, sleep=lambda s: None
    )
    service.check()
    return service


def test_update_backs_up_then_keeps_the_healthy_version(install):
    host = Host(install["database"])
    service = build(install, host)
    status = json.loads((install["state"] / "update" / "status.json").read_text())
    assert status["available"] == install["second"]
    assert [c["subject"] for c in status["commits"]] == ["Add table b"]
    request(install["second"], service.folder)
    assert service.handle()
    run = service.status["run"]
    assert run["state"] == "succeeded", run
    assert git(install["repo"], "rev-parse", "HEAD") == install["second"]
    # Services stop before the copy, then build and start the new version.
    assert [c[0] for c in host.calls if c[0] in ("stop", "build", "up")] == [
        "stop",
        "build",
        "up",
    ]
    (backup,) = (install["state"] / "backups").iterdir()
    assert (backup / "stratum.db").read_text() == "original"
    assert (backup / "key").read_text() == "fixture-key"
    assert install["database"].read_text() == "migrated"
    assert [s["state"] for s in run["steps"]] == ["passed"] * 7
    assert (
        service.status["available"] is None and service.status["reason"] == "up to date"
    )
    assert not (service.folder / "request.json").exists()


def test_failed_health_checks_restore_backup_and_code(install):
    # Every database check fails here, including the one after the rollback.
    host = Host(install["database"], check_ok=False)
    service = build(install, host)
    request(install["second"], service.folder)
    service.handle()
    run = service.status["run"]
    assert run["state"] == "rollback failed"
    assert "missing 011.sql" in run["error"]
    assert git(install["repo"], "rev-parse", "HEAD") == install["first"]
    assert install["database"].read_text() == "original"
    names = [s["name"] for s in run["steps"]]
    assert names[-5:] == [
        "Restore database and key",
        "Restore previous code",
        "Rebuild previous version",
        "Start previous version",
        "Health checks after rollback",
    ]
    assert run["steps"][-1]["state"] == "failed"


def test_rollback_reports_success_when_previous_version_is_healthy(install):
    host = Host(install["database"], check_ok=False)
    service = build(install, host)
    request(install["second"], service.folder)
    calls = []

    def recover(argv, **options):
        result = host(argv, **options)
        if argv[0] != "git" and "exec" in argv:
            calls.append(argv)
            # Only the check after the database restore passes.
            if install["database"].read_text() == "original":
                return subprocess.CompletedProcess(argv, 0, '{"ok": true}', "")
        return result

    service.run_command = recover
    service.handle()
    assert service.status["run"]["state"] == "rolled back"
    assert service.status["run"]["steps"][-1]["state"] == "passed"
    assert len(calls) == 2
    assert install["database"].read_text() == "original"


def test_local_changes_block_the_update_before_anything_stops(install):
    host = Host(install["database"])
    service = build(install, host)
    (install["repo"] / "001.sql").write_text("local edit")
    request(install["second"], service.folder)
    service.handle()
    run = service.status["run"]
    assert run["state"] == "failed" and "local changes" in run["error"]
    assert not any(c[0] == "stop" for c in host.calls)
    assert not (install["state"] / "backups").exists()
    assert git(install["repo"], "rev-parse", "HEAD") == install["first"]


def test_only_the_offered_commit_is_applied(install):
    host = Host(install["database"])
    service = build(install, host)
    request("f" * 40, service.folder)
    service.handle()
    assert service.status["run"]["state"] == "failed"
    assert git(install["repo"], "rev-parse", "HEAD") == install["first"]


def test_backups_are_pruned_and_secrets_redacted(install):
    service = build(install, Host(install["database"]))
    service.s.keep = 2
    for index in range(4):
        folder = service.backups / f"2026010{index}-000000-abc"
        folder.mkdir(parents=True)
        (folder / "manifest.json").write_text(
            json.dumps({"commit": "abc", "stamp": index, "files": {}})
        )
    service.prune()
    assert len(service.list_backups()) == 2
    assert updater.redact("fatal: https://user:token@example.invalid/x.git") == (
        "fatal: https://example.invalid/x.git"
    )
    env = updater.pg_env(
        "postgresql+psycopg://lab:p%40ss@db:5433/stratum?sslmode=require"
    )
    assert (
        env["PGHOST"] == "db"
        and env["PGPORT"] == "5433"
        and env["PGPASSWORD"] == "p@ss"
    )
    assert env["PGDATABASE"] == "stratum" and env["PGSSLMODE"] == "require"


def test_api_queues_requests_for_platform_admins(client):
    import db

    login(client)
    assert client.get("/system/update").json() == {"enabled": False}
    assert client.post("/system/update/check").status_code == 409
    folder = db.root / "update"
    folder.mkdir()
    target = "a" * 40
    (folder / "status.json").write_text(
        json.dumps({"heartbeat": db.now(), "available": target, "run": None})
    )
    status = client.get("/system/update").json()
    assert status["enabled"] and not status["pending"]
    assert (
        client.post("/system/update/apply", json={"commit": "b" * 40}).status_code
        == 409
    )
    assert (
        client.post("/system/update/apply", json={"commit": "nope"}).status_code == 422
    )
    assert client.post("/system/update/apply", json={"commit": target}).is_success
    queued = json.loads((folder / "request.json").read_text())
    assert (
        queued["action"] == "apply"
        and queued["commit"] == target
        and queued["actor"] == "admin"
    )
    assert client.post("/system/update/check").status_code == 409
    assert "request update" in client.get("/audit").text
    login(client, "viewer")
    assert client.get("/system/update").status_code == 403
    assert client.post("/system/update/check").status_code == 403


@pytest.mark.skipif(
    os.getenv("STRATUM_TEST_POSTGRES") != "1", reason="PostgreSQL tests"
)
def test_postgres_backup_restores_schema_and_rows(tmp_path, monkeypatch):
    import pgserver
    from sqlalchemy import create_engine, text

    server = pgserver.get_server(tmp_path / "pg", cleanup_mode="stop")
    try:
        bin_dir = Path(pgserver.__file__).parent / "pginstall" / "bin"
        monkeypatch.setenv("PATH", str(bin_dir) + os.pathsep + os.environ["PATH"])
        url = server.get_uri().replace("postgresql://", "postgresql+psycopg://", 1)
        engine = create_engine(url)
        with engine.begin() as c:
            c.execute(text("CREATE TABLE devices(id TEXT PRIMARY KEY)"))
            c.execute(text("INSERT INTO devices VALUES('kept')"))
        state = tmp_path / "state"
        state.mkdir()
        settings = updater.Settings(
            state=state, repo=tmp_path, database=url, project="stratum"
        )
        service = updater.Updater(settings, sleep=lambda s: None)
        backup = service.backup("a" * 40)
        with engine.begin() as c:
            # What a failed new version might leave behind.
            c.execute(text("INSERT INTO devices VALUES('new')"))
            c.execute(text("CREATE TABLE added(x INT)"))
        engine.dispose()
        service.restore(backup)
        with engine.connect() as c:
            assert c.execute(text("SELECT id FROM devices")).scalars().all() == ["kept"]
            assert (
                c.execute(text("SELECT to_regclass('public.added')")).scalar() is None
            )
        assert "PGPASSWORD" not in (backup / "database.sql").read_text()
        engine.dispose()
    finally:
        server.cleanup()
