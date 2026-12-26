"""In-app updates with real local git repositories and a simulated Docker host.

No network, registry or Docker daemon is used.
"""

import json
import os
import shutil
import sqlite3
import subprocess
from pathlib import Path

import pytest

import updater
from test_app import login

GIT = shutil.which("git")


def marker(path):
    """Which version of the data a SQLite file holds."""
    with sqlite3.connect(path) as c:
        return c.execute("SELECT v FROM version").fetchone()[0]


def set_marker(path, value):
    with sqlite3.connect(path) as c:
        c.execute("UPDATE version SET v=?", (value,))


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

    def __init__(self, database, check_ok=True, lose_rows=False):
        self.calls = []
        self.lose_rows = lose_rows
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
            set_marker(self.database, "migrated")
            if self.lose_rows:
                with sqlite3.connect(self.database) as c:
                    c.execute("DELETE FROM users WHERE name='viewer'")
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
    with sqlite3.connect(database) as c:
        c.execute("CREATE TABLE version(v TEXT)")
        c.execute("INSERT INTO version VALUES('original')")
        c.execute("CREATE TABLE users(name TEXT)")
        c.execute("INSERT INTO users VALUES('admin'),('viewer')")
        c.execute("CREATE TABLE samples(stamp INT)")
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
    # The new version builds while the old one keeps running. Services stop
    # only for the copy and the restart.
    assert [c[0] for c in host.calls if c[0] in ("stop", "build", "up")] == [
        "build",
        "stop",
        "up",
    ]
    assert [s["name"] for s in run["steps"]][:5] == [
        "Check the update",
        "Download the new version",
        "Build the new version",
        "Stop services",
        "Back up database and key",
    ]
    (backup,) = (install["state"] / "backups").iterdir()
    assert marker(backup / "stratum.db") == "original"
    assert (backup / "key").read_text() == "fixture-key"
    assert marker(install["database"]) == "migrated"
    assert [s["state"] for s in run["steps"]] == ["passed"] * 8
    assert run["steps"][4]["detail"].endswith("2 rows in 1 table")
    assert run["steps"][-1] == {**run["steps"][-1], "name": "Verify data kept"}
    assert not any(c[:2] == ["docker", "run"] for c in host.calls)
    assert json.loads((backup / "manifest.json").read_text())["rows"] == {"users": 2}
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
    assert marker(install["database"]) == "original"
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
            if marker(install["database"]) == "original":
                return subprocess.CompletedProcess(argv, 0, '{"ok": true}', "")
        return result

    service.run_command = recover
    service.handle()
    assert service.status["run"]["state"] == "rolled back"
    assert service.status["run"]["steps"][-1]["state"] == "passed"
    assert len(calls) == 2
    assert marker(install["database"]) == "original"


def test_an_update_that_loses_rows_is_rolled_back(install):
    host = Host(install["database"], lose_rows=True)
    service = build(install, host)
    request(install["second"], service.folder)
    service.handle()
    run = service.status["run"]
    assert run["state"] == "rolled back", run
    assert "Rows are missing after the update: users" in run["error"]
    assert git(install["repo"], "rev-parse", "HEAD") == install["first"]
    with sqlite3.connect(install["database"]) as c:
        assert c.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 2


def test_a_damaged_database_stops_the_update_before_any_change(install):
    install["database"].write_bytes(b"not a database")
    host = Host(install["database"])
    service = build(install, host)
    request(install["second"], service.folder)
    service.handle()
    run = service.status["run"]
    assert run["state"] == "failed"
    assert git(install["repo"], "rev-parse", "HEAD") == install["first"]
    # The stopped services are started again.
    assert [c[0] for c in host.calls if c[0] in ("stop", "up")] == ["stop", "up"]


def test_a_failed_build_keeps_the_running_version_without_stopping_it(install):
    host = Host(install["database"])

    def broken(argv, **options):
        if (
            argv[0] != "git"
            and "build" in argv
            and git(install["repo"], "rev-parse", "HEAD") == install["second"]
        ):
            host.calls.append(["build"])
            raise updater.StepFailed("pip could not install a package")
        return host(argv, **options)

    service = build(install, host)
    service.run_command = broken
    request(install["second"], service.folder)
    service.handle()
    run = service.status["run"]
    assert run["state"] == "failed" and "pip" in run["error"]
    assert run["error"].startswith("The new version did not build")
    # The update is offered again so it can be retried.
    assert service.status["available"] == install["second"]
    # Nothing stopped and no backup was needed: the database was never touched.
    assert not any(c[0] == "stop" for c in host.calls)
    assert not (install["state"] / "backups").exists()
    assert git(install["repo"], "rev-parse", "HEAD") == install["first"]
    assert marker(install["database"]) == "original"


def test_a_refused_fetch_explains_the_token_and_offers_nothing(install):
    host = Host(install["database"])
    service = build(install, host)
    assert service.status["available"] == install["second"]

    def refused(argv, **options):
        if argv[0] == "git" and "fetch" in argv:
            raise updater.StepFailed(
                "fatal: could not read Username for 'https://github.com': terminal prompts disabled"
            )
        return host(argv, **options)

    service.run_command = refused
    (service.folder / "request.json").write_text(
        json.dumps({"id": "0123456789abcdef", "action": "check", "actor": "admin"})
    )
    service.handle()
    status = json.loads((service.folder / "status.json").read_text())
    assert status["available"] is None and status["commits"] == []
    assert status["checking"] is False and status["checked"]
    assert "GitHub refused the download" in status["reason"]
    assert "sudo ./stratumctl updates on" in status["reason"]
    assert "Username" not in status["reason"]


def test_plain_words_for_common_git_failures():
    repo, branch = "/opt/stratum", "codex/one-command"
    assert (
        updater.explain(
            "fatal: couldn't find remote ref codex/one-command", repo, branch
        )
        == "The update branch codex/one-command does not exist on GitHub"
    )
    assert "internet" in updater.explain(
        "fatal: unable to access 'https://github.com/x/y/': Could not resolve host: github.com",
        repo,
        branch,
    )
    assert "token" in updater.explain(
        "remote: Repository not found. fatal: repository 'https://x-access-token:abc@github.com/x/y/' not found",
        repo,
        branch,
    )
    assert "abc" not in updater.explain(
        "fatal: something else at https://x-access-token:abc@github.com/x", repo, branch
    )


def test_the_heartbeat_file_keeps_the_updater_running_during_long_steps(
    install, client
):
    import db
    import updates

    login(client)
    folder = db.root / "update"
    folder.mkdir()
    # The status file was last written long ago, as during a long build.
    (folder / "status.json").write_text(json.dumps({"heartbeat": db.now() - 600}))
    assert client.get("/system/update").json()["enabled"] is False
    service = updater.Updater(
        updater.Settings(state=db.root, repo=install["repo"]),
        runner=Host(install["database"]),
    )
    service.beat()
    assert (folder / "heartbeat").read_text().isdigit()
    assert updates.read_status()["enabled"] is True


def test_an_update_that_changes_the_updater_restarts_it(install):
    other = install["repo"].parent / "other"
    git(other, "pull", "-q", "origin", "main")
    newest = commit(other, "updater.py", "# new updater", "Change the updater")
    git(other, "push", "-q", "origin", "main")
    host = Host(install["database"])
    raw = []

    def record(argv, **options):
        raw.append(argv)
        if argv[:2] == ["docker", "inspect"] and "{{.Config.Image}}" in argv:
            return subprocess.CompletedProcess(argv, 0, "stratum-updater\n", "")
        return host(argv, **options)

    service = build(install, host)
    service.run_command = record
    assert service.status["available"] == newest
    request(newest, service.folder)
    service.handle()
    run = service.status["run"]
    assert run["state"] == "succeeded", run
    assert run["steps"][-1]["name"] == "Restart the updater"
    assert "restarts on its new code" in run["steps"][-1]["detail"]
    (helper,) = [c for c in raw if c[:2] == ["docker", "run"]]
    assert "stratum-updater" in helper
    assert helper[-4:] == ["up", "-d", "--no-deps", "updater"]


def test_a_restarted_updater_keeps_the_last_run_and_checks_once(install, monkeypatch):
    monkeypatch.setattr(updater.Updater, "start_heartbeat", lambda self: None)
    folder = install["state"] / "update"
    folder.mkdir()
    last = {"id": "1", "action": "apply", "state": "succeeded", "steps": []}
    (folder / "status.json").write_text(json.dumps({"run": last}))

    class Stop(Exception):
        pass

    def stop(seconds):
        raise Stop

    service = updater.Updater(
        install["settings"], runner=Host(install["database"]), fetch=page, sleep=stop
    )
    with pytest.raises(Stop):
        service.serve()
    status = json.loads((folder / "status.json").read_text())
    assert status["run"] == last
    # Checked on start even though automatic checks are off (check_hours=0).
    assert status["available"] == install["second"] and status["checked"]


def test_preferences_from_the_settings_page_override_defaults(install):
    service = build(install, Host(install["database"]))
    service.load_preferences()
    assert service.status["preferences"] == {"check_hours": 0, "keep": 5}
    (service.folder / "settings.json").write_text('{"check_hours": 24, "keep": 3}')
    service.load_preferences()
    assert service.s.check_hours == 24 and service.s.keep == 3
    # Anything outside the offered choices falls back to the defaults.
    (service.folder / "settings.json").write_text('{"check_hours": 1, "keep": 99}')
    service.load_preferences()
    assert service.status["preferences"] == {"check_hours": 0, "keep": 5}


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


def test_same_second_backups_sorted_by_time_before_commit(install, monkeypatch):
    service = build(install, Host(install["database"]))
    ticks = iter(
        [
            1_800_000_000_000_000_001,
            1_800_000_000_000_000_010,
            1_800_000_000_000_000_011,
        ]
    )
    monkeypatch.setattr(updater.time, "time_ns", lambda: next(ticks))
    first = service.backup("f" * 40)
    second = service.backup("a" * 40)
    third = service.backup("a" * 40)
    assert [b["name"] for b in service.list_backups()] == [
        third.name,
        second.name,
        first.name,
    ]
    service.s.keep = 2
    service.prune()
    assert third.exists() and second.exists() and not first.exists()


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


def test_backup_tools_keep_postgres_host_port_pairs_and_writer_policy():
    env = updater.pg_env(
        "postgresql+psycopg://user:p%40ss@/stratum?host=a:5433&host=b&host=[::1]:5434"
        "&target_session_attrs=read-write&sslmode=verify-full&connect_timeout=3"
    )
    assert env["PGHOST"] == "a,b,::1"
    assert env["PGPORT"] == "5433,,5434"
    assert env["PGTARGETSESSIONATTRS"] == "read-write"
    assert env["PGSSLMODE"] == "verify-full"
    assert env["PGCONNECT_TIMEOUT"] == "3"
    assert env["PGPASSWORD"] == "p@ss"


def test_api_queues_requests_for_platform_admins(client):
    import db

    login(client)
    assert client.get("/system/update").json()["enabled"] is False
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
    database = client.get("/system/update").json()["database"]
    assert (
        database["engine"] in ("sqlite", "postgresql") and database["migrations"] >= 12
    )
    assert "password" not in json.dumps(database).lower()
    saved = client.post("/system/update/settings", json={"check_hours": 24, "keep": 3})
    assert saved.json() == {"check_hours": 24, "keep": 3}
    assert json.loads((folder / "settings.json").read_text()) == saved.json()
    for bad in ({"check_hours": 1, "keep": 3}, {"check_hours": 6, "keep": 0}):
        assert client.post("/system/update/settings", json=bad).status_code == 422
    assert "change update settings" in client.get("/audit").text
    login(client, "viewer")
    assert (
        client.post(
            "/system/update/settings", json={"check_hours": 0, "keep": 1}
        ).status_code
        == 403
    )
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
        assert service.count_rows() == {"devices": 1}
        with engine.begin() as c:
            c.execute(text("CREATE TABLE users(name TEXT)"))
            c.execute(text("INSERT INTO users VALUES('a'),('b')"))
        assert service.count_rows() == {"users": 2, "devices": 1}
        engine.dispose()
    finally:
        server.cleanup()


# Rollback to an earlier version -------------------------------------------


class Follower(Host):
    """A host whose API also answers the connector follow-up after a rollback."""

    def __init__(self, database, requested=2):
        super().__init__(database)
        self.requested = requested

    def __call__(self, argv, **options):
        if argv[0] != "git" and "-c" in argv:
            self.calls.append(argv[argv.index("-p") + 2 :])
            out = json.dumps({"version": "ab" * 32, "requested": self.requested})
            return subprocess.CompletedProcess(argv, 0, out, "")
        return super().__call__(argv, **options)


@pytest.fixture
def history(tmp_path):
    """A branch with versions A (001), B (no schema change) and C (adds 002)."""
    if not GIT:
        pytest.skip("git is required")
    origin = tmp_path / "origin.git"
    subprocess.run(
        ["git", "init", "-q", "--bare", "-b", "main", str(origin)], check=True
    )
    repo = tmp_path / "repo"
    subprocess.run(["git", "clone", "-q", str(origin), str(repo)], check=True)
    git(repo, "checkout", "-q", "-b", "main")
    (repo / "001.sql").write_text("CREATE TABLE a(x INT);")
    git(repo, "add", "001.sql")
    a = commit(repo, "update_check.py", "print('{}')", "Version A")
    b = commit(repo, "notes.txt", "tuning", "Version B")
    c = commit(repo, "002.sql", "CREATE TABLE b(x INT);", "Version C")
    git(repo, "push", "-q", "origin", "main")
    state = tmp_path / "state"
    state.mkdir()
    database = state / "stratum.db"
    with sqlite3.connect(database) as db:
        db.execute("CREATE TABLE version(v TEXT)")
        db.execute("INSERT INTO version VALUES('at C')")
        db.execute("CREATE TABLE users(name TEXT)")
        db.execute("INSERT INTO users VALUES('admin'),('viewer')")
        db.execute("CREATE TABLE migrations(version TEXT PRIMARY KEY)")
        db.execute("INSERT INTO migrations VALUES('001.sql'),('002.sql')")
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
    return {"repo": repo, "state": state, "database": database, "settings": settings}, (
        a,
        b,
        c,
    )


def ask_rollback(folder, target, restore=False):
    folder.mkdir(exist_ok=True)
    (folder / "request.json").write_text(
        json.dumps(
            {
                "id": "fedcba9876543210",
                "action": "rollback",
                "commit": target,
                "restore": restore,
                "actor": "admin",
            }
        )
    )


def test_versions_list_what_a_rollback_does_to_the_database(history):
    install, (a, b, c) = history
    service = build(install, Follower(install["database"]))
    versions = {v["commit"]: v for v in service.status["versions"]}
    assert list(versions) == [b, a]
    assert versions[b]["undo"] == ["002"] and not versions[b]["allowed"]
    assert "no backup" in versions[b]["note"]
    # A version without the update checks can only be restored by hand.
    git(install["repo"], "rm", "-q", "update_check.py")
    git(
        install["repo"],
        "-c",
        "user.name=Lab",
        "-c",
        "user.email=lab@example.invalid",
        "commit",
        "-q",
        "-m",
        "Drop checks",
    )
    later = service.history(git(install["repo"], "rev-parse", "HEAD"))
    assert later[0]["commit"] == c and later[0]["allowed"]
    git(install["repo"], "reset", "-q", "--hard", c)


def test_rollback_without_schema_change_keeps_data_and_moves_connectors(history):
    install, (_, b, _) = history
    # B and C share a schema once C's migration is not applied yet.
    with sqlite3.connect(install["database"]) as db:
        db.execute("DELETE FROM migrations WHERE version='002.sql'")
    (install["repo"] / "002.sql").unlink()
    git(install["repo"], "rm", "-q", "--cached", "002.sql")
    git(
        install["repo"],
        "-c",
        "user.name=Lab",
        "-c",
        "user.email=lab@example.invalid",
        "commit",
        "-q",
        "-m",
        "Version D",
    )
    d = git(install["repo"], "rev-parse", "HEAD")
    git(install["repo"], "push", "-q", "origin", "main")
    host = Follower(install["database"])
    service = build(install, host)
    choice = next(v for v in service.status["versions"] if v["commit"] == b)
    assert choice["allowed"] and choice["undo"] == []
    ask_rollback(service.folder, b)
    service.handle()
    run = service.status["run"]
    assert run["action"] == "rollback" and run["state"] == "succeeded", (
        run.get("error"),
        run["steps"],
    )
    assert git(install["repo"], "rev-parse", "HEAD") == b
    assert marker(install["database"]) == "at C"
    names = [s["name"] for s in run["steps"]]
    assert "Restore the earlier database" not in names
    assert names[-1] == "Bring Stratum Sensors to this version"
    assert "Asked 2 Stratum Sensors" in run["steps"][-1]["detail"]
    # A safety backup of the newer version is kept, and going forward is offered.
    (backup,) = (install["state"] / "backups").iterdir()
    manifest = json.loads((backup / "manifest.json").read_text())
    assert manifest["commit"] == d and manifest["migrations"] == ["001.sql"]
    assert service.status["available"] == d


def test_rollback_past_a_migration_needs_a_backup_and_confirmation(history):
    install, (_, b, c) = history
    repo = install["repo"]
    # Install B first, then update to C through the updater, which backs up B's schema.
    git(repo, "reset", "-q", "--hard", b)
    with sqlite3.connect(install["database"]) as db:
        db.execute("DELETE FROM migrations WHERE version='002.sql'")
        db.execute("UPDATE version SET v='at B'")
    host = Follower(install["database"])
    service = build(install, host)
    request(c, service.folder)
    service.handle()
    assert service.status["run"]["state"] == "succeeded"
    with sqlite3.connect(install["database"]) as db:
        db.execute("INSERT INTO migrations VALUES('002.sql')")
        db.execute("INSERT INTO users VALUES('added after update')")
    service.check()
    choice = next(v for v in service.status["versions"] if v["commit"] == b)
    assert choice["allowed"] and choice["undo"] == ["002"] and choice["backup"]

    # Without confirmation nothing stops and nothing changes.
    host.calls.clear()
    ask_rollback(service.folder, b)
    service.handle()
    run = service.status["run"]
    assert run["state"] == "failed" and "Confirm restoring a backup" in run["error"]
    assert not any(c[0] == "stop" for c in host.calls)
    assert git(repo, "rev-parse", "HEAD") == c

    ask_rollback(service.folder, b, restore=True)
    service.handle()
    run = service.status["run"]
    assert run["state"] == "succeeded", run
    assert git(repo, "rev-parse", "HEAD") == b
    assert marker(install["database"]) == "at B"
    with sqlite3.connect(install["database"]) as db:
        assert db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 2
        assert [r[0] for r in db.execute("SELECT version FROM migrations")] == [
            "001.sql"
        ]
    names = [s["name"] for s in run["steps"]]
    assert names.index("Back up database and key") < names.index(
        "Restore the earlier database"
    )
    # The newer data stays in the safety backup.
    newest = service.list_backups()[0]
    with sqlite3.connect(
        install["state"] / "backups" / newest["name"] / "stratum.db"
    ) as db:
        assert db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 3


def test_rollback_without_a_matching_backup_changes_nothing(history):
    install, (_, b, c) = history
    host = Follower(install["database"])
    service = build(install, host)
    # Skip the API's check to prove the updater refuses on its own.
    service.status["versions"][0]["allowed"] = True
    ask_rollback(service.folder, b, restore=True)
    service.handle()
    run = service.status["run"]
    assert run["state"] == "failed"
    assert "no backup from before them" in run["error"]
    assert not any(c[0] == "stop" for c in host.calls)
    assert not (install["state"] / "backups").exists()
    assert git(install["repo"], "rev-parse", "HEAD") == c


def test_a_rollback_that_fails_its_checks_returns_to_the_current_version(history):
    install, (_, b, _) = history
    with sqlite3.connect(install["database"]) as db:
        db.execute("DELETE FROM migrations WHERE version='002.sql'")
    git(install["repo"], "reset", "-q", "--hard", b)
    (install["repo"] / "later.txt").write_text("x")
    commit(install["repo"], "later.txt", "x", "Version D")
    d = git(install["repo"], "rev-parse", "HEAD")
    host = Follower(install["database"])
    service = build(install, host)
    calls = []

    def flaky(argv, **options):
        result = host(argv, **options)
        if argv[0] != "git" and "update_check.py" in argv:
            calls.append(argv)
            if len(calls) == 1:  # the earlier version fails its database check
                return subprocess.CompletedProcess(argv, 1, '{"ok": false}', "")
        return result

    service.run_command = flaky
    ask_rollback(service.folder, b)
    service.handle()
    run = service.status["run"]
    assert run["state"] == "rolled back", run
    assert git(install["repo"], "rev-parse", "HEAD") == d
    assert run["steps"][-1]["name"] == "Health checks after undoing"


def test_api_queues_rollbacks_only_for_offered_versions(client):
    import db

    login(client)
    folder = db.root / "update"
    folder.mkdir()
    keep, restore, blocked = "a" * 40, "b" * 40, "c" * 40
    (folder / "status.json").write_text(
        json.dumps(
            {
                "heartbeat": db.now(),
                "run": None,
                "versions": [
                    {"commit": keep, "undo": [], "allowed": True},
                    {"commit": restore, "undo": ["031"], "allowed": True},
                    {
                        "commit": blocked,
                        "undo": ["031"],
                        "allowed": False,
                        "note": "No backup",
                    },
                ],
            }
        )
    )
    post = lambda body: client.post("/system/update/rollback", json=body)
    assert post({"commit": "d" * 40}).status_code == 409
    refused = post({"commit": blocked, "restore": True})
    assert refused.status_code == 409 and refused.json()["detail"] == "No backup"
    assert post({"commit": restore}).status_code == 409
    assert post({"commit": restore, "restore": True}).is_success
    queued = json.loads((folder / "request.json").read_text())
    assert queued["action"] == "rollback" and queued["restore"] is True
    assert post({"commit": keep}).status_code == 409  # one task at a time
    assert "request rollback" in client.get("/audit").text
    login(client, "viewer")
    assert post({"commit": keep}).status_code == 403


# System backups (system_backup.py, run by ./stratumctl) ---------------------


@pytest.fixture
def system(tmp_path, monkeypatch):
    """A migrated SQLite install with a key in .env and a connector identity."""
    from cryptography.fernet import Fernet

    import system_backup
    from test_deploy import populated

    key = Fernet.generate_key().decode()
    monkeypatch.setenv("STRATUM_KEY", key)
    monkeypatch.delenv("KUBERNETES_SERVICE_HOST", raising=False)
    state = tmp_path / "state"
    (state / "connector-pki" / "hub").mkdir(parents=True)
    (state / "connector-pki" / "ca.key").write_text("fixture ca key")
    (state / "connector-pki" / "hub" / "cert.pem").write_text("fixture cert")
    repo = tmp_path / "repo"
    repo.mkdir()
    for path in Path(__file__).parent.glob("[0-9][0-9][0-9].sql"):
        shutil.copy(path, repo / path.name)
    (repo / ".env").write_text(f"STRATUM_KEY='{key}'\n")
    (repo / "connector-secrets").mkdir()
    (repo / "connector-secrets" / "note").write_text("host file")
    url = f"sqlite:///{state}/stratum.db"
    populated(url, key)
    monkeypatch.setenv("STATE", str(state))
    monkeypatch.setenv("STRATUM_REPO", str(repo))
    monkeypatch.setenv("STRATUM_BACKUP_DIR", str(tmp_path / "backups"))
    monkeypatch.setenv("DATABASE_URL", url)
    monkeypatch.setenv("STRATUM_CREDENTIALS", str(tmp_path / "no-credentials"))
    return {"state": state, "repo": repo, "key": key, "up": system_backup.service()}


def test_preflight_requires_the_database_and_valid_checksums(system):
    import system_backup

    target = system_backup.create(system["up"], "manual", "a" * 40)
    check = ["check-restore", target.name]
    assert system_backup.main(check) == 0
    original = (system["state"] / "stratum.db").read_bytes()
    (target / "stratum.db").write_bytes(b"incomplete")
    assert system_backup.main(check) == 1
    manifest = json.loads((target / "manifest.json").read_text())
    del manifest["files"]["stratum.db"]
    (target / "manifest.json").write_text(json.dumps(manifest))
    assert system_backup.main(check) == 1
    assert system_backup.main(["restore", target.name]) == 1
    assert (system["state"] / "stratum.db").read_bytes() == original


def test_system_backup_manifest_files_and_verification(system):
    import system_backup

    up = system["up"]
    target = system_backup.create(up, "manual", "a" * 40, "sha256:img")
    manifest = json.loads((target / "manifest.json").read_text())
    migrations = sorted(p.name for p in system["repo"].glob("*.sql"))
    assert manifest["format"] == 2 and manifest["kind"] == "manual"
    assert manifest["commit"] == "a" * 40 and manifest["image"] == "sha256:img"
    assert manifest["migrations"] == migrations
    assert manifest["tables"]["devices"] == 1 and manifest["tables"]["users"] == 1
    assert manifest["key_source"] == "env"
    assert manifest["key_fingerprint"] == updater.fingerprint(system["key"].encode())
    assert manifest["identity"] == ["host/connector-secrets", "state/connector-pki"]
    assert set(manifest["files"]) == {"stratum.db", "key", "identity.tar", "env"}
    assert stat_mode(target) == 0o700
    assert all(stat_mode(p) == 0o600 for p in target.iterdir())
    # The key itself is never in the manifest.
    assert system["key"] not in (target / "manifest.json").read_text()

    result = system_backup.verify(up, target)
    assert result["ok"] and "key decrypts a stored credential" in result["checks"]
    assert not list(up.backups.glob(".verify-*"))

    # A manifest that promises other rows does not verify.
    manifest["tables"]["devices"] = 2
    (target / "manifest.json").write_text(json.dumps(manifest))
    with pytest.raises(updater.StepFailed, match="Row counts differ"):
        system_backup.verify(up, target)
    # Nor does a changed file.
    with open(target / "stratum.db", "ab") as stream:
        stream.write(b"x")
    with pytest.raises(updater.StepFailed, match="checksum"):
        system_backup.verify(up, target)


def stat_mode(path):
    import stat as stat_module

    return stat_module.S_IMODE(path.stat().st_mode)


def test_system_restore_brings_back_rows_and_identity(system):
    import system_backup

    up = system["up"]
    target = system_backup.create(up, "manual", "b" * 40)
    with sqlite3.connect(system["state"] / "stratum.db") as c:
        c.execute("DELETE FROM devices")
    shutil.rmtree(system["state"] / "connector-pki")
    shutil.rmtree(system["repo"] / "connector-secrets")
    system_backup.restore(up, target)
    with sqlite3.connect(system["state"] / "stratum.db") as c:
        assert c.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 1
    assert (
        system["state"] / "connector-pki" / "ca.key"
    ).read_text() == "fixture ca key"
    # The key came from .env, so no key file is written into the state volume,
    # and files on the host are reported, never written.
    assert not (system["state"] / "key").exists()
    assert not (system["repo"] / "connector-secrets").exists()
    assert "Rows are missing" not in up.kept(
        json.loads((target / "manifest.json").read_text())["rows"]
    )


def test_restore_is_refused_across_migrations_and_keys(system, monkeypatch, capsys):
    from cryptography.fernet import Fernet

    import system_backup

    up = system["up"]
    target = system_backup.create(up, "manual", "c" * 40)
    before = (system["state"] / "stratum.db").read_bytes()

    # This release ships a migration the backup predates: roll the code back too.
    (system["repo"] / "999.sql").write_text("SELECT 1;")
    with pytest.raises(system_backup.Refused) as refused:
        system_backup.restore(up, target)
    assert refused.value.code == system_backup.OLDER
    assert "999.sql" in str(refused.value) and "--with-code" in str(refused.value)
    assert system_backup.main(["check-restore", target.name]) == system_backup.OLDER
    assert capsys.readouterr().out.strip() == "c" * 40
    # Only an upgrade rollback, which moves the code back next, accepts it.
    assert system_backup.main(["applied"]) == 0
    applied = capsys.readouterr().out.split()
    assert "999.sql" not in applied and applied == sorted(applied) and applied

    # A backup with a migration this release lacks: move the code forward first.
    (system["repo"] / "999.sql").unlink()
    last = max(system["repo"].glob("*.sql"))
    last.unlink()
    with pytest.raises(system_backup.Refused) as refused:
        system_backup.restore(up, target)
    assert refused.value.code == system_backup.NEWER and last.name in str(refused.value)
    shutil.copy(Path(__file__).parent / last.name, last)

    # A different STRATUM_KEY in .env would leave credentials undecryptable.
    monkeypatch.setenv("STRATUM_KEY", Fernet.generate_key().decode())
    with pytest.raises(system_backup.Refused, match="differs"):
        system_backup.restore(up, target)
    assert system_backup.main(["restore", target.name]) == system_backup.REFUSED
    assert system_backup.main(["check-restore", target.name]) == system_backup.REFUSED
    # Nothing was touched by the refusals.
    assert (system["state"] / "stratum.db").read_bytes() == before

    monkeypatch.setenv("STRATUM_KEY", system["key"])
    assert system_backup.main(["check-restore", target.name]) == 0
    (system["repo"] / "999.sql").write_text("SELECT 1;")
    assert system_backup.main(["restore", "--allow-older", target.name]) == 0


def test_backup_retention_by_kind(system):
    import system_backup

    up = system["up"]
    made = [
        system_backup.create(up, kind, "d" * 40)
        for kind in ("scheduled", "scheduled", "manual", "scheduled", "pre-upgrade")
    ]
    removed = system_backup.prune(up, 2, ("scheduled",))
    assert removed == [made[0].name]
    assert {p.name for p in up.backups.iterdir() if not p.name.startswith(".")} == {
        m.name for m in made[1:]
    }


@pytest.mark.skipif(
    os.getenv("STRATUM_TEST_POSTGRES") != "1", reason="PostgreSQL tests"
)
def test_postgres_system_backup_verifies_in_a_throwaway_database(tmp_path, monkeypatch):
    import pgserver
    from cryptography.fernet import Fernet
    from sqlalchemy import create_engine, text
    from sqlalchemy.engine import make_url

    import system_backup
    from test_deploy import populated

    server = pgserver.get_server(tmp_path / "pg", cleanup_mode="stop")
    try:
        bin_dir = Path(pgserver.__file__).parent / "pginstall" / "bin"
        if bin_dir.exists():
            monkeypatch.setenv("PATH", str(bin_dir) + os.pathsep + os.environ["PATH"])
        base = server.get_uri().replace("postgresql://", "postgresql+psycopg://", 1)
        admin = create_engine(base, isolation_level="AUTOCOMMIT")
        with admin.connect() as c:
            c.execute(text("CREATE DATABASE live"))
            c.execute(text("CREATE DATABASE verify"))
        admin.dispose()

        def url(name):
            return (
                make_url(base).set(database=name).render_as_string(hide_password=False)
            )

        key = Fernet.generate_key().decode()
        monkeypatch.setenv("STRATUM_KEY", key)
        populated(url("live"), key)
        state = tmp_path / "state"
        state.mkdir()
        repo = tmp_path / "repo"
        repo.mkdir()
        for path in Path(__file__).parent.glob("[0-9][0-9][0-9].sql"):
            shutil.copy(path, repo / path.name)
        monkeypatch.setenv("STATE", str(state))
        monkeypatch.setenv("STRATUM_REPO", str(repo))
        monkeypatch.setenv("STRATUM_BACKUP_DIR", str(tmp_path / "backups"))
        monkeypatch.setenv("DATABASE_URL", url("live"))
        up = system_backup.service()
        target = system_backup.create(up, "pre-upgrade", "e" * 40)
        manifest = json.loads((target / "manifest.json").read_text())
        assert manifest["database"] == "postgresql"
        assert manifest["tables"]["devices"] == 1 and manifest["tables"]["audit"] >= 1
        assert manifest["migrations"] == sorted(p.name for p in repo.glob("*.sql"))

        # A live peer can keep writing even during a same-schema upgrade.
        live = create_engine(url("live"))
        with live.begin() as c:
            c.execute(text("UPDATE ha_lease SET expires=4102444800 WHERE id=1"))
            c.execute(text("CREATE TABLE peer_data (id int)"))
        with pytest.raises(system_backup.StepFailed):
            system_backup.restore(up, target)
        with live.begin() as c:
            assert c.execute(text("SELECT COUNT(*) FROM peer_data")).scalar() == 0
            c.execute(text("UPDATE ha_lease SET expires=0 WHERE id=1"))
        live.dispose()

        result = system_backup.verify(up, target, url("verify"))
        assert "key decrypts a stored credential" in result["checks"]
        engine = create_engine(url("verify"))
        with engine.begin() as c:
            c.execute(text("CREATE TABLE keep_me (id int)"))
        with pytest.raises(system_backup.StepFailed):
            system_backup.verify(up, target, url("verify"))
        with engine.connect() as c:
            assert c.execute(text("SELECT COUNT(*) FROM keep_me")).scalar() == 0
            assert c.execute(text("SELECT COUNT(*) FROM samples")).scalar() == 2500
        engine.dispose()

        # A schema newer than the backup is refused before anything changes.
        (repo / "999.sql").write_text("SELECT 1;")
        with pytest.raises(system_backup.Refused):
            system_backup.restore(up, target)
        (repo / "999.sql").unlink()
        live = create_engine(url("live"))
        with live.begin() as c:
            c.execute(text("DELETE FROM samples"))
            c.execute(text("DELETE FROM devices"))
        live.dispose()
        system_backup.restore(up, target)
        live = create_engine(url("live"))
        with live.connect() as c:
            assert c.execute(text("SELECT COUNT(*) FROM devices")).scalar() == 1
        live.dispose()
    finally:
        server.cleanup()


def test_scheduled_backups_name_the_checkout_release(system):
    import system_backup

    if not GIT:
        pytest.skip("git is required")
    repo = system["repo"]
    subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)
    head = commit(repo, "marker", "x", "Release")
    assert system_backup.checkout_commit(repo) == head
    target = system_backup.create(system["up"], "scheduled")
    assert json.loads((target / "manifest.json").read_text())["commit"] == head
    subprocess.run(["git", "-C", str(repo), "pack-refs", "--all"], check=True)
    assert system_backup.checkout_commit(repo) == head


def test_backup_folder_is_private_and_identity_restore_is_contained(system):
    import io
    import tarfile

    import system_backup

    up = system["up"]
    assert not up.backups.exists()
    target = system_backup.create(up, "manual", "e" * 40)
    # The folder that lists backups is as private as the backups in it.
    assert stat_mode(up.backups) == 0o700
    output = target.parent.parent / "outside"
    output.write_text("keep")
    (system["state"] / "unrelated").write_text("keep")
    # A tampered identity archive: an empty top folder, a traversal and a
    # folder this code never saves. None of it may clear or write the volume.
    with tarfile.open(target / "identity.tar", "w") as archive:
        for name, kind in (
            ("state", tarfile.DIRTYPE),
            ("state/", tarfile.DIRTYPE),
            ("state/../outside", tarfile.REGTYPE),
            ("state/unrelated", tarfile.REGTYPE),
            ("state/connector-pki/ca.key", tarfile.REGTYPE),
        ):
            info = tarfile.TarInfo(name)
            info.type = kind
            data = b"forged" if kind == tarfile.REGTYPE else b""
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data) if data else None)
    manifest = json.loads((target / "manifest.json").read_text())
    manifest["files"]["identity.tar"] = updater.digest(target / "identity.tar")
    (target / "manifest.json").write_text(json.dumps(manifest))
    system_backup.restore(up, target)
    assert (system["state"] / "stratum.db").exists()
    assert (system["state"] / "unrelated").read_text() == "keep"
    assert output.read_text() == "keep"
    assert (system["state"] / "connector-pki" / "ca.key").read_text() == "forged"


def test_restore_of_a_legacy_backup_checks_its_key_file(system, monkeypatch):
    from cryptography.fernet import Fernet

    import system_backup

    up = system["up"]
    target = system_backup.create(up, "manual", "f" * 40)
    # Format 1 backups (in-console updater) hold a key file but no fingerprint.
    manifest = json.loads((target / "manifest.json").read_text())
    for name in ("key_fingerprint", "key_source", "format"):
        manifest.pop(name)
    (target / "manifest.json").write_text(json.dumps(manifest))
    before = (system["state"] / "stratum.db").read_bytes()
    monkeypatch.setenv("STRATUM_KEY", Fernet.generate_key().decode())
    with pytest.raises(system_backup.Refused, match="differs"):
        system_backup.restore(up, target)
    assert (system["state"] / "stratum.db").read_bytes() == before
    monkeypatch.setenv("STRATUM_KEY", system["key"])
    system_backup.restore(up, target)


def test_key_check_skips_devices_without_a_sign_in(client):
    """A UniFi, FortiGate or Meraki member keeps "-" for a sign-in. It may be the first row."""
    import db
    import update_check

    with db.engine.begin() as c:
        db.run(c, "INSERT INTO sites(tenant,name) VALUES('default','Lab')")

    def add(uid, secret, parent=None):
        with db.engine.begin() as c:
            db.run(
                c,
                """INSERT INTO devices(id,name,address,site,tenant,collector,secret,platform,parent,member)
                VALUES(:i,:i,:i,'Lab','default','local',:s,'unifi',:p,:m)""",
                i=uid,
                s=secret,
                p=parent,
                m=uid if parent else None,
            )

    def answer():
        done = update_check.verify()
        return done["ok"], done.get("error")

    assert answer() == (True, None)
    add("first", "-")
    assert answer() == (True, None)
    add("console", db.vault().encrypt(b"[]").decode())
    add("member", "-", "console")
    assert answer() == (True, None)
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET secret='not-this-key' WHERE id='console'")
    assert answer() == (False, "InvalidToken")


def test_a_dump_of_pg_dump_17_restores_on_an_older_server(tmp_path):
    dump = tmp_path / "database.sql"
    head = b"--\n-- PostgreSQL database dump\n--\n\nSET lock_timeout = 0;\n"
    rest = b"SET client_encoding = 'UTF8';\n" + b"-- data\n" * 2000
    dump.write_bytes(head + b"SET transaction_timeout = 0;\n" + rest)
    updater.portable_dump(dump)
    written = dump.read_bytes()
    assert written.startswith(head + b"-- ") and written.endswith(b"\n" + rest)
    assert b"\nSET transaction_timeout" not in written
    # Nothing to change: a dump of an older pg_dump stays as it is.
    dump.write_bytes(head + rest)
    updater.portable_dump(dump)
    assert dump.read_bytes() == head + rest
