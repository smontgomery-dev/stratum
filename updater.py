"""In-app update service for Docker Compose installations.

Runs in its own opt-in container (Compose profile "updater") with the project
checkout and the Docker socket. The API only queues requests in the shared
state volume. Every command here is a fixed argument list: nothing from a
request or a repository is executed by a shell.

An update fast-forwards the checkout to the configured branch, stops the
services, backs up the database and key, rebuilds and starts them, then runs a
series of health checks. If any step after the backup fails, the database,
key and code are restored and the previous version is started again.

A rollback moves the checkout back to an earlier version on the same branch
with the same safeguards. When the earlier version predates database
migrations that are applied now, it restores a backup taken at that schema,
and only after the administrator confirmed losing what changed since. Without
such a backup it refuses before anything stops.
"""

import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

COMMIT = re.compile(r"^[0-9a-f]{40}$")
SERVICES = ("api", "worker", "hub")
CREDENTIALS = re.compile(r"(\w+://)[^/@\s]+@")
# Tables whose rows an update must never lose. Samples and observations are
# left out because retention prunes them while the new version runs.
DURABLE = (
    "users",
    "organizations",
    "sites",
    "memberships",
    "devices",
    "site_connectors",
    "remote_sites",
    "audit",
)
# Choices an administrator can make on the Settings page.
CHECK_CHOICES = (0, 6, 24, 168)
KEEP_CHOICES = range(1, 21)
MIGRATION = re.compile(r"^[0-9]{3}\.sql$")
# Earlier versions offered for rollback, newest first.
HISTORY = 25
# A separate heartbeat file is refreshed this often by a background thread, so
# the Settings page knows the updater is alive during a long build or backup.
HEARTBEAT_SECONDS = 5
# Files whose change means the updater itself must restart on its new version.
SELF = (
    "updater.py",
    "system_backup.py",
    "Dockerfile.updater",
    "requirements-updater.lock",
)
# What git says when GitHub refuses a private repository without a token.
REFUSED = (
    "could not read username",
    "could not read password",
    "authentication failed",
    "terminal prompts disabled",
    "invalid username or password",
    "repository not found",
    "error: 403",
    "error: 401",
    "permission denied (publickey)",
)
OFFLINE = (
    "could not resolve host",
    "failed to connect",
    "connection timed out",
    "operation timed out",
    "network is unreachable",
    "connection refused",
)
# Runs inside the rolled-back API container so connectors converge on the code
# central runs now. Versions without automatic connector updates fail the
# import and the step says so. Fixed text: nothing from a request is added.
FOLLOW = """
import json, db, connector_release
if not connector_release.enabled():
    print(json.dumps({"disabled": True}))
    raise SystemExit
version = connector_release.version()
try:  # launcher API 2 connectors run a larger release (2026-12-19 and later)
    second = connector_release.version(2)
except TypeError:
    second = version
with db.engine.begin() as c:
    count = db.run(
        c,
        "UPDATE site_connectors SET update_requested=:t WHERE revoked IS NULL "
        "AND certificate IS NOT NULL AND runtime_kind IS NOT NULL "
        "AND (code_version IS NULL OR (COALESCE(runtime_api,0)<2 AND code_version<>:v) "
        "OR (COALESCE(runtime_api,0)>=2 AND code_version<>:w))",
        t=db.now(),
        v=version,
        w=second,
    ).rowcount
print(json.dumps({"version": version, "requested": count}))
"""


class StepFailed(Exception):
    pass


def redact(text):
    # Strip credentials from URLs and keep error text short.
    return CREDENTIALS.sub(r"\1", str(text or "")).strip()[-400:]


def now():
    return int(time.time())


def explain(text, repo, branch):
    """Turn a git failure into one sentence an administrator can act on."""
    detail = redact(text)
    lower = detail.lower()
    if any(k in lower for k in REFUSED):
        return (
            "GitHub refused the download. The repository is private and the server has "
            f"no working read-only token. On the server run: cd {repo} && sudo "
            "./stratumctl updates on"
        )
    if "couldn't find remote ref" in lower or "could not find remote ref" in lower:
        return f"The update branch {branch} does not exist on GitHub"
    if any(k in lower for k in OFFLINE):
        return "Could not reach GitHub. Check the server's internet connection and DNS"
    return detail


def run_command(argv, *, cwd=None, env=None, user=None, timeout=900, check=True):
    """Run a fixed argument list. Never a shell."""
    options = {}
    if user is not None and is_root():
        options = {"user": user[0], "group": user[1], "extra_groups": []}
    try:
        done = subprocess.run(
            argv,
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            **options,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise StepFailed(
            f"{argv[0]} {argv[1] if len(argv) > 1 else ''}: {type(exc).__name__}"
        )
    if check and done.returncode:
        raise StepFailed(
            redact(done.stderr or done.stdout) or f"{argv[0]} exited {done.returncode}"
        )
    return done


def http_get(url, timeout=5):
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            return response.status, response.read(65536)
    except urllib.error.HTTPError as exc:
        return exc.code, b""
    except (OSError, ValueError):
        return None, b""


def database_in_use(state: Path, url: str) -> str:
    """The database Stratum keeps its data in: the external one chosen in
    Settings > Database (state/database.json, encrypted with the installation
    key) when there is one, else DATABASE_URL. Backups and restores follow it."""
    try:
        chosen = json.loads((state / "database.json").read_text())["url"]
        key = (
            os.getenv("STRATUM_KEY", "").strip() or (state / "key").read_text().strip()
        )
        from cryptography.fernet import Fernet

        return Fernet(key.encode()).decrypt(chosen.encode()).decode()
    except Exception:  # noqa: BLE001 - no choice made, or no key: DATABASE_URL
        return url


@dataclass
class Settings:
    state: Path = field(default_factory=lambda: Path(os.getenv("STATE", "/state")))
    repo: Path = field(default_factory=lambda: Path(os.getenv("STRATUM_REPO", "/repo")))
    branch: str = field(
        default_factory=lambda: os.getenv("STRATUM_UPDATE_BRANCH", "main")
    )
    remote: str = field(
        default_factory=lambda: os.getenv("STRATUM_UPDATE_REMOTE", "origin")
    )
    api: str = field(
        default_factory=lambda: os.getenv("API_URL", "http://api:8000").rstrip("/")
    )
    database: str = field(
        default_factory=lambda: database_in_use(
            Path(os.getenv("STATE", "/state")),
            os.getenv("DATABASE_URL", "sqlite:////state/stratum.db"),
        )
    )
    project: str = field(
        default_factory=lambda: os.getenv("STRATUM_COMPOSE_PROJECT", "")
    )
    keep: int = field(
        default_factory=lambda: int(os.getenv("STRATUM_UPDATE_KEEP", "5"))
    )
    check_hours: float = field(
        default_factory=lambda: float(os.getenv("STRATUM_UPDATE_CHECK_HOURS", "6"))
    )
    health_timeout: int = 240
    health_interval: float = 5.0
    health_passes: int = 3
    # Where backups are kept. Default: the backups folder in the state volume.
    backups: Path | None = None


class Updater:
    def __init__(
        self, settings=None, runner=run_command, fetch=http_get, sleep=time.sleep
    ):
        self.s = settings or Settings()
        self.run_command = runner
        self.fetch = fetch
        self.sleep = sleep
        self.folder = self.s.state / "update"
        self.backups = self.s.backups or self.s.state / "backups"
        self.status: dict[str, Any] = {
            "branch": self.s.branch,
            # The install folder, for the server commands the page shows.
            "folder": str(self.s.repo),
            "commits": [],
            "backups": [],
        }
        self.last_check = 0.0
        self.defaults = {"check_hours": self.s.check_hours, "keep": self.s.keep}

    # Status shared with the API through the state volume.
    def save(self):
        if not self.folder.exists():
            self.folder.mkdir(parents=True)
            # The API queues requests here, so the folder belongs to the state volume's owner.
            if is_root():
                owner = self.s.state.stat()
                os.chown(self.folder, owner.st_uid, owner.st_gid)  # type: ignore[attr-defined,unused-ignore]
        self.status["heartbeat"] = now()
        self.status["backups"] = self.list_backups()
        temporary = self.folder / ".status.tmp"
        temporary.write_text(json.dumps(self.status))
        temporary.chmod(0o644)
        os.replace(temporary, self.folder / "status.json")

    def step(self, name, action):
        entry = {"name": name, "state": "running", "started": now()}
        self.status["run"]["steps"].append(entry)
        self.save()
        try:
            detail = action()
        except StepFailed as exc:
            entry.update(state="failed", finished=now(), detail=redact(exc))
            self.save()
            raise
        entry.update(state="passed", finished=now())
        if detail:
            entry["detail"] = redact(detail)
        self.save()

    # Git runs as the owner of the checkout so files keep their ownership.
    def git(self, *args, check=True):
        info = self.s.repo.stat()
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": "/tmp",
            "GIT_TERMINAL_PROMPT": "0",
        }
        if os.getenv("GIT_SSH_COMMAND"):
            env["GIT_SSH_COMMAND"] = os.environ["GIT_SSH_COMMAND"]
        done = self.run_command(
            ["git", "-C", str(self.s.repo), *args],
            env=env,
            user=(info.st_uid, info.st_gid),
            timeout=300,
            check=check,
        )
        return done.stdout.strip()

    def compose(self, *args, timeout=1800, check=True):
        return self.run_command(
            [
                "docker",
                "compose",
                "--project-directory",
                str(self.s.repo),
                "-p",
                self.project(),
                *args,
            ],
            cwd=str(self.s.repo),
            # compose.yaml uses ${PWD} for the checkout. Match the host path.
            env={**os.environ, "PWD": str(self.s.repo)},
            timeout=timeout,
            check=check,
        ).stdout

    def project(self):
        if not self.s.project:
            # Compose labels the updater's own container with the project name.
            label = '{{ index .Config.Labels "com.docker.compose.project" }}'
            self.s.project = self.run_command(
                ["docker", "inspect", "--format", label, os.getenv("HOSTNAME", "")],
                timeout=30,
            ).stdout.strip()
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", self.s.project or ""):
            raise StepFailed("Compose project name unavailable")
        return self.s.project

    def current(self):
        head = self.git("rev-parse", "HEAD")
        subject = self.git("log", "-1", "--format=%s%x1f%ct", head)
        text, _, stamp = subject.partition("\x1f")
        return {"commit": head, "subject": text[:200], "stamp": int(stamp or 0)}

    def beat(self):
        """Refresh the heartbeat file. Safe to call from another thread."""
        try:
            temporary = self.folder / ".heartbeat.tmp"
            temporary.write_text(str(now()))
            temporary.chmod(0o644)
            os.replace(temporary, self.folder / "heartbeat")
        except OSError:
            pass

    def start_heartbeat(self):
        def loop():
            while True:
                self.beat()
                time.sleep(HEARTBEAT_SECONDS)

        threading.Thread(target=loop, name="heartbeat", daemon=True).start()

    def check(self):
        """Fetch the update branch and list what an update would bring.

        A failure clears the offered update and says why in plain words, so
        the Settings page never offers a version it could not confirm.
        """
        self.status["current"] = self.current()
        # Earlier versions need no network, so they are listed even if fetch fails.
        self.status["versions"] = self.history(self.status["current"]["commit"])
        remote_url = self.git("remote", "get-url", self.s.remote, check=False)
        self.status["source"] = redact(remote_url) + " · " + self.s.branch
        self.status["checking"] = True
        self.save()
        try:
            self.git("fetch", "--quiet", "--no-tags", self.s.remote, self.s.branch)
            target = self.git("rev-parse", "FETCH_HEAD")
        except StepFailed as exc:
            reason = explain(exc, self.s.repo, self.s.branch)
            self.status.update(
                checking=False,
                checked=now(),
                available=None,
                commits=[],
                reason=reason,
            )
            self.last_check = time.time()
            self.save()
            raise StepFailed(reason) from exc
        head = self.status["current"]["commit"]
        self.status["checking"] = False
        self.status["checked"] = now()
        self.status["available"] = None
        self.status["commits"] = []
        self.status["reason"] = ""
        if target == head:
            self.status["reason"] = "up to date"
        elif self.is_ancestor(head, target):
            log = self.git(
                "log",
                "--format=%H%x1f%an%x1f%ct%x1f%s",
                "-n",
                "50",
                f"{head}..{target}",
            )
            self.status["available"] = target
            self.status["commits"] = [
                dict(
                    zip(("commit", "author", "stamp", "subject"), line.split("\x1f", 3))
                )
                for line in log.splitlines()
                if line.count("\x1f") == 3
            ]
            for item in self.status["commits"]:
                item["stamp"] = int(item["stamp"] or 0)
                item["subject"] = item["subject"][:200]
                item["author"] = item["author"][:80]
        else:
            self.status["reason"] = (
                "The local checkout has commits that are not on the update branch"
            )
        self.last_check = time.time()
        self.save()

    def is_ancestor(self, older, newer):
        return (
            self.run_command(
                [
                    "git",
                    "-C",
                    str(self.s.repo),
                    "merge-base",
                    "--is-ancestor",
                    older,
                    newer,
                ],
                env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/tmp"},
                user=(self.s.repo.stat().st_uid, self.s.repo.stat().st_gid),
                timeout=60,
                check=False,
            ).returncode
            == 0
        )

    # Earlier versions on the update branch, with what a rollback to each one
    # would do to the database.
    def tree(self, commit):
        return self.git("ls-tree", "--name-only", commit, check=False).splitlines()

    def migrations_at(self, commit):
        return sorted(n for n in self.tree(commit) if MIGRATION.fullmatch(n))

    def history(self, head):
        log = self.git(
            "log",
            "--first-parent",
            "--format=%H%x1f%an%x1f%ct%x1f%s",
            "-n",
            str(HISTORY),
            f"{head}~1",
            check=False,
        )
        applied = set(self.migrations_at(head))
        cache: dict[str, list[str]] = {}
        versions = []
        for line in log.splitlines():
            if line.count("\x1f") != 3:
                continue
            commit, author, stamp, subject = line.split("\x1f", 3)
            if not COMMIT.fullmatch(commit):
                continue
            names = self.tree(commit)
            files = sorted(n for n in names if MIGRATION.fullmatch(n))
            cache[commit] = files
            undo = sorted(applied - set(files))
            # The health checks need update_check.py in the version they start.
            supported = "update_check.py" in names
            entry = {
                "commit": commit,
                "author": author[:80],
                "stamp": int(stamp or 0),
                "subject": subject[:200],
                "schema": files[-1].removesuffix(".sql") if files else "",
                "undo": [u.removesuffix(".sql") for u in undo],
                "backup": None,
                "allowed": False,
            }
            if not supported:
                entry["note"] = (
                    "This version predates in-app updates. Roll back to it by hand."
                )
            elif not undo:
                entry["allowed"] = True
                entry["note"] = "The database stays as it is."
            else:
                source = self.matching_backup(files, cache)
                changes = ", ".join(entry["undo"])
                if source is None:
                    entry["note"] = (
                        f"Database changes {changes} came after this version and no "
                        "backup from before them is kept. It cannot be rolled back safely."
                    )
                else:
                    entry["allowed"] = True
                    entry["backup"] = source["name"]
                    entry["backup_stamp"] = source["stamp"]
                    entry["note"] = (
                        f"Undoes database changes {changes} by restoring the backup "
                        f"{source['name']}. Changes made since that backup are lost."
                    )
            versions.append(entry)
        return versions

    def backup_migrations(self, manifest, cache):
        """The migrations a backup holds. Older backups only name their commit."""
        if isinstance(manifest.get("migrations"), list):
            return sorted(manifest["migrations"])
        commit = str(manifest.get("commit") or "")
        if not COMMIT.fullmatch(commit):
            return None
        if commit not in cache:
            cache[commit] = self.migrations_at(commit)
        return cache[commit] or None

    def matching_backup(self, files, cache=None):
        """The newest backup whose schema is exactly this list of migrations."""
        cache = {} if cache is None else cache
        engine = "sqlite" if self.sqlite_path() else "postgresql"
        for item in self.list_backups():
            try:
                manifest = json.loads(
                    (self.backups / item["name"] / "manifest.json").read_text()
                )
            except (OSError, ValueError):
                continue
            if manifest.get("database") != engine:
                continue
            if self.backup_migrations(manifest, cache) == sorted(files):
                return item
        return None

    def applied(self):
        """Migrations recorded in the database itself."""
        database = self.sqlite_path()
        if database:
            try:
                with sqlite3.connect(f"file:{database}?mode=ro", uri=True) as c:
                    return sorted(
                        r[0] for r in c.execute("SELECT version FROM migrations")
                    )
            except sqlite3.Error as exc:
                raise StepFailed(
                    f"Could not read the applied migrations ({type(exc).__name__})"
                )
        return sorted(self.psql("SELECT version FROM migrations").split())

    # Preferences saved from the Settings page. Environment values are defaults.
    def load_preferences(self):
        try:
            saved = json.loads((self.folder / "settings.json").read_text())
        except (OSError, ValueError):
            saved = {}
        if not isinstance(saved, dict):
            saved = {}
        hours = saved.get("check_hours")
        keep = saved.get("keep")
        self.s.check_hours = (
            float(hours) if hours in CHECK_CHOICES else self.defaults["check_hours"]
        )
        self.s.keep = (
            keep
            if isinstance(keep, int) and keep in KEEP_CHOICES
            else self.defaults["keep"]
        )
        self.status["preferences"] = {
            "check_hours": self.s.check_hours,
            "keep": self.s.keep,
        }

    # Row counts of durable tables, read straight from the database so they do
    # not depend on the version of Stratum that is running.
    def count_rows(self):
        database = self.sqlite_path()
        if database:
            try:
                with sqlite3.connect(f"file:{database}?mode=ro", uri=True) as c:
                    present = {
                        r[0]
                        for r in c.execute(
                            "SELECT name FROM sqlite_master WHERE type='table'"
                        )
                    }
                    return {
                        t: c.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
                        for t in DURABLE
                        if t in present
                    }
            except sqlite3.Error as exc:
                raise StepFailed(f"Could not read the database ({type(exc).__name__})")
        names = ",".join(f"'{t}'" for t in DURABLE)
        present = set(
            self.psql(
                "SELECT table_name FROM information_schema.tables "
                f"WHERE table_schema='public' AND table_name IN ({names})"
            ).split()
        )
        tables = [t for t in DURABLE if t in present]
        if not tables:
            return {}
        query = " UNION ALL ".join(f"SELECT '{t}', COUNT(*) FROM {t}" for t in tables)
        counts = {}
        for line in self.psql(query).splitlines():
            name, _, value = line.partition("|")
            if name in tables and value.isdigit():
                counts[name] = int(value)
        return counts

    def psql(self, query):
        return self.run_command(
            ["psql", "--no-psqlrc", "-At", "-F", "|", "--command", query],
            env=pg_env(self.s.database),
            timeout=300,
        ).stdout

    def kept(self, before):
        after = self.count_rows()
        lost = [t for t, n in before.items() if after.get(t, -1) < n]
        if lost:
            raise StepFailed("Rows are missing after the update: " + ", ".join(lost))
        return describe({t: after.get(t, 0) for t in before}) + " kept"

    # Backups hold the database and its key. They stay in the state volume.
    def sqlite_path(self):
        if not self.s.database.startswith("sqlite:///"):
            return None
        path = Path(self.s.database.removeprefix("sqlite:///"))
        if self.s.state not in path.parents:
            raise StepFailed("The SQLite database must live in the state volume")
        return path

    def backup(self, commit, rows=None, kind="update", image=None):
        """Save the database, its key and the connector identity together.

        Every file is readable only by the owner of the backups folder and
        gets a SHA-256 checksum in manifest.json. The manifest also records
        the release, the migrations and the row counts the backup holds, so a
        restore can be verified and refused onto a release with another schema.
        """
        # list_backups and retention use descending name order. Resolve ties
        # within a second before comparing commit hashes. Legacy names still sort.
        seconds, nanos = divmod(time.time_ns(), 1_000_000_000)
        stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime(seconds)) + f".{nanos:09d}"
        target = self.backups / f"{stamp}-{commit[:12]}"
        old_mask = os.umask(0o077)
        try:
            return self._backup(target, commit, rows, kind, image)
        except BaseException:
            shutil.rmtree(target, ignore_errors=True)
            raise
        finally:
            os.umask(old_mask)

    def _backup(self, target, commit, rows, kind, image):
        if not self.backups.exists():
            self.backups.mkdir(parents=True)
            self.backups.chmod(0o700)
        target.mkdir(parents=True, exist_ok=False)
        target.chmod(0o700)
        files = {}
        database = self.sqlite_path()
        if database:
            if not database.exists():
                raise StepFailed("Database file not found")
            free = shutil.disk_usage(self.backups).free
            if free < database.stat().st_size * 2 + 50 * 2**20:
                raise StepFailed("Not enough free space for a backup")
            try:
                with sqlite3.connect(f"file:{database}?mode=ro", uri=True) as c:
                    ok = c.execute("PRAGMA quick_check").fetchone()[0] == "ok"
            except sqlite3.Error:
                ok = False
            if not ok:
                raise StepFailed(
                    "The database failed its integrity check. Nothing was changed"
                )
            # The online backup API gives one consistent file, even while
            # Stratum keeps writing (scheduled backups).
            copy = target / database.name
            try:
                source = sqlite3.connect(f"file:{database}?mode=ro", uri=True)
                try:
                    destination = sqlite3.connect(copy)
                    try:
                        source.backup(destination)
                    finally:
                        destination.close()
                finally:
                    source.close()
            except sqlite3.Error as exc:
                raise StepFailed(f"Could not copy the database ({type(exc).__name__})")
            files[copy.name] = digest(copy)
            migrations, tables = sqlite_contents(copy)
        else:
            dump = target / "database.sql"
            self.run_command(
                ["pg_dump", "--no-owner", "--no-privileges", "--file", str(dump)],
                env=pg_env(self.s.database),
                timeout=3600,
            )
            portable_dump(dump)
            # pg_dump writes this line last. Without it the dump is incomplete.
            with dump.open("rb") as written:
                written.seek(max(0, dump.stat().st_size - 4096))
                if b"PostgreSQL database dump complete" not in written.read():
                    raise StepFailed("The database backup is incomplete")
            files[dump.name] = digest(dump)
            migrations, tables = dump_contents(dump)
        key = self.s.state / "key"
        key_source = None
        if key.exists():
            shutil.copy2(key, target / "key")
            key_source = "state"
        elif os.getenv("STRATUM_KEY", "").strip():
            # The key lives in .env. Keep a copy so the backup restores alone.
            (target / "key").write_text(os.environ["STRATUM_KEY"].strip() + "\n")
            key_source = "env"
        if key_source:
            files["key"] = digest(target / "key")
        identity = self.save_identity(target / "identity.tar")
        if identity:
            files["identity.tar"] = digest(target / "identity.tar")
        # .env holds every secret of the installation. Copy it only into a
        # backups folder outside the state volume, which the API also mounts.
        settings = self.s.repo / ".env"
        if settings.is_file() and self.s.state not in [
            self.backups,
            *self.backups.parents,
        ]:
            shutil.copyfile(settings, target / "env")
            files["env"] = digest(target / "env")
        manifest = {
            "format": 2,
            "kind": kind,
            "commit": commit,
            "image": image or "",
            "stamp": now(),
            "files": files,
            "database": "sqlite" if database else "postgresql",
            "rows": rows if rows is not None else tables,
            # Exactly what the saved database holds, read from the copy itself.
            "tables": tables,
            # The schema this backup holds, so a rollback can find it later.
            "migrations": migrations
            if migrations is not None
            else self.applied_or_none(),
            "key_source": key_source,
            "key_fingerprint": fingerprint((target / "key").read_bytes())
            if key_source
            else None,
            "identity": identity,
        }
        (target / "manifest.json").write_text(json.dumps(manifest, indent=1))
        for path in target.iterdir():
            path.chmod(0o600)
        self.own(target)
        return target

    # Connector identity: the CA, hub certificate and update signing key in the
    # state volume, the hub's own certificate folder and SSH trust in the
    # checkout, and the fleet preset's database password.
    IDENTITY = (
        ("state", "connector-pki"),
        ("state", "connector-release"),
        ("host", "connector-secrets"),
        ("host", "trust"),
        ("credentials", "password"),
    )

    def identity_roots(self):
        return {
            "state": self.s.state,
            "host": self.s.repo,
            "credentials": Path(os.getenv("STRATUM_CREDENTIALS", "/run/stratum-db")),
        }

    def save_identity(self, path):
        import tarfile

        roots = self.identity_roots()
        names = []
        with tarfile.open(path, "w") as archive:
            for scope, name in self.IDENTITY:
                source = roots[scope] / name
                if not source.exists() or source.is_symlink():
                    continue
                paths = [source] if source.is_file() else sorted(source.rglob("*"))
                for item in paths:
                    if item.is_symlink() or not (item.is_file() or item.is_dir()):
                        continue
                    relative = item.relative_to(roots[scope])
                    archive.add(item, arcname=f"{scope}/{relative}", recursive=False)
                    if item.is_file():
                        names.append(f"{scope}/{relative}")
        if not names:
            path.unlink()
        return sorted({n.split("/", 2)[0] + "/" + n.split("/", 2)[1] for n in names})

    def restore_identity(self, archive_path):
        """Put back the state volume's connector identity. Host folders are left
        alone and reported, so files on the host are never overwritten."""
        import tarfile

        missing = []
        with tarfile.open(archive_path) as archive:
            members = archive.getmembers()
            # Only the identity folders this code saves: never a path that
            # would clear or write anything else in the state volume.
            allowed = {name for scope, name in self.IDENTITY if scope == "state"}
            state = [
                m
                for m in members
                if m.name.startswith("state/")
                and m.name.split("/")[1] in allowed
                and ".." not in m.name.split("/")
            ]
            for top in sorted({m.name.split("/")[1] for m in state}):
                shutil.rmtree(self.s.state / top, ignore_errors=True)
            for member in state:
                member.name = member.name.removeprefix("state/")
                archive.extract(member, self.s.state, filter="data")
            if is_root():
                owner = self.s.state.stat()
                for member in state:
                    os.chown(  # type: ignore[attr-defined,unused-ignore]
                        self.s.state / member.name, owner.st_uid, owner.st_gid
                    )
            for member in members:
                scope, _, name = member.name.partition("/")
                if (
                    scope in ("host", "credentials")
                    and member.isfile()
                    and not (self.identity_roots()[scope] / name).exists()
                ):
                    missing.append(member.name)
        return missing

    def own(self, target):
        """Backups belong to whoever owns the backups folder, not to root."""
        if not is_root():
            return
        owner = self.backups.stat()
        for path in [target, *target.iterdir()]:
            os.chown(path, owner.st_uid, owner.st_gid)  # type: ignore[attr-defined,unused-ignore]

    def applied_or_none(self):
        try:
            return self.applied()
        except StepFailed:
            return None

    def verify(self, target):
        try:
            manifest = json.loads((target / "manifest.json").read_text())
            files = manifest["files"]
            engine = manifest["database"]
            if not isinstance(files, dict) or engine not in ("sqlite", "postgresql"):
                raise ValueError
            if engine == "postgresql" and "database.sql" not in files:
                raise ValueError
            if engine == "sqlite":
                database = self.sqlite_path()
                if not database or database.name not in files:
                    raise StepFailed(
                        "Backup does not contain the configured SQLite file"
                    )
            if manifest.get("key_source") and "key" not in files:
                raise ValueError
            if manifest.get("identity") and "identity.tar" not in files:
                raise ValueError
        except (OSError, ValueError, KeyError, TypeError):
            raise StepFailed(f"Backup {target.name} has no readable manifest")
        for name, expected in files.items():
            if not name or Path(name).name != name or (target / name).is_symlink():
                raise StepFailed("Unexpected backup file path")
            try:
                ok = digest(target / name) == expected
            except OSError:
                ok = False
            if not ok:
                raise StepFailed(f"Backup file {name} failed its checksum")
        return manifest

    def restore(self, target):
        manifest = self.verify(target)
        database = self.sqlite_path()
        if manifest["database"] == "sqlite":
            if not database:
                raise StepFailed("Backup does not match the configured database")
            for suffix in ("", "-wal", "-shm"):
                path = Path(str(database) + suffix)
                if path.name in manifest["files"]:
                    shutil.copy2(target / path.name, path)
                elif path.exists():
                    path.unlink()
        else:
            # Replace the whole schema in one transaction, so tables added by
            # the failed version's migrations are removed too.
            self.run_command(
                [
                    "psql",
                    "--quiet",
                    "--no-psqlrc",
                    "--single-transaction",
                    "--set",
                    "ON_ERROR_STOP=1",
                    "--command",
                    (
                        # Fence acquisition and schema replacement in the same
                        # transaction. This also protects same-schema HA upgrades.
                        "DO $$ BEGIN IF to_regclass('public.ha_lease') IS NOT NULL THEN "
                        "LOCK TABLE public.ha_lease IN ACCESS EXCLUSIVE MODE NOWAIT; "
                        "IF EXISTS (SELECT FROM public.ha_lease "
                        "WHERE expires > EXTRACT(EPOCH FROM clock_timestamp())) THEN "
                        "RAISE EXCEPTION 'Stop both HA nodes before restoring'; "
                        "END IF; END IF; END $$; "
                        "DROP SCHEMA public CASCADE; CREATE SCHEMA public;"
                    ),
                    "--file",
                    str(target / "database.sql"),
                ],
                env=pg_env(self.s.database),
                timeout=1800,
            )
        # A key that came from .env stays there: .env is never changed here.
        if (
            "key" in manifest["files"]
            and manifest.get("key_source", "state") == "state"
        ):
            shutil.copy2(target / "key", self.s.state / "key")
        if "identity.tar" in manifest["files"]:
            return self.restore_identity(target / "identity.tar")
        return []

    def list_backups(self):
        items = []
        if self.backups.exists():
            for path in sorted(self.backups.iterdir(), reverse=True):
                try:
                    manifest = json.loads((path / "manifest.json").read_text())
                except (OSError, ValueError):
                    continue
                size = sum(f.stat().st_size for f in path.iterdir() if f.is_file())
                items.append(
                    {
                        "name": path.name,
                        "commit": manifest.get("commit"),
                        "stamp": manifest.get("stamp"),
                        "size": size,
                    }
                )
        return items

    def prune(self):
        for item in self.list_backups()[self.s.keep :]:
            shutil.rmtree(self.backups / item["name"], ignore_errors=True)

    # The series of checks a new version must pass before it is kept.
    def healthy(self, services):
        deadline = time.monotonic() + self.s.health_timeout
        passes = 0
        while passes < self.s.health_passes:
            if time.monotonic() > deadline:
                raise StepFailed("The API did not report ready in time")
            code, body = self.fetch(self.s.api + "/health")
            try:
                ready = code == 200 and json.loads(body).get("ready") is True
            except ValueError:
                ready = False
            passes = passes + 1 if ready else 0
            if passes < self.s.health_passes:
                self.sleep(self.s.health_interval)
        code, body = self.fetch(self.s.api + "/")
        if code != 200 or b"STRATUM" not in body:
            raise StepFailed("The console page did not load")
        done = self.run_command(
            [
                "docker",
                "compose",
                "--project-directory",
                str(self.s.repo),
                "-p",
                self.project(),
                "exec",
                "-T",
                "api",
                "python",
                "update_check.py",
            ],
            cwd=str(self.s.repo),
            timeout=120,
            check=False,
        )
        try:
            result = json.loads(done.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            result = {}
        if done.returncode or not result.get("ok"):
            missing = ", ".join(result.get("missing") or [])
            raise StepFailed(
                "Database check failed"
                + (
                    f": missing {missing}"
                    if missing
                    else f" ({result.get('error', 'no result')})"
                )
            )
        for attempt in range(2):
            states = self.service_states()
            down = [s for s in services if states.get(s) != "running"]
            if down:
                raise StepFailed("Not running: " + ", ".join(down))
            if attempt == 0:
                self.sleep(10)
        return "API ready, console served, migrations applied, key verified, services stable"

    def service_states(self):
        states = {}
        for line in self.compose(
            "ps", "--all", "--format", "json", timeout=60
        ).splitlines():
            try:
                item = json.loads(line)
            except ValueError:
                continue
            for entry in item if isinstance(item, list) else [item]:
                states[entry.get("Service")] = entry.get("State")
        return states

    def apply(self, request):
        target = request.get("commit") or ""
        run = {
            "id": request["id"],
            "action": "apply",
            "actor": str(request.get("actor"))[:100],
            "state": "running",
            "started": now(),
            "steps": [],
            "to": target,
        }
        self.status["run"] = run
        self.save()
        previous = None
        backup = None
        services: list[str] = []
        before: dict[str, int] = {}
        changed = False
        built = False
        try:

            def preflight():
                nonlocal previous
                if not COMMIT.fullmatch(target) or target != self.status.get(
                    "available"
                ):
                    raise StepFailed(
                        "The requested version is no longer the available update"
                    )
                if self.git("status", "--porcelain", "--untracked-files=no"):
                    raise StepFailed(
                        "The checkout has local changes. Commit or remove them first"
                    )
                previous = self.git("rev-parse", "HEAD")
                if not self.is_ancestor(previous, target):
                    raise StepFailed(
                        "The update is not a fast-forward of the running version"
                    )
                run["from"] = previous
                return f"{previous[:12]} → {target[:12]}"

            def save_backup():
                nonlocal backup
                before.update(self.count_rows())
                backup = self.backup(previous, before)
                return f"Saved {backup.name} · {describe(before)}"

            def code():
                nonlocal changed
                self.git("merge", "--ff-only", "--quiet", target)
                changed = True

            def build():
                nonlocal built
                built = True
                # The running services keep their images while the new ones
                # build, so monitoring only pauses for the restart below.
                self.build_images()

            self.step("Check the update", preflight)
            self.step("Download the new version", code)
            self.step("Build the new version", build)
            self.step("Stop services", lambda: self.stop(services))
            self.step("Back up database and key", save_backup)
            self.step(
                "Start the new version",
                lambda: self.compose("up", "-d", "--no-deps", *services) and None,
            )
            self.step("Health checks", lambda: self.healthy(services))
            self.step("Verify data kept", lambda: self.kept(before))
        except StepFailed as exc:
            run["error"] = redact(exc)
            if backup is None:
                # The database was not touched. Put the code and images back
                # and start whatever was stopped.
                self.undo_code(previous, changed, built)
                if services:
                    self.compose("up", "-d", "--no-deps", *services, check=False)
                run["state"] = "failed"
            else:
                self.rollback(run, previous, backup, services, changed)
        else:
            run["state"] = "succeeded"
            self.prune()
        run["finished"] = now()
        self.status["current"] = self.current()
        self.status["available"] = None
        self.status["commits"] = []
        self.save()
        # Check again whatever happened, so a failed update is offered again
        # and a successful one shows "up to date".
        try:
            self.check()
        except StepFailed:
            pass
        if (
            run["state"] == "succeeded"
            and previous
            and self.changed_self(previous, target)
        ):
            self.restart_self(run)

    def build_images(self):
        """Build the central images. A failure says why in one line."""
        try:
            self.compose("build", *self.buildable())
        except StepFailed as exc:
            lines = [line.strip() for line in str(exc).splitlines() if line.strip()]
            reason = next(
                (
                    line
                    for line in reversed(lines)
                    if "failed to solve" in line or "ERROR" in line
                ),
                lines[-1] if lines else "no output",
            )
            raise StepFailed(
                "The new version did not build, so the current version keeps running: "
                + reason
            ) from exc

    def buildable(self):
        """The services an update rebuilds: every central service that exists."""
        states = self.service_states()
        return [s for s in SERVICES if s in states or s in ("api", "worker")]

    def undo_code(self, previous, changed, built):
        """Return the checkout and images to the version that was running."""
        if not changed or not previous:
            return
        self.git("reset", "--keep", previous, check=False)
        if built:
            self.compose("build", *self.buildable(), check=False)

    def changed_self(self, older, newer):
        changed = self.git(
            "diff", "--name-only", older, newer, "--", *SELF, check=False
        )
        return bool(changed.strip())

    def restart_self(self, run):
        """Start the updater again on its new code.

        The updater cannot recreate its own container: Compose would stop it
        halfway. A short-lived helper container built from the new updater
        image does it instead. Never fails the update: the next
        ./stratumctl upgrade also refreshes the updater.
        """
        entry = {"name": "Restart the updater", "state": "running", "started": now()}
        run["steps"].append(entry)
        self.save()
        try:
            project = self.project()
            self.compose("build", "updater", timeout=900)
            image = self.run_command(
                [
                    "docker",
                    "inspect",
                    "--format",
                    "{{.Config.Image}}",
                    os.getenv("HOSTNAME", ""),
                ],
                timeout=30,
            ).stdout.strip()
            if not re.fullmatch(r"[a-z0-9][a-z0-9_./:-]{0,200}", image):
                raise StepFailed("The updater image name is unavailable")
            repo = str(self.s.repo)
            self.run_command(
                [
                    "docker",
                    "run",
                    "-d",
                    "--rm",
                    "--name",
                    f"{project}-updater-restart",
                    "-v",
                    "/var/run/docker.sock:/var/run/docker.sock",
                    "-v",
                    f"{repo}:{repo}",
                    "-w",
                    repo,
                    "-e",
                    f"PWD={repo}",
                    image,
                    "docker",
                    "compose",
                    "--project-directory",
                    repo,
                    "-p",
                    project,
                    "up",
                    "-d",
                    "--no-deps",
                    "updater",
                ],
                timeout=120,
            )
        except StepFailed as exc:
            entry.update(
                state="passed",
                finished=now(),
                detail="The updater keeps its earlier code until the next "
                f"./stratumctl upgrade ({redact(exc)})",
            )
        else:
            entry.update(
                state="passed",
                finished=now(),
                detail="The updater restarts on its new code in a few seconds",
            )
        self.save()

    def stop(self, services):
        running = self.service_states()
        services.extend(s for s in SERVICES if running.get(s) == "running")
        if "api" not in services:
            services.insert(0, "api")
        if "worker" not in services:
            services.insert(1, "worker")
        self.compose("stop", *services, timeout=300)
        return "Stopped " + ", ".join(services)

    def rollback(self, run, previous, backup, services, changed):
        """Undo a failed run: restore its safety backup and the code it started from."""
        run["state"] = "rolling back"
        self.save()
        # A failed rollback returns to the version it started from, the newer one.
        older = run.get("action") == "rollback"
        try:
            self.step(
                "Stop the earlier version" if older else "Stop new version",
                lambda: self.compose("stop", *services, timeout=300) and None,
            )
            self.step("Restore database and key", lambda: self.restore(backup) and None)
            if changed:
                self.step(
                    "Return to the version you ran"
                    if older
                    else "Restore previous code",
                    lambda: self.git("reset", "--keep", previous) and None,
                )
                self.step(
                    "Rebuild it" if older else "Rebuild previous version",
                    lambda: self.compose("build", *services) and None,
                )
            self.step(
                "Start it" if older else "Start previous version",
                lambda: self.compose("up", "-d", "--no-deps", *services) and None,
            )
            self.step(
                "Health checks after undoing"
                if older
                else "Health checks after rollback",
                lambda: self.healthy(services),
            )
            run["state"] = "rolled back"
        except StepFailed:
            run["state"] = "rollback failed"

    def rollback_to(self, request):
        """Go back to an earlier version on the update branch, keeping data safe.

        A safety backup of the current database is always taken first, so the
        newer version and its data can come back. If the earlier version
        predates applied migrations, the newest backup with exactly its schema
        is restored, but only when the request confirms it.
        """
        target = request.get("commit") or ""
        run = {
            "id": request["id"],
            "action": "rollback",
            "actor": str(request.get("actor"))[:100],
            "state": "running",
            "started": now(),
            "steps": [],
            "to": target,
        }
        self.status["run"] = run
        self.save()
        previous = None
        backup = None
        source = None
        services: list[str] = []
        before: dict[str, int] = {}
        changed = False
        built = False
        try:

            def preflight():
                nonlocal previous, source
                offered = {
                    v.get("commit"): v for v in self.status.get("versions") or []
                }
                choice = offered.get(target) if COMMIT.fullmatch(target) else None
                if not choice:
                    raise StepFailed(
                        "The requested version is not one of the earlier versions offered"
                    )
                if not choice.get("allowed"):
                    raise StepFailed(
                        choice.get("note") or "This version cannot be restored"
                    )
                if self.git("status", "--porcelain", "--untracked-files=no"):
                    raise StepFailed(
                        "The checkout has local changes. Commit or remove them first"
                    )
                previous = self.git("rev-parse", "HEAD")
                if previous == target or not self.is_ancestor(target, previous):
                    raise StepFailed(
                        "The version is not an earlier version of the running one"
                    )
                run["from"] = previous
                route = f"{previous[:12]} → {target[:12]}"
                # The database itself, not the checkout, says what is applied.
                files = self.migrations_at(target)
                undo = [u for u in self.applied() if u not in files]
                if not undo:
                    return route + " · The database stays as it is"
                changes = ", ".join(u.removesuffix(".sql") for u in undo)
                if request.get("restore") is not True:
                    raise StepFailed(
                        f"This version predates database changes {changes}. "
                        "Confirm restoring a backup to roll back to it"
                    )
                found = self.matching_backup(files)
                if found is None:
                    raise StepFailed(
                        f"This version predates database changes {changes} and no "
                        "backup from before them is kept. Nothing was changed"
                    )
                source = self.backups / found["name"]
                self.verify(source)
                return f"{route} · Undoes {changes} with backup {found['name']}"

            def save_backup():
                nonlocal backup
                before.update(self.count_rows())
                backup = self.backup(previous, before)
                return f"Saved {backup.name} · {describe(before)}"

            def restore_older():
                manifest = self.verify(source)
                self.restore(source)
                # Data is compared with the restored backup, not the newer database.
                before.clear()
                before.update(manifest.get("rows") or {})
                return f"Restored {source.name}" + (
                    f" · {describe(before)}" if before else ""
                )

            def code():
                nonlocal changed
                self.git("reset", "--keep", target)
                changed = True

            def build():
                nonlocal built
                built = True
                self.build_images()

            self.step("Check the rollback", preflight)
            self.step("Switch to the earlier version", code)
            self.step("Build the earlier version", build)
            self.step("Stop services", lambda: self.stop(services))
            self.step("Back up database and key", save_backup)
            if source is not None:
                self.step("Restore the earlier database", restore_older)
            self.step(
                "Start the earlier version",
                lambda: self.compose("up", "-d", "--no-deps", *services) and None,
            )
            self.step("Health checks", lambda: self.healthy(services))
            self.step("Verify data kept", lambda: self.kept(before))
            self.step("Bring Stratum Relays to this version", self.follow_connectors)
        except StepFailed as exc:
            run["error"] = redact(exc)
            if backup is None:
                self.undo_code(previous, changed, built)
                if services:
                    self.compose("up", "-d", "--no-deps", *services, check=False)
                run["state"] = "failed"
            else:
                self.rollback(run, previous, backup, services, changed)
        else:
            run["state"] = "succeeded"
            self.prune()
        run["finished"] = now()
        self.status["current"] = self.current()
        self.status["versions"] = self.history(self.status["current"]["commit"])
        self.status["available"] = None
        self.status["commits"] = []
        self.save()
        # The newer versions are offered again as an update.
        try:
            self.check()
        except StepFailed:
            pass

    def follow_connectors(self):
        """Ask every site connector to run the connector code of this version.

        Never fails the rollback: central is already healthy at this point.
        """
        try:
            out = self.compose(
                "exec", "-T", "api", "python", "-c", FOLLOW, timeout=120, check=False
            )
            result = json.loads(out.strip().splitlines()[-1])
        except (StepFailed, ValueError, IndexError):
            result = {}
        if not isinstance(result, dict):
            result = {}
        if result.get("disabled"):
            return "Automatic Stratum Relay updates are turned off on the hub. Update Stratum Relays by hand"
        count = result.get("requested")
        if not isinstance(count, int):
            return "This version has no automatic Stratum Relay updates. Update Stratum Relays by hand"
        label = str(result.get("version") or "")[:12]
        if not count:
            return f"Every Stratum Relay already runs Stratum Relay version {label}"
        return (
            f"Asked {count} Stratum Relay{'' if count == 1 else 's'} to switch to Stratum Relay "
            f"version {label}, one at a time per site"
        )

    def handle(self):
        path = self.folder / "request.json"
        if not path.exists():
            return False
        try:
            request = json.loads(path.read_text())
        except (OSError, ValueError):
            request = {}
        path.unlink(missing_ok=True)
        if not isinstance(request, dict) or not re.fullmatch(
            r"[0-9a-f]{16}", str(request.get("id", ""))
        ):
            return True
        try:
            if request.get("action") == "check":
                self.check()
            elif request.get("action") == "apply":
                self.check()
                self.apply(request)
            elif request.get("action") == "rollback":
                # Rollback needs no network: refresh only the local history.
                self.status["current"] = self.current()
                self.status["versions"] = self.history(self.status["current"]["commit"])
                self.rollback_to(request)
        except StepFailed as exc:
            self.status["reason"] = explain(exc, self.s.repo, self.s.branch)
            self.status["checking"] = False
            self.save()
        return True

    def serve(self):
        # Read the last run before the first save replaces status.json.
        previous = self.load_previous_run()
        if previous:
            self.status["run"] = previous
        self.save()
        self.start_heartbeat()
        try:
            self.status["current"] = self.current()
            self.status["versions"] = self.history(self.status["current"]["commit"])
        except StepFailed as exc:
            self.status["reason"] = redact(exc)
        # Check once on start, so the page is current after a restart.
        first = True
        while True:
            try:
                self.load_preferences()
                handled = self.handle()
                due = first or (
                    self.s.check_hours > 0
                    and time.time() - self.last_check > self.s.check_hours * 3600
                )
                first = False
                if not handled and due:
                    self.check()
                self.save()
            except StepFailed as exc:
                self.status["reason"] = explain(exc, self.s.repo, self.s.branch)
                self.status["checking"] = False
                self.last_check = time.time()
                self.save()
            self.sleep(3)

    def load_previous_run(self):
        try:
            run = json.loads((self.folder / "status.json").read_text()).get("run")
        except (OSError, ValueError, AttributeError):
            return None
        if isinstance(run, dict) and run.get("state") in ("running", "rolling back"):
            # The updater stopped mid-run. Say so rather than report success.
            run["state"] = "interrupted"
            run["error"] = (
                "The updater restarted during this run. Check the services and backups."
            )
        return run


def describe(counts):
    tables = len(counts)
    return (
        f"{sum(counts.values()):,} rows in {tables} table{'' if tables == 1 else 's'}"
    )


def fingerprint(key):
    """A short, one-way label for a key, to tell keys apart without showing them."""
    return hashlib.sha256(key.strip()).hexdigest()[:16]


def sqlite_contents(path):
    """Migrations and durable row counts of a SQLite copy."""
    try:
        with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as c:
            present = {
                r[0]
                for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")
            }
            migrations = (
                sorted(r[0] for r in c.execute("SELECT version FROM migrations"))
                if "migrations" in present
                else None
            )
            tables = {
                t: c.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
                for t in DURABLE
                if t in present
            }
    except sqlite3.Error as exc:
        raise StepFailed(f"Could not read the database copy ({type(exc).__name__})")
    return migrations, tables


COPY_BLOCK = re.compile(r'^COPY public\."?(\w+)"? \(')


def portable_dump(path):
    """Let a server older than 17 read the dump of a newer pg_dump.

    pg_dump 17 sets transaction_timeout, which PostgreSQL 13 to 16 do not know, so a
    restore there stops at that line. Zero is the default. The line becomes a comment of
    the same length, so a dump of any size is changed in place."""
    line = b"\nSET transaction_timeout = 0;"
    with path.open("r+b") as dump:
        at = dump.read(4096).find(line)
        if at >= 0:
            dump.seek(at)
            dump.write(b"\n-- " + line[4:])


def dump_contents(path):
    """Migrations and durable row counts of a plain pg_dump file.

    COPY data has one line per row and ends with a backslash-dot line.
    """
    counts: dict[str, int] = {}
    migrations: list[str] | None = None
    current = None
    with open(path, encoding="utf-8", errors="replace") as dump:
        for line in dump:
            if current is None:
                match = COPY_BLOCK.match(line)
                if match:
                    current = match.group(1)
                    counts[current] = 0
                    if current == "migrations":
                        migrations = []
            elif line.rstrip("\n") == "\\.":
                current = None
            else:
                counts[current] += 1
                if current == "migrations" and migrations is not None:
                    migrations.append(line.split("\t", 1)[0].rstrip("\n"))
    return (
        sorted(migrations) if migrations is not None else None,
        {t: counts[t] for t in DURABLE if t in counts},
    )


def is_root():
    uid = getattr(os, "getuid", None)
    return uid is not None and uid() == 0


def digest(path):
    hasher = hashlib.sha256()
    with open(path, "rb") as source:
        for block in iter(lambda: source.read(1 << 20), b""):
            hasher.update(block)
    return hasher.hexdigest()


def pg_env(url):
    """Connection settings as libpq variables, so the password is not in argv."""
    parts = urllib.parse.urlsplit(re.sub(r"^postgresql\+\w+://", "postgresql://", url))
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PGCONNECT_TIMEOUT": "10"}
    if os.getenv("SYSTEMROOT"):  # Windows sockets need it. Unset on Linux.
        env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
    values = {
        "PGHOST": parts.hostname,
        "PGPORT": str(parts.port) if parts.port else None,
        "PGUSER": urllib.parse.unquote(parts.username or ""),
        "PGPASSWORD": urllib.parse.unquote(parts.password or ""),
        "PGDATABASE": urllib.parse.unquote(parts.path.lstrip("/")),
    }
    query = urllib.parse.parse_qs(parts.query)
    # SQLAlchemy accepts repeated host=server:port options. libpq environment
    # variables take separate, positionally aligned host and port lists.
    if "host" in query:
        hosts, ports = [], []
        for address in query["host"]:
            for entry in address.split(","):
                if entry.startswith("/"):  # Unix socket directory
                    hosts.append(entry)
                    ports.append("")
                    continue
                endpoint = urllib.parse.urlsplit("//" + entry)
                if not endpoint.hostname or endpoint.username or endpoint.path:
                    raise StepFailed("Invalid PostgreSQL host")
                hosts.append(endpoint.hostname)
                ports.append(str(endpoint.port or ""))
        values["PGHOST"] = ",".join(hosts)
        if any(ports):
            values["PGPORT"] = ",".join(ports)
    for name, variable in (
        ("port", "PGPORT"),
        ("sslmode", "PGSSLMODE"),
        ("sslrootcert", "PGSSLROOTCERT"),
        ("sslcert", "PGSSLCERT"),
        ("sslkey", "PGSSLKEY"),
        ("target_session_attrs", "PGTARGETSESSIONATTRS"),
        ("connect_timeout", "PGCONNECT_TIMEOUT"),
    ):
        if name in query:
            values[variable] = query[name][-1]
    env.update({k: v for k, v in values.items() if v})
    return env


if __name__ == "__main__":
    if not os.getenv("STRATUM_REPO"):
        sys.exit("Set STRATUM_REPO to the project checkout")
    Updater().serve()
