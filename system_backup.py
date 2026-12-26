"""System backups for Docker Compose installations, run by ./stratumctl.

Runs in the "backup" service (Dockerfile.updater: Python, PostgreSQL 17 client
tools and cryptography) with the state volume at /state, the checkout read-only
at /repo and the backups folder at /backups. It reuses the in-console updater's
backup, checksum and restore code, so both produce the same backups.

    create [--kind KIND] [--release COMMIT] [--image ID]   prints the backup name
    list
    verify [NAME] [--database URL]   restore into a throwaway database and check it
    check-restore NAME               may this release restore the backup?
    restore NAME                     replace the database, key and identity
    kept NAME                        no durable rows were lost since the backup
    prune [--keep N] [--kind KIND]
    offsite push [NAME] | list | check [NAME] | fetch [NAME] | test | ...
                                     encrypted copies outside this server
                                     (backup_offsite.py)
    probe                            database reachable, and its version
    serve                            scheduled backups with retention

A restore is refused unless the backup holds exactly the migrations this
release ships, and unless its key matches the key Stratum will run with.
Output names backups, tables and counts only: never rows, keys or URLs.
"""

import argparse
import base64
import contextlib
import fcntl
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import time
from pathlib import Path

import backup_offsite as offsite
import updater
from updater import StepFailed, fingerprint, pg_env

KINDS = ("manual", "scheduled", "pre-upgrade", "pre-restore", "update")
# Exit codes of check-restore and restore.
OLDER, NEWER, REFUSED = 3, 4, 5


class Refused(Exception):
    def __init__(self, message, code=REFUSED):
        super().__init__(message)
        self.code = code


def say(text):
    print(text, file=sys.stderr, flush=True)


def database_url():
    url = os.getenv("DATABASE_URL", "").strip().strip("'")
    if url:
        return url
    # The fleet preset keeps the database password in its credentials volume.
    password = Path(os.getenv("STRATUM_CREDENTIALS", "/run/stratum-db")) / "password"
    if password.is_file():
        secret = password.read_text(encoding="ascii").strip()
        return f"postgresql+psycopg://stratum:{secret}@db:5432/stratum"
    return "sqlite:////state/stratum.db"


def service(backups=None):
    settings = updater.Settings(
        state=Path(os.getenv("STATE", "/state")),
        repo=Path(os.getenv("STRATUM_REPO", "/repo")),
        database=updater.database_in_use(
            Path(os.getenv("STATE", "/state")), database_url()
        ),
        project="stratum",
        backups=Path(backups or os.getenv("STRATUM_BACKUP_DIR", "/backups")),
    )
    return updater.Updater(settings, sleep=time.sleep)


@contextlib.contextmanager
def locked(backups, wait=600):
    """One backup, verify or restore at a time, across containers."""
    if not backups.exists():
        # The folder lists backup names: keep it private like the backups in it.
        backups.mkdir(mode=0o700, parents=True)
        backups.chmod(0o700)
    with open(backups / ".lock", "a") as handle:
        deadline = time.monotonic() + wait
        while True:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() > deadline:
                    raise StepFailed("Another backup or restore is still running")
                time.sleep(2)
        try:
            yield
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def resolve(up, name):
    """A backup folder: a name in the backups folder, "latest" or an absolute path."""
    if not name or name == "latest":
        items = up.list_backups()
        if not items:
            raise StepFailed("No backups yet. Run: ./stratumctl backup")
        return up.backups / items[0]["name"]
    path = Path(name)
    if not path.is_absolute():
        if "/" in name or name.startswith("."):
            raise StepFailed("Give a backup name from ./stratumctl backup list")
        path = up.backups / name
    if not (path / "manifest.json").is_file():
        raise StepFailed(f"{path.name} is not a backup folder")
    return path


def manifest_of(target):
    return json.loads((target / "manifest.json").read_text())


def checkout_commit(repo):
    """HEAD of the read-only checkout, without running Git."""
    try:
        head = (repo / ".git" / "HEAD").read_text().strip()
        if not head.startswith("ref: "):
            return head
        ref = head.removeprefix("ref: ")
        loose = repo / ".git" / ref
        if loose.is_file():
            return loose.read_text().strip()
        for line in (repo / ".git" / "packed-refs").read_text().splitlines():
            if line.endswith(" " + ref):
                return line.split(" ", 1)[0]
    except OSError:
        pass
    return ""


def create(up, kind="manual", release="", image=""):
    release = release or checkout_commit(up.s.repo)
    commit = release if updater.COMMIT.fullmatch(release or "") else "unknown"
    with locked(up.backups):
        target = up.backup(commit, kind=kind, image=image)
        manifest = up.verify(target)
    tables = manifest.get("tables") or {}
    say(
        f"Saved {target.name}: {manifest['database']} database, "
        f"{updater.describe(tables)}, "
        f"{len(manifest.get('migrations') or [])} migrations, "
        f"key {'included' if manifest.get('key_source') else 'not found'}, "
        f"identity {', '.join(manifest.get('identity') or []) or 'none'}"
    )
    return target


def release_migrations(repo):
    return sorted(p.name for p in repo.glob("[0-9][0-9][0-9].sql"))


def compatibility(up, target, manifest=None, allow_older=False):
    """Raise Refused unless this release can run on the backup's schema.

    Restoring a backup taken before migration N onto a release that ships N
    would leave the new code on an old schema, and a newer backup would leave
    old code on a schema it does not know. Either way the release must be
    rolled back or forward to the backup's own release first.
    """
    manifest = manifest or manifest_of(target)
    engine = "sqlite" if up.sqlite_path() else "postgresql"
    if manifest.get("database") != engine:
        raise Refused(
            f"The backup holds a {manifest.get('database')} database, but this "
            f"installation uses {engine}. Restore it on a matching installation"
        )
    held = up.backup_migrations(manifest, {})
    if held is None:
        raise Refused("The backup does not record its migrations. Restore it by hand")
    shipped = release_migrations(up.s.repo)
    if held == shipped:
        return manifest
    commit = str(manifest.get("commit") or "unknown")
    extra = sorted(set(shipped) - set(held))
    if extra and set(held) <= set(shipped):
        if allow_older:
            # ./stratumctl upgrade rolling back a first upgrade: the code goes
            # back to the backup's release right after this restore.
            return manifest
        raise Refused(
            f"The backup was taken before migrations {', '.join(extra)}. This release "
            f"cannot run on its schema. Roll the code back to the backup's release "
            f"{commit[:12]} as well (./stratumctl restore NAME --with-code)",
            OLDER,
        )
    newer = sorted(set(held) - set(shipped))
    raise Refused(
        f"The backup holds migrations {', '.join(newer) or 'that differ'} that this "
        f"release does not have. Move the code to the backup's release "
        f"{commit[:12]} first",
        NEWER,
    )


def key_check(up, manifest, target=None):
    """The key Stratum will run with must be the one the backup was taken with."""
    expected = manifest.get("key_fingerprint")
    if not expected and target is not None and "key" in manifest.get("files", {}):
        # Backups from before format 2 hold the key file but no fingerprint.
        expected = fingerprint((target / "key").read_bytes())
    if not expected:
        return
    current_env = os.getenv("STRATUM_KEY", "").strip().strip("'")
    if manifest.get("key_source") == "env" and not current_env:
        raise Refused(
            "The backup's key was kept in .env as STRATUM_KEY, which is empty now. "
            "Copy STRATUM_KEY from the backup's env file into .env first"
        )
    if current_env and fingerprint(current_env.encode()) != expected:
        raise Refused(
            "STRATUM_KEY in .env differs from the key this backup was taken with, so "
            "stored credentials would not decrypt. Nothing was changed. Compare it "
            "with STRATUM_KEY in the backup's env file and update .env by hand"
        )


def preflight(up, target, allow_older=False):
    """Repeat these checks under the restore lock even after the CLI preflight."""
    manifest = up.verify(target)
    key_check(up, manifest, target)
    return compatibility(up, target, manifest, allow_older)


def restore(up, target, allow_older=False):
    with locked(up.backups):
        manifest = preflight(up, target, allow_older)
        missing = up.restore(target) or []
    say(f"Restored {target.name}")
    if missing:
        say(
            "Not on this host and left out: "
            + ", ".join(missing)
            + ". Extract them from identity.tar in the backup if you need them"
        )
    return manifest


def fernet_check(key, secret):
    from cryptography.fernet import Fernet

    Fernet(key).decrypt(secret.encode())


def verify(up, target, database=None):
    """Restore the backup into a throwaway database and check what it holds.

    SQLite goes to a temporary copy. PostgreSQL needs the URL of an empty,
    isolated database: ./stratumctl starts one on an internal network.
    """
    with locked(up.backups):
        manifest = up.verify(target)
        checks = ["checksums"]
        if manifest["database"] == "sqlite":
            name = up.sqlite_path().name  # validated by up.verify
            with tempfile.TemporaryDirectory(dir=up.backups, prefix=".verify-") as tmp:
                copy = Path(tmp) / name
                shutil.copyfile(target / name, copy)
                with sqlite3.connect(copy) as c:
                    if c.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                        raise StepFailed("The restored database failed integrity_check")
                migrations, tables = updater.sqlite_contents(copy)
                with sqlite3.connect(copy) as c:
                    row = c.execute(
                        "SELECT secret FROM devices WHERE secret IS NOT NULL "
                        "AND secret NOT IN ('','-') LIMIT 1"
                    ).fetchone()
                secret = row[0] if row else None
        else:
            if not database:
                raise StepFailed("A throwaway PostgreSQL database is needed to verify")
            migrations, tables, secret = verify_postgres(up, target, database)
        checks.append("restore")
        expected = manifest.get("migrations")
        if expected is not None and sorted(expected) != (migrations or []):
            raise StepFailed("The restored migrations differ from the manifest")
        checks.append(f"{len(migrations or [])} migrations")
        wanted = manifest.get("tables") or manifest.get("rows") or {}
        wrong = [t for t, n in wanted.items() if tables.get(t) != n]
        if wrong:
            raise StepFailed("Row counts differ from the manifest: " + ", ".join(wrong))
        checks.append(updater.describe(tables) + " match")
        key = (
            (target / "key").read_bytes().strip()
            if "key" in manifest["files"]
            else None
        )
        key = key or os.getenv("STRATUM_KEY", "").strip().strip("'").encode() or None
        if secret:
            if not key:
                raise StepFailed("The backup has stored credentials but no key")
            from cryptography.exceptions import InvalidSignature
            from cryptography.fernet import InvalidToken

            try:
                fernet_check(key, secret)
            except (InvalidToken, InvalidSignature, ValueError, TypeError) as exc:
                raise StepFailed(f"The key does not decrypt ({type(exc).__name__})")
            checks.append("key decrypts a stored credential")
        elif key:
            from cryptography.fernet import Fernet

            Fernet(key)
            checks.append("key is valid (no stored credential to try)")
        if "identity.tar" in manifest["files"]:
            import tarfile

            with tarfile.open(target / "identity.tar") as archive:
                count = sum(1 for m in archive.getmembers() if m.isfile())
            checks.append(f"identity: {count} files")
        result = {"stamp": int(time.time()), "ok": True, "checks": checks}
        (target / "verified.json").write_text(json.dumps(result))
        (target / "verified.json").chmod(0o600)
        up.own(target)
    say(f"Verified {target.name}: " + "; ".join(checks))
    return result


def verify_postgres(up, target, database):
    env = pg_env(database)
    up.run_command(
        [
            "psql",
            "--quiet",
            "--no-psqlrc",
            "--single-transaction",
            "--set",
            "ON_ERROR_STOP=1",
            "--command",
            # A mistaken verification URL must never replace an existing schema.
            (
                "DO $$ BEGIN IF EXISTS (SELECT FROM pg_class "
                "WHERE relnamespace = 'public'::regnamespace) THEN "
                "RAISE EXCEPTION 'Verification needs an empty database'; END IF; END $$;"
            ),
            "--file",
            str(target / "database.sql"),
        ],
        env=env,
        timeout=7200,
    )

    def query(sql):
        return up.run_command(
            ["psql", "--no-psqlrc", "-At", "-F", "|", "--command", sql],
            env=env,
            timeout=600,
        ).stdout

    present = set(
        query(
            "SELECT table_name FROM information_schema.tables "
            "WHERE table_schema='public'"
        ).split()
    )
    migrations = (
        sorted(query("SELECT version FROM migrations").split())
        if "migrations" in present
        else None
    )
    tables = {}
    for name in updater.DURABLE:
        if name in present:
            tables[name] = int(query(f"SELECT COUNT(*) FROM {name}").strip())
    secret = None
    if "devices" in present:
        secret = (
            query(
                "SELECT secret FROM devices WHERE secret IS NOT NULL "
                "AND secret NOT IN ('','-') LIMIT 1"
            ).strip()
            or None
        )
    return migrations, tables, secret


def prune(up, keep, kinds):
    removed = []
    seen: dict[str, int] = {}
    for item in up.list_backups():
        try:
            kind = manifest_of(up.backups / item["name"]).get("kind") or "update"
        except (OSError, ValueError):
            continue
        if kind not in kinds:
            continue
        seen[kind] = seen.get(kind, 0) + 1
        if seen[kind] > keep:
            shutil.rmtree(up.backups / item["name"], ignore_errors=True)
            removed.append(item["name"])
    return removed


def probe(up):
    if up.sqlite_path():
        path = up.sqlite_path()
        return {"engine": "sqlite", "ok": True, "exists": path.exists()}
    try:
        out = up.run_command(
            ["psql", "--no-psqlrc", "-At", "--command", "SHOW server_version_num"],
            env=pg_env(up.s.database),
            timeout=30,
        ).stdout.strip()
        version = int(out)
    except (StepFailed, ValueError):
        return {"engine": "postgresql", "ok": False}
    return {"engine": "postgresql", "ok": True, "version": version}


def serve(up, hours, keep):
    """Take a scheduled backup whenever the newest one is older than HOURS."""
    status = up.backups / "schedule.json"
    say(f"Scheduled backups every {hours:g}h, keeping {keep}")
    while True:
        try:
            newest = 0
            for item in up.list_backups():
                manifest = manifest_of(up.backups / item["name"])
                if manifest.get("kind") == "scheduled":
                    newest = max(newest, int(manifest.get("stamp") or 0))
            if time.time() - newest >= hours * 3600:
                target = create(up, "scheduled", os.getenv("STRATUM_RELEASE", ""))
                result = {"stamp": int(time.time()), "ok": True, "backup": target.name}
                if up.sqlite_path():
                    verify(up, target)
                result["pruned"] = prune(up, keep, ("scheduled",))
                status.write_text(json.dumps(result))
            offsite_turn(up)
        except (StepFailed, Refused, OSError, ValueError) as exc:
            say(f"Scheduled backup failed: {updater.redact(exc)}")
            status.write_text(
                json.dumps(
                    {
                        "stamp": int(time.time()),
                        "ok": False,
                        "error": updater.redact(exc),
                    }
                )
            )
        publish(up)
        time.sleep(60)


# ---------------------------------------------------------------- off-box copies

CHECK_DAYS = 7


def newest_scheduled(up):
    for item in up.list_backups():
        if manifest_of(up.backups / item["name"]).get("kind") == "scheduled":
            return up.backups / item["name"]
    return None


def offsite_push(up, target, dest=None):
    """Copy one backup out, and record how it went."""
    try:
        dest = dest or offsite.destination()
        if dest is None:
            raise StepFailed(
                "Off-box copies are not set up. Run: ./stratumctl backup offsite"
            )
        with locked(up.backups):
            up.verify(target)
            done = offsite.push(
                up.backups, target, dest, offsite.passphrase(), offsite.keep()
            )
    except (StepFailed, OSError, ValueError) as exc:
        offsite.note(
            up.backups,
            "pushed",
            ok=False,
            backup=target.name,
            error=updater.redact(exc),
        )
        raise
    offsite.note(up.backups, "pushed", ok=True, where=dest.label, **done)
    say(
        f"Copied {target.name} to {dest.label}, encrypted "
        f"({done['size'] // 2**20} MiB)"
        + (f"; removed {len(done['removed'])} older" if done["removed"] else "")
    )
    return done


def offsite_check(up, name="", database=None, dest=None):
    """Download the newest copy, decrypt it and restore it into a throwaway database.

    This is the proof that what is off the server can bring Stratum back. Without a
    throwaway PostgreSQL (the scheduler has none), the copy is still downloaded,
    decrypted and compared with its checksums, and the result says so."""
    backup = name
    try:
        dest = dest or offsite.destination()
        if dest is None:
            raise StepFailed(
                "Off-box copies are not set up. Run: ./stratumctl backup offsite"
            )
        with offsite._scratch(up.backups) as scratch:
            target = offsite.fetch(
                up.backups, dest, offsite.passphrase(), name, into=scratch
            )
            backup = target.name
            manifest = up.verify(target)
            if manifest["database"] == "sqlite" or database:
                checks = verify(up, target, database)["checks"]
                full = True
            else:
                checks, full = ["checksums"], False
    except (StepFailed, OSError, ValueError) as exc:
        offsite.note(
            up.backups, "checked", ok=False, backup=backup, error=updater.redact(exc)
        )
        raise
    offsite.note(
        up.backups, "checked", ok=True, backup=backup, full=full, checks=checks
    )
    say(
        f"Off-box copy of {backup} downloaded and decrypted: "
        + ("restored and checked" if full else "checksums match (no test restore)")
    )
    return {"backup": backup, "full": full, "checks": checks}


def offsite_turn(up):
    """What the scheduler does for off-box copies, each time round."""
    try:
        dest = offsite.destination()
    except StepFailed as exc:
        offsite.note(up.backups, "pushed", ok=False, error=updater.redact(exc))
        return
    if dest is None:
        return
    status = offsite.read_status(up.backups)
    target = newest_scheduled(up)
    sent = (status.get("pushed_ok") or {}).get("backup")
    last = status.get("pushed") or {}
    # A failed try is repeated after a while, not every minute.
    wait = 0 if last.get("ok") else offsite.RETRY
    if target and target.name != sent and time.time() - last.get("stamp", 0) >= wait:
        try:
            offsite_push(up, target, dest)
        except (StepFailed, OSError, ValueError) as exc:
            say(f"Off-box copy failed: {updater.redact(exc)}")
            return
    status = offsite.read_status(up.backups)
    days = float(os.getenv("STRATUM_OFFSITE_CHECK_DAYS", "") or CHECK_DAYS)
    if status.get("pushed_ok") and offsite.due(
        status, "checked", days * 86400, 6 * 3600
    ):
        try:
            offsite_check(up, dest=dest)
        except (StepFailed, OSError, ValueError) as exc:
            say(f"Off-box restore check failed: {updater.redact(exc)}")


def publish(up):
    """Tell the console how backups are doing: times and outcomes only, in the state
    volume where the API reads them for the Health page (GET /system/posture)."""
    try:
        schedule = json.loads((up.backups / "schedule.json").read_text())
    except (OSError, ValueError):
        schedule = {}
    newest = 0
    for item in up.list_backups():
        newest = max(newest, int(item.get("stamp") or 0))
    status = offsite.read_status(up.backups)
    try:
        on = offsite.destination() is not None
    except StepFailed:
        on = True

    def brief(part):
        found = status.get(part) or {}
        return {k: found[k] for k in ("stamp", "ok", "full") if k in found}

    summary = {
        "stamp": int(time.time()),
        "hours": float(os.getenv("STRATUM_BACKUP_HOURS", "24") or 24),
        "newest": newest,
        "failed": schedule.get("ok") is False,
        "offsite": on,
        "pushed": brief("pushed"),
        "pushed_ok": brief("pushed_ok"),
        "checked": brief("checked"),
        "checked_ok": brief("checked_ok"),
    }
    path = up.s.state / "backup-status.json"
    try:
        scratch = path.with_suffix(".tmp")
        scratch.write_text(json.dumps(summary))
        scratch.chmod(0o644)
        os.replace(scratch, path)
    except OSError:
        pass


def offsite_status(up):
    try:
        dest = offsite.destination()
    except StepFailed as exc:
        print(f"Destination: not usable ({updater.redact(exc)})")
        return
    if dest is None:
        print("Off-box copies are off.")
        return
    status = offsite.read_status(up.backups)

    def when(part):
        stamp = (status.get(part) or {}).get("stamp")
        if not stamp:
            return "never"
        return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(stamp))

    print(f"Destination: {dest.label}, keeping {offsite.keep()} copies")
    sent = status.get("pushed_ok") or {}
    print(
        f"Last copy sent: {when('pushed_ok')}"
        + (f" ({sent['backup']})" if sent else "")
    )
    last = status.get("pushed") or {}
    if last and not last.get("ok"):
        print(f"Last try failed {when('pushed')}: {last.get('error', '')}")
    checked = status.get("checked_ok") or {}
    kind = (
        "restored into a throwaway database"
        if checked.get("full")
        else "checksums only"
    )
    print(
        f"Last restore check: {when('checked_ok')}" + (f" ({kind})" if checked else "")
    )
    last = status.get("checked") or {}
    if last and not last.get("ok"):
        print(f"Last check failed {when('checked')}: {last.get('error', '')}")


def offsite_command(up, args):
    action = args.action
    if action == "passphrase":
        print(offsite.new_passphrase())
        return
    if action == "keygen":
        # Two lines for ./stratumctl: the private key for .env, then the public line.
        private, public = offsite.new_ssh_key()
        print(base64.b64encode(private.encode()).decode())
        print(public)
        return
    if action == "hostkey":
        line, fingerprint = offsite.host_key(args.name, args.port)
        print(line)
        say(f"Host key of {args.name}: {fingerprint}")
        return
    if action == "status":
        offsite_status(up)
        return
    dest = offsite.destination()
    if dest is None:
        raise StepFailed(
            "Off-box copies are not set up. Run: ./stratumctl backup offsite"
        )
    if action == "test":
        offsite.probe(dest, offsite.passphrase())
        say(
            f"A test file went to {dest.label}, came back and opened with the passphrase"
        )
    elif action == "list":
        for name, size in offsite.copies(dest):
            print(f"{name}  {max(1, size // 2**20)} MiB  encrypted")
    elif action == "push":
        offsite_push(up, resolve(up, args.name), dest)
    elif action == "check":
        offsite_check(
            up, "" if args.name == "latest" else args.name, args.database or None, dest
        )
    elif action == "fetch":
        with locked(up.backups):
            target = offsite.fetch(up.backups, dest, offsite.passphrase(), args.name)
            up.verify(target)
            up.own(target)
        say(
            f"Fetched and decrypted {target.name}. Restore it with: ./stratumctl restore {target.name}"
        )
        print(target.name)
    publish(up)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    make = commands.add_parser("create")
    make.add_argument("--kind", choices=KINDS, default="manual")
    make.add_argument("--release", default=os.getenv("STRATUM_RELEASE", ""))
    make.add_argument("--image", default=os.getenv("STRATUM_IMAGE", ""))
    commands.add_parser("list")
    check = commands.add_parser("verify")
    check.add_argument("name", nargs="?", default="latest")
    check.add_argument("--database", default=os.getenv("STRATUM_VERIFY_URL", ""))
    for name in ("check-restore", "restore", "kept"):
        commands.add_parser(name).add_argument("name")
    restore_args = commands.choices["restore"]
    restore_args.add_argument("--allow-older", action="store_true")
    commands.add_parser("applied")
    trim = commands.add_parser("prune")
    trim.add_argument(
        "--keep", type=int, default=int(os.getenv("STRATUM_BACKUP_KEEP", "14"))
    )
    trim.add_argument("--kind", action="append", choices=KINDS)
    commands.add_parser("probe")
    commands.add_parser("serve")
    away = commands.add_parser("offsite")
    away.add_argument(
        "action",
        choices=(
            "push",
            "list",
            "check",
            "fetch",
            "test",
            "status",
            "passphrase",
            "keygen",
            "hostkey",
        ),
    )
    away.add_argument("name", nargs="?", default="latest")
    away.add_argument("--port", default="22")
    away.add_argument("--database", default=os.getenv("STRATUM_VERIFY_URL", ""))
    args = parser.parse_args(argv)
    up = service()
    try:
        if args.command == "create":
            print(create(up, args.kind, args.release, args.image).name)
        elif args.command == "list":
            for item in up.list_backups():
                target = up.backups / item["name"]
                manifest = manifest_of(target)
                checked = target / "verified.json"
                print(
                    f"{item['name']}  {manifest.get('kind') or 'update':<11}  "
                    f"{manifest.get('database')}  {item['size'] // 2**20} MiB  "
                    f"{'verified' if checked.exists() else 'not verified'}"
                )
        elif args.command == "verify":
            verify(up, resolve(up, args.name), args.database or None)
        elif args.command == "check-restore":
            manifest = preflight(up, resolve(up, args.name))
            print(manifest.get("commit") or "")
        elif args.command == "restore":
            restore(up, resolve(up, args.name), args.allow_older)
        elif args.command == "applied":
            print("\n".join(up.applied()))
        elif args.command == "kept":
            target = resolve(up, args.name)
            manifest = up.verify(target)
            say(up.kept(manifest.get("rows") or manifest.get("tables") or {}))
        elif args.command == "prune":
            if args.keep < 1:
                parser.error("--keep must be at least 1")
            kinds = args.kind or ["scheduled", "pre-upgrade", "pre-restore"]
            for name in prune(up, args.keep, kinds):
                say(f"Removed {name}")
        elif args.command == "probe":
            print(json.dumps(probe(up)))
        elif args.command == "offsite":
            offsite_command(up, args)
        elif args.command == "serve":
            hours = float(os.getenv("STRATUM_BACKUP_HOURS", "24"))
            keep = int(os.getenv("STRATUM_BACKUP_KEEP", "14"))
            serve(up, max(hours, 1.0), max(keep, 1))
    except Refused as exc:
        say(f"Refused: {exc}")
        if args.command == "check-restore":
            manifest = manifest_of(resolve(up, args.name))
            print(manifest.get("commit") or "")
        return exc.code
    except StepFailed as exc:
        say(f"Failed: {updater.redact(exc)}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
