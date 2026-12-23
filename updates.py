"""API side of in-app updates. The API never runs git, Docker or a shell.

It only reads the updater's status file and queues a request in the shared
state volume. The separate updater service (updater.py) owns the work.
"""

import json
import os
import re
import secrets
from pathlib import Path
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, Field

import db
import tenancy

COMMIT = re.compile(r"^[0-9a-f]{40}$")
# The updater refreshes its heartbeat every few seconds while it runs.
STALE_SECONDS = 30


def folder() -> Path:
    return db.root / "update"


class Apply(BaseModel):
    commit: str = Field(pattern=COMMIT.pattern)


class Rollback(BaseModel):
    commit: str = Field(pattern=COMMIT.pattern)
    # Must be true when the version predates applied migrations: a backup is
    # restored and changes made since it are lost.
    restore: bool = False


class Preferences(BaseModel):
    # The same choices the updater accepts (updater.CHECK_CHOICES, KEEP_CHOICES).
    check_hours: Literal[0, 6, 24, 168]
    keep: int = Field(ge=1, le=20)


def database():
    """Where the data lives, for the Settings page. Never the password."""
    url = db.engine.url
    info: dict[str, object] = {
        "engine": "postgresql" if url.get_backend_name() == "postgresql" else "sqlite"
    }
    if info["engine"] == "postgresql":
        info["location"] = (
            f"{url.host or 'local socket'}:{url.port or 5432}/{url.database or ''}"
        )
        # install.sh names the bundled PostgreSQL service "db".
        info["bundled"] = url.host == "db"
    else:
        info["location"] = "State volume"
        info["bundled"] = True
    info["key"] = "environment" if os.getenv("STRATUM_KEY") else "state volume"
    with db.engine.connect() as c:
        applied = sorted(r[0] for r in db.run(c, "SELECT version FROM migrations"))
    info["migrations"] = len(applied)
    info["schema"] = applied[-1].removesuffix(".sql") if applied else ""
    return info


def read_status():
    try:
        status = json.loads((folder() / "status.json").read_text())
    except (OSError, ValueError):
        return {"enabled": False}
    if not isinstance(status, dict):
        return {"enabled": False}
    # The updater also refreshes a separate heartbeat file from a background
    # thread, so it reads as running during a long build or backup.
    try:
        beat = int((folder() / "heartbeat").read_text().strip() or 0)
    except (OSError, ValueError):
        beat = 0
    last = max(int(status.get("heartbeat") or 0), beat)
    status["enabled"] = db.now() - last <= STALE_SECONDS
    status["pending"] = (folder() / "request.json").exists()
    return status


def require_platform(user):
    # Updates replace code for every organization, so only platform owners may run them.
    tenancy.require_admin(user, platform=True)
    if user["tenant"] != "default":
        raise HTTPException(403, "Open the platform organization to manage updates")


def status(user):
    require_platform(user)
    return {**read_status(), "database": database()}


def save_preferences(user, preferences: Preferences):
    require_platform(user)
    target = folder() / "settings.json"
    temporary = folder() / f".settings-{secrets.token_hex(4)}"
    try:
        folder().mkdir(exist_ok=True)
        temporary.write_text(json.dumps(preferences.model_dump()))
        os.replace(temporary, target)
    except OSError as exc:
        raise HTTPException(503, "Settings could not be saved") from exc
    with db.engine.begin() as c:
        tenancy.log(
            c,
            user["name"],
            "change update settings",
            f"check every {preferences.check_hours}h, keep {preferences.keep} backups",
        )
    return preferences.model_dump()


def queue(user, action, commit=None, restore=False):
    require_platform(user)
    current = read_status()
    if not current["enabled"]:
        raise HTTPException(409, "The updater service is not running")
    if current["pending"] or (current.get("run") or {}).get("state") in (
        "queued",
        "running",
        "rolling back",
    ):
        raise HTTPException(409, "An update task is already in progress")
    if action == "apply" and commit != current.get("available"):
        raise HTTPException(
            409, "Check for updates again. The available version changed"
        )
    if action == "rollback":
        offered = {v.get("commit"): v for v in current.get("versions") or []}
        choice = offered.get(commit)
        if not choice:
            raise HTTPException(
                409,
                "Choose a version from the list. The list of earlier versions changed",
            )
        if not choice.get("allowed"):
            raise HTTPException(
                409, choice.get("note") or "This version cannot be restored"
            )
        if choice.get("undo") and not restore:
            raise HTTPException(
                409,
                "This version predates database changes. Confirm restoring the backup, "
                "which loses changes made since it was taken",
            )
    request = {
        "id": secrets.token_hex(8),
        "action": action,
        "commit": commit,
        "restore": bool(restore),
        "actor": user["name"],
        "stamp": db.now(),
    }
    target = folder() / "request.json"
    temporary = folder() / f".request-{request['id']}"
    try:
        temporary.write_text(json.dumps(request))
        os.replace(temporary, target)
    except OSError as exc:
        raise HTTPException(503, "Update request could not be queued") from exc
    with db.engine.begin() as c:
        tenancy.log(
            c,
            user["name"],
            {
                "apply": "request update",
                "rollback": "request rollback",
            }.get(action, "check for updates"),
            (commit[:12] if commit else "")
            + (" with backup restore" if action == "rollback" and restore else ""),
        )
    return {"id": request["id"]}


# How the scheduled backups of Stratum itself are doing. system_backup.py writes
# backup-status.json into the state volume once a minute while the schedule is on.
BACKUP_GRACE = 2 * 3600
OFFSITE_LATE = 26 * 3600


def backup_findings():
    """Findings for the Health page (GET /system/posture). Fixed text only."""
    try:
        seen = json.loads((db.root / "backup-status.json").read_text())
        stamp = int(seen["stamp"])
        hours = float(seen.get("hours") or 24)
    except (OSError, ValueError, KeyError, TypeError):
        # No schedule ever ran here, or backups are taken another way.
        return []
    t = db.now()

    def at(part):
        found = seen.get(part)
        return int(found.get("stamp") or 0) if isinstance(found, dict) else 0

    def finding(name, text, tone="stale"):
        return {"id": name, "tone": tone, "text": text}

    if t - stamp > BACKUP_GRACE:
        return [
            finding(
                "backup-stopped",
                "Scheduled backups of Stratum stopped reporting. On the server, run "
                "./stratumctl backup schedule on and check docker compose logs backup.",
            )
        ]
    found = []
    newest = int(seen.get("newest") or 0)
    if seen.get("failed") or t - newest > hours * 3600 + BACKUP_GRACE:
        found.append(
            finding(
                "backup-failed",
                "The last scheduled backup of Stratum failed, or the newest backup is "
                "older than the schedule. On the server, see docker compose logs backup.",
            )
        )
    if not seen.get("offsite"):
        found.append(
            finding(
                "backup-local",
                "Backups of Stratum stay on this server, so losing the server loses "
                "them too. On the server, run ./stratumctl backup offsite to keep "
                "encrypted copies somewhere else.",
                "info",
            )
        )
        return found
    if t - at("pushed_ok") > hours * 3600 + OFFSITE_LATE:
        found.append(
            finding(
                "backup-offsite",
                "No backup of Stratum reached the off-box destination lately. The "
                "copies there are getting old. On the server, run "
                "./stratumctl backup offsite status.",
            )
        )
    elif at("checked") > at("checked_ok"):
        found.append(
            finding(
                "backup-restore-check",
                "The last restore check of the off-box backup failed. On the server, "
                "run ./stratumctl backup offsite verify.",
            )
        )
    return found
