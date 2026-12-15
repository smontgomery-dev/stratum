"""API side of in-app updates. The API never runs git, Docker or a shell.

It only reads the updater's status file and queues a request in the shared
state volume. The separate updater service (updater.py) owns the work.
"""

import json
import os
import re
import secrets
from pathlib import Path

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


def read_status():
    try:
        status = json.loads((folder() / "status.json").read_text())
    except (OSError, ValueError):
        return {"enabled": False}
    if not isinstance(status, dict):
        return {"enabled": False}
    status["enabled"] = db.now() - int(status.get("heartbeat") or 0) <= STALE_SECONDS
    status["pending"] = (folder() / "request.json").exists()
    return status


def require_platform(user):
    # Updates replace code for every organization, so only platform owners may run them.
    tenancy.require_admin(user, platform=True)
    if user["tenant"] != "default":
        raise HTTPException(403, "Open the platform organization to manage updates")


def status(user):
    require_platform(user)
    return read_status()


def queue(user, action, commit=None):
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
    request = {
        "id": secrets.token_hex(8),
        "action": action,
        "commit": commit,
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
            "request update" if action == "apply" else "check for updates",
            commit[:12] if commit else "",
        )
    return {"id": request["id"]}
