"""Organization firmware policy, evaluated within the active device scope."""

import json

from fastapi import HTTPException
from pydantic import BaseModel, Field

import db
from db import run
from drivers import DRIVERS
from tenancy import audit, require_admin, scope


class Target(BaseModel):
    platform: str
    version: str = Field(max_length=96)


def set_target(user, x):
    require_admin(user, organization=True)
    if x.platform not in DRIVERS or not x.version.isprintable():
        raise HTTPException(422, "Invalid platform or release")
    with db.engine.begin() as c:
        run(
            c,
            """INSERT INTO firmware_targets VALUES(:t,:p,:v)
        ON CONFLICT(tenant,platform) DO UPDATE SET version=:v""",
            t=user["tenant"],
            p=x.platform,
            v=x.version.strip(),
        )
        audit(c, user, "Firmware target", x.platform)
    return {"saved": True}


def inventory(user):
    with db.engine.connect() as c:
        targets = dict(
            run(
                c,
                "SELECT platform,version FROM firmware_targets WHERE tenant=:t",
                t=user["tenant"],
            ).all()
        )
        rows = []
        for d in run(
            c,
            "SELECT id,name,platform,site,latest FROM devices WHERE tenant=:tenant AND (:scope='' OR site=:scope) ORDER BY platform,name",
            **scope(user),
        ):
            latest = json.loads(d.latest or "{}")
            version = latest.get("release")
            target = targets.get(d.platform)
            status = (
                "Unknown"
                if not version
                else "No target"
                if not target
                else "Compliant"
                if target == version
                else "Mismatch"
            )
            rows.append(
                {
                    "id": d.id,
                    "name": d.name,
                    "platform": d.platform,
                    "site": d.site,
                    "model": latest.get("model"),
                    "version": version,
                    "target": target,
                    "status": status,
                }
            )
        return {"targets": targets, "devices": rows}
