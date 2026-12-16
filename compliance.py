"""Template checks only expose outcomes. Evaluate the latest sanitized snapshot."""

import json
import re

from cryptography.fernet import InvalidToken
from fastapi import HTTPException
from pydantic import BaseModel, Field

import db
from db import run, vault
from tenancy import audit, require_admin, scope

TEMPLATES = {
    "ntp": ("NTP server configured", r"\bntp\b.*\b(server|peer|servers)\b"),
    "logging": (
        "Remote logging configured",
        r"\b(logging|syslog)\b.*\b(host|server|remote|servers)\b|\blogging \d+\.\d+",
    ),
    "ssh": (
        "SSH explicitly configured",
        r"\b(ip ssh version 2|transport input ssh|services/ssh|ssh.server)\b",
    ),
    "lldp": (
        "LLDP explicitly enabled",
        r"\b(feature lldp|lldp run|protocols/lldp|lldp/enabled)\b",
    ),
    "banner": ("Login banner present", r"\b(banner|login/message)\b"),
}


class Policy(BaseModel):
    site: str
    templates: set[str] = Field(max_length=10)


def save(user, x):
    require_admin(user)
    if not x.templates <= TEMPLATES.keys():
        raise HTTPException(422, "Unknown template")
    with db.engine.begin() as c:
        if not run(
            c,
            "SELECT 1 FROM sites WHERE tenant=:tenant AND name=:s AND (:scope='' OR name=:scope)",
            s=x.site,
            **scope(user),
        ).first():
            raise HTTPException(404, "Site unavailable")
        run(
            c,
            """INSERT INTO config_policies VALUES(:t,:s,:v) ON CONFLICT(tenant,site) DO UPDATE SET templates=:v""",
            t=user["tenant"],
            s=x.site,
            v=json.dumps(sorted(x.templates)),
        )
        audit(c, user, "Compliance templates", x.site, x.site)
    return {"saved": True}


def report(user):
    require_admin(user)
    with db.engine.connect() as c:
        policies = {
            r.site: json.loads(r.templates)
            for r in run(
                c,
                "SELECT site,templates FROM config_policies WHERE tenant=:tenant AND (:scope='' OR site=:scope)",
                **scope(user),
            )
        }
        rows = []
        for r in run(
            c,
            """SELECT d.name,d.site,v.stamp,v.encrypted,j.outcome FROM devices d
            LEFT JOIN backup_jobs j ON j.device=d.id
            LEFT JOIN site_versions v ON v.id=(SELECT id FROM site_versions WHERE device=d.id ORDER BY sequence_no DESC LIMIT 1)
            WHERE d.tenant=:tenant AND (:scope='' OR d.site=:scope) ORDER BY d.site,d.name""",
            **scope(user),
        ):
            selected = policies.get(r.site, [])
            content = None
            if selected and r.encrypted and r.outcome != "unavailable":
                try:
                    text = vault().decrypt(r.encrypted.encode()).decode()
                    content = "\n".join(
                        line
                        for line in text.lower().splitlines()
                        if not line.strip().startswith(
                            ("no ", "delete ", "deactivate ")
                        )
                        and not line.endswith((" = false", " = null"))
                    )
                except InvalidToken:
                    pass
            checks = {
                k: (
                    "Unavailable"
                    if content is None
                    else "Pass"
                    if re.search(TEMPLATES[k][1], content)
                    else "Fail"
                )
                for k in selected
            }
            rows.append(
                {"name": r.name, "site": r.site, "stamp": r.stamp, "checks": checks}
            )
    return {
        "templates": {k: v[0] for k, v in TEMPLATES.items()},
        "policies": policies,
        "devices": rows,
    }
