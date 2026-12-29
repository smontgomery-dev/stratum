"""Dismissed alerts of the Security section.

The pages of the Security section say what they found, and ``security_overview.js`` turns
that into the marks in the menu. An administrator can dismiss an alert: its mark goes for
everybody who sees that site, and the finding stays on its page. Detection, email and
incidents do not change. This module only remembers what was dismissed.

A dismissed alert returns when it gets more serious, and otherwise after a while: things
that happen (a client on a threat list, a locked port) after ``EVENT`` seconds, and things
that stay as they are until somebody works on them (a CVE, a firewall rule) after ``STATE``.
Decoys and intrusion detection keep their own "handled" and are not here.
"""

from typing import Annotated, Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

import db
from db import now, run
from tenancy import audit, require_admin, scope

DAY = 86400
EVENT, STATE = 7 * DAY, 30 * DAY
# How long a page's alerts stay dismissed.
KEPT = {
    "suspicious": EVENT,
    "lan-threats": EVENT,
    "quarantine": EVENT,
    "security": EVENT,
    "firewall": EVENT,
    "decrypted": EVENT,
    "intrusion": EVENT,
    "threatintel": EVENT,
    "dnslookups": EVENT,
    "cves": STATE,
    "firewall-rules": STATE,
    "exposure": STATE,
    "segmentation": STATE,
}
# Pages that name no client, for people with monitor-only access, and pages for administrators.
PLAIN = {"cves", "security", "firewall"}
ADMIN = {"quarantine", "firewall-rules", "decrypted", "intrusion", "dnslookups", "exposure", "segmentation"}  # fmt: skip


class Alert(BaseModel):
    model_config = ConfigDict(extra="forbid")
    page: Literal[tuple(KEPT)]
    site: str = Field(min_length=1, max_length=80)
    item: str = Field(min_length=1, max_length=500)
    severity: Literal["high", "medium"] = "medium"


class Alerts(BaseModel):
    model_config = ConfigDict(extra="forbid")
    alerts: Annotated[list[Alert], Field(min_length=1, max_length=1000)]


def dismissed(user, site=""):
    """What is dismissed now in the sites this person sees."""
    pages = set(KEPT)
    if user.get("monitor_only"):
        pages &= PLAIN
    if user["role"] != "admin":
        pages -= ADMIN
    with db.engine.connect() as c:
        rows = run(
            c,
            """SELECT site,page,item,severity,actor,stamp,until FROM security_dismissed
            WHERE tenant=:tenant AND (:scope='' OR site=:scope) AND (:site='' OR site=:site)
            AND until>:t ORDER BY stamp DESC,page,item,site""",
            site=site,
            t=now(),
            **scope(user),
        ).mappings()
        return {"dismissed": [dict(r) for r in rows if r["page"] in pages]}


def _sites(c, user, alerts):
    """Refuses a site that is not this person's."""
    mine = set(
        run(
            c,
            "SELECT name FROM sites WHERE tenant=:tenant AND (:scope='' OR name=:scope)",
            **scope(user),
        ).scalars()
    )
    if any(a.site not in mine for a in alerts):
        raise HTTPException(404, "Site unavailable")


def _record(c, user, action, alerts):
    """One line in the audit log for each page and site."""
    groups: dict[tuple, list] = {}
    for a in alerts:
        groups.setdefault((a.page, a.site), []).append(a.item)
    for (page, site), items in sorted(groups.items()):
        audit(
            c, user, action, page, site,
            {"alerts": len(items), "items": [i[:120] for i in items[:20]]},
        )  # fmt: skip


def _forget(c, user, a):
    run(
        c,
        """DELETE FROM security_dismissed WHERE tenant=:t AND site=:s AND page=:p AND item=:i""",
        t=user["tenant"],
        s=a.site,
        p=a.page,
        i=a.item,
    )


def dismiss(user, data: Alerts):
    require_admin(user)
    t = now()
    alerts = list({(a.page, a.site, a.item): a for a in data.alerts}.values())
    with db.engine.begin() as c:
        _sites(c, user, alerts)
        run(c, "DELETE FROM security_dismissed WHERE until<=:t", t=t)
        for a in alerts:
            _forget(c, user, a)
            run(
                c,
                """INSERT INTO security_dismissed(tenant,site,page,item,severity,actor,stamp,until)
                VALUES(:t,:s,:p,:i,:v,:a,:n,:u)""",
                t=user["tenant"],
                s=a.site,
                p=a.page,
                i=a.item,
                v=a.severity,
                a=user["name"],
                n=t,
                u=t + KEPT[a.page],
            )
        _record(c, user, "dismiss security alerts", alerts)
    return {"ok": True}


def restore(user, data: Alerts):
    require_admin(user)
    with db.engine.begin() as c:
        _sites(c, user, data.alerts)
        for a in data.alerts:
            _forget(c, user, a)
        _record(c, user, "bring back security alerts", data.alerts)
    return {"ok": True}
