"""Getting started: the steps a new administrator takes to set up an organization.

A step is done when the organization shows it (a site exists, a device answered a
poll), so progress is right however the work was done and for whoever looks. Only
what was skipped or hidden is stored (migration 093). setup_guide.js holds the
words and opens the console's own forms; nothing here changes the network.
"""

from __future__ import annotations

import json
from typing import Literal

from pydantic import BaseModel, ConfigDict

import mail
from db import now, run
from tenancy import active_globals, require_admin

# In the order they are shown. The optional ones can be marked "not needed".
STEPS = (
    "networks",
    "sites",
    "connector",
    "devices",
    "alerts",
    "quarantine",
    "backups",
    "logs",
    "people",
    "account",
)
OPTIONAL = {"connector", "alerts", "quarantine", "backups", "logs", "people"}


class Change(BaseModel):
    model_config = ConfigDict(extra="forbid")
    step: (
        Literal["connector", "alerts", "quarantine", "backups", "logs", "people"] | None
    ) = None
    skipped: bool = True
    hidden: bool | None = None


def _saved(c, tenant):
    row = run(
        c, "SELECT skipped,hidden FROM setup_guides WHERE tenant=:t", t=tenant
    ).first()
    return (set(json.loads(row.skipped)), bool(row.hidden)) if row else (set(), False)


def _alerts(c, tenant):
    """The parts of a working alert: a rule, and for email a mailbox with recipients."""
    sender, recipients = mail.effective(c, tenant)
    parts = {
        "mailbox": bool(sender and sender["status"] in ("ready", "untested")),
        "recipients": bool(recipients),
        "rule": False,
    }
    delivers = False
    for site, stored in run(
        c, "SELECT site,channels FROM alert_rules WHERE tenant=:t", t=tenant
    ).all():
        channels = json.loads(stored)
        if not channels:
            continue
        parts["rule"] = True
        if set(channels) - {"email"}:
            delivers = True  # Teams, Slack, PagerDuty or a webhook.
        elif not delivers:
            own, people = mail.effective(c, tenant, site)
            delivers = bool(own and own["status"] in ("ready", "untested") and people)
    return parts, delivers


def read(c, user):
    require_admin(user, organization=True)
    tenant = user["tenant"]

    def number(sql):
        return run(c, sql, t=tenant, n=user["name"]).scalar() or 0

    networks = run(
        c, "SELECT networks FROM organizations WHERE id=:t", t=tenant
    ).scalar()
    sites = number("SELECT COUNT(*) FROM sites WHERE tenant=:t")
    paired = number(
        """SELECT COUNT(*) FROM site_connectors WHERE tenant=:t
        AND certificate IS NOT NULL AND revoked IS NULL"""
    )
    devices = number("SELECT COUNT(*) FROM devices WHERE tenant=:t")
    answered = devices and number(
        """SELECT 1 FROM samples s JOIN devices d ON d.id=s.device
        WHERE d.tenant=:t AND s.status IN ('online','partial') LIMIT 1"""
    )
    backups = number(
        """SELECT 1 FROM devices d WHERE d.tenant=:t AND (
        EXISTS(SELECT 1 FROM backup_jobs b WHERE b.device=d.id AND b.hours>0)
        OR EXISTS(SELECT 1 FROM config_versions v WHERE v.device=d.id)) LIMIT 1"""
    )
    logs = number("SELECT 1 FROM syslog_senders WHERE tenant=:t LIMIT 1") or number(
        "SELECT 1 FROM syslog_messages WHERE tenant=:t LIMIT 1"
    )
    people = number(
        "SELECT COUNT(*) FROM memberships WHERE tenant=:t AND username<>:n"
    ) + active_globals(c, besides=user["name"])
    # Single sign-on accounts have their second step at the identity provider.
    secured = number(
        """SELECT 1 FROM users WHERE name=:n AND :t<>''
        AND (mfa_secret IS NOT NULL OR sso_provider IS NOT NULL)"""
    )
    parts, delivers = _alerts(c, tenant)
    site_networks = number(
        "SELECT COUNT(*) FROM sites WHERE tenant=:t AND networks<>''"
    )
    done = {
        # A server can allow networks for every organization in its own settings.
        # Once devices are in, that was enough.
        "networks": bool(networks or site_networks or devices),
        "sites": bool(sites),
        "connector": bool(paired),
        "devices": bool(answered),
        "alerts": delivers,
        "quarantine": bool(
            number(
                "SELECT 1 FROM quarantine_networks WHERE tenant=:t AND state='ready' LIMIT 1"
            )
        ),
        "backups": bool(backups),
        "logs": bool(logs),
        "people": bool(people),
        "account": bool(secured),
    }
    skipped, hidden = _saved(c, tenant)
    return {
        "hidden": hidden,
        "networks": networks or "",
        "alerts": parts,
        "steps": [
            {
                "id": s,
                "done": done[s],
                "optional": s in OPTIONAL,
                "skipped": s in skipped and not done[s],
            }
            for s in STEPS
        ],
    }


def change(c, user, data):
    require_admin(user, organization=True)
    tenant = user["tenant"]
    # Two administrators can skip different steps at the same moment.
    run(c, "UPDATE organizations SET name=name WHERE id=:t", t=tenant)
    skipped, hidden = _saved(c, tenant)
    if data.step:
        (skipped.add if data.skipped else skipped.discard)(data.step)
    if data.hidden is not None:
        hidden = data.hidden
    run(
        c,
        """INSERT INTO setup_guides(tenant,skipped,hidden,updated,actor)
        VALUES(:t,:s,:h,:u,:a) ON CONFLICT(tenant) DO UPDATE SET
        skipped=:s,hidden=:h,updated=:u,actor=:a""",
        t=tenant,
        s=json.dumps(sorted(skipped)),
        h=int(hidden),
        u=now(),
        a=user["name"],
    )
    return read(c, user)
