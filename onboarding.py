"""New customer onboarding: a six-step wizard for Global administrators, saved as a
draft after every step (multi-tenant administration, phase 7).

1. Organization  profile (name, display name, customer identifier, time zone, contact)
2. Sign-in       the customer's Cloudflare Access address (hostname, AUD, Microsoft 365
                 tenant ID). Stratum shows what to set in Cloudflare and Entra; it never
                 asks for Cloudflare API credentials and changes nothing there.
3. Administrator the customer's first administrator, invited to that address
4. Sites         the first sites (optional)
5. Connector     how to install the site connector (informational)
6. Review        open the organization (draft → active)

The organization exists from step 1 with status ``draft``: hidden from everyone
but Global administrators, so a half-finished customer never shows up for its
people. ``onboarding`` keeps the step and what was entered, so anyone with Global
rights can continue the draft later. Each step calls the same functions as the
rest of the console (tenancy.save_organization, cf_access.save_app,
administrators.create, tenancy.save_site), with the same checks and audit.
"""

from __future__ import annotations

import json
import os
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

import administrators
import cf_access
from db import now, run
from tenancy import (
    Organization,
    OrganizationStatus,
    Removal,
    Site,
    checked,
    delete_organization,
    log,
    require_admin,
    save_organization,
    save_site,
    set_status,
)

STEPS = ("organization", "sign-in", "administrator", "sites", "connector", "review")


class DraftOrganization(Organization):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    status: Literal["draft"] = "draft"


def _in(user, tenant: str) -> dict:
    """Act inside the draft organization, as Global administrators may."""
    return {**user, "tenant": tenant, "scope": "", "role": "admin", "access": "full"}


def _draft(c, tenant: str) -> dict:
    row = (
        run(
            c,
            """SELECT b.step,b.data,b.updated,b.actor,o.name,o.status FROM onboarding b
            JOIN organizations o ON o.id=b.tenant WHERE b.tenant=:t""",
            t=tenant,
        )
        .mappings()
        .first()
    )
    if row is None:
        raise HTTPException(404, "No onboarding draft for that organization")
    if row["status"] != "draft":
        raise HTTPException(409, "That organization is already open")
    return dict(row) | {"data": json.loads(row["data"])}


def _save(c, user, tenant: str, step: int, data: dict):
    run(
        c,
        "UPDATE onboarding SET step=:s,data=:d,updated=:t,actor=:a WHERE tenant=:id",
        s=step,
        d=json.dumps(data),
        t=now(),
        a=user["name"],
        id=tenant,
    )


def drafts(c, user) -> list[dict]:
    require_admin(user, platform=True)
    return [
        {
            "id": r["tenant"],
            "name": r["name"],
            "step": r["step"],
            "updated": r["updated"],
            "actor": r["actor"],
        }
        for r in run(
            c,
            """SELECT b.tenant,b.step,b.updated,b.actor,o.name FROM onboarding b
            JOIN organizations o ON o.id=b.tenant WHERE o.status='draft'
            ORDER BY b.updated DESC""",
        ).mappings()
    ]


def start(c, user, data: DraftOrganization) -> dict:
    """Step 1 for a new customer: the organization, as a draft."""
    require_admin(user, platform=True)
    made = save_organization(c, user, data)
    tenant = made["id"]
    t = now()
    entered = {"organization": data.model_dump(mode="json", exclude={"status"})}
    run(
        c,
        """INSERT INTO onboarding(tenant,step,data,created,updated,actor)
        VALUES(:id,2,:d,:t,:t,:a)""",
        id=tenant,
        d=json.dumps(entered),
        t=t,
        a=user["name"],
    )
    log(c, user["name"], "onboarding started", data.name, tenant)
    return read(c, user, tenant)


def read(c, user, tenant: str) -> dict:
    require_admin(user, platform=True)
    draft = _draft(c, tenant)
    app = (
        run(c, "SELECT * FROM access_apps WHERE tenant=:t", t=tenant).mappings().first()
    )
    sites = [
        r[0]
        for r in run(
            c, "SELECT name FROM sites WHERE tenant=:t ORDER BY name", t=tenant
        )
    ]
    people = [
        r[0]
        for r in run(
            c,
            "SELECT username FROM memberships WHERE tenant=:t ORDER BY username",
            t=tenant,
        )
    ]
    team = (os.getenv("STRATUM_ACCESS_TEAM_DEFAULT") or "stratumnetops").strip()
    team = team if "." in team else team + ".cloudflareaccess.com"
    return {
        "id": tenant,
        "name": draft["name"],
        "step": draft["step"],
        "steps": STEPS,
        "data": draft["data"],
        "updated": draft["updated"],
        "actor": draft["actor"],
        "address": None
        if app is None
        else {
            k: app[k]
            for k in (
                "id",
                "hostname",
                "team_domain",
                "audience",
                "entra_tenant",
                "idp",
                "status",
            )
        },
        "sites": sites,
        "people": people,
        # What the customer and the Cloudflare administrator set by hand.
        "guide": {
            "team": team,
            "entity_id": "https://" + team,
            "reply_url": f"https://{team}/cdn-cgi/access/callback",
            "saml_attributes": [cf_access.ENTRA_TENANT, cf_access.ENTRA_OBJECT],
            "connector_host": os.getenv("CONNECTOR_HOST", ""),
        },
    }


class Step(BaseModel):
    model_config = ConfigDict(extra="forbid")
    step: int = Field(ge=1, le=5)
    # The step's fields, checked by the step itself.
    data: dict = Field(default_factory=dict)
    skip: bool = False


def advance(c, user, tenant: str, body: Step) -> dict:
    """Apply one step and save the draft at the next one."""
    require_admin(user, platform=True)
    draft = _draft(c, tenant)
    entered = draft["data"]
    inside = _in(user, tenant)
    d = body.data
    if body.step == 1:
        org = checked(Organization, d)
        current = run(
            c, "SELECT collector FROM organizations WHERE id=:t", t=tenant
        ).scalar()
        if org.collector != current:
            org = org.model_copy(update={"collector": current})
        save_organization(c, inside, org, edit=True)
        entered["organization"] = org.model_dump(mode="json")
    elif body.step == 2 and not body.skip:
        existing = run(
            c, "SELECT id FROM access_apps WHERE tenant=:t", t=tenant
        ).scalar()
        app = checked(cf_access.App, d | {"tenant": tenant, "id": existing})
        made = cf_access.save_app(c, user, app)
        entered["address"] = made["id"]
    elif body.step == 3 and not body.skip:
        if run(
            c, "SELECT 1 FROM memberships WHERE tenant=:t AND access='full'", t=tenant
        ).first():
            raise HTTPException(
                409, "This organization already has an administrator. Skip this step."
            )
        app = run(c, "SELECT id FROM access_apps WHERE tenant=:t", t=tenant).scalar()
        data = checked(
            administrators.NewAdministrator,
            {"access": "full", "sign_in": "access" if app else "password", "app": app}
            | d,
        )
        if data.global_admin:
            raise HTTPException(
                422, "A customer's first administrator is an organization administrator"
            )
        administrators.create(c, inside, data)
        entered["administrator"] = {
            "username": data.username,
            "email": data.email,
            "sign_in": data.sign_in,
        }
    elif body.step == 4 and not body.skip:
        names = d.get("sites") or []
        if not isinstance(names, list) or len(names) > 120:
            raise HTTPException(422, "List up to 120 site names")
        for name in names:
            if not isinstance(name, str) or not name.strip():
                continue
            if run(
                c,
                "SELECT 1 FROM sites WHERE tenant=:t AND name=:n",
                t=tenant,
                n=name.strip(),
            ).first():
                continue
            save_site(c, inside, checked(Site, {"name": name.strip()}))
        entered["sites"] = [
            n.strip() for n in names if isinstance(n, str) and n.strip()
        ]
    elif body.step == 5:
        entered["connector"] = "later" if body.skip else "noted"
    if body.skip:
        entered.setdefault("skipped", [])
        if STEPS[body.step - 1] not in entered["skipped"]:
            entered["skipped"].append(STEPS[body.step - 1])
    _save(c, user, tenant, max(draft["step"], body.step + 1), entered)
    return read(c, user, tenant)


def finish(c, user, tenant: str, skip: bool = False) -> dict:
    """Step 6: open the organization to its people.

    ``skip`` leaves out the steps that are left. Each can be done later from the
    console's own pages, so nobody has to stay shut out behind an unfinished draft.
    """
    require_admin(user, platform=True)
    draft = _draft(c, tenant)
    if draft["step"] < 6 and not skip:
        raise HTTPException(409, "Finish or skip the earlier steps first")
    result = set_status(c, user, OrganizationStatus(id=tenant, status="active"))
    run(c, "DELETE FROM onboarding WHERE tenant=:t", t=tenant)
    log(c, user["name"], "onboarding finished", draft["name"], tenant)
    return result


def discard(c, user, tenant: str, confirm: str):
    """Delete a draft organization and everything the wizard created in it."""
    require_admin(user, platform=True)
    _draft(c, tenant)
    for app in (
        run(c, "SELECT id FROM access_apps WHERE tenant=:t", t=tenant).scalars().all()
    ):
        for table in ("access_invites", "access_links"):
            run(c, f"DELETE FROM {table} WHERE app=:a", a=app)
        run(c, "DELETE FROM sessions WHERE access_app=:a", a=app)
        run(c, "DELETE FROM access_apps WHERE id=:a", a=app)
    run(c, "DELETE FROM onboarding WHERE tenant=:t", t=tenant)
    cf_access.invalidate()
    return delete_organization(c, user, Removal(id=tenant, confirm=confirm))
