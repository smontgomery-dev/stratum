"""The Administrators page: who has access, how they sign in, and the actions on
one person (multi-tenant administration, phase 5).

Access itself is granted by tenancy.assign and revoked by tenancy.revoke; Global
administrator, disabling and ending sessions are tenancy.set_global,
set_disabled and end_sessions. This module adds the directory (enriched with
profile, sign-in and session facts), the Add administrator flow (account,
access, and a Cloudflare Access invitation in one step), copying one person's
access to another, and profile edits. An organization administrator sees and
changes only their organization; profile edits only for people whose access is
entirely inside it.
"""

from __future__ import annotations

import re
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, SecretStr

import cf_access
import profile_pictures
import sso
from db import now, run
from tenancy import (
    Member,
    SiteGrant,
    TagGrant,
    access_snapshot,
    assign,
    delegation,
    denied,
    list_members,
    log,
    require_admin,
)

EMAIL = re.compile(r"^[^@\s]{1,200}@[^@\s]{1,200}$")
ACCESS_PROVIDER = "cloudflare-access"


def _facts(c, names: list[str], tenant: str | None) -> dict[str, dict]:
    """Profile, status, last sign-in, open sessions and Access bindings. With a
    tenant, only that organization's addresses (and the internal one is left out)."""
    if not names:
        return {}
    out: dict[str, dict] = {}
    t = now()
    sessions = dict(
        run(
            c,
            "SELECT owner,COUNT(*) FROM sessions WHERE expires>:t GROUP BY owner",
            t=t,
        ).all()
    )
    for r in run(
        c,
        """SELECT name,role,email,display_name,disabled,last_login,admin_source,
        sso_provider FROM users""",
    ).mappings():
        if r["name"] in names:
            out[r["name"]] = {
                "email": r["email"],
                "display_name": r["display_name"],
                "disabled": bool(r["disabled"]),
                "last_login": r["last_login"],
                "global": r["role"] == "admin",
                "sign_in": "access"
                if r["sso_provider"] == ACCESS_PROVIDER
                else "sso"
                if r["sso_provider"]
                else "password",
                "sessions": sessions.get(r["name"], 0),
                "addresses": [],
            }
    pictures = profile_pictures.revisions(c)
    for name, facts in out.items():
        facts["picture"] = pictures.get(name, "")
    rows = run(
        c,
        """SELECT l.username,a.hostname,a.tenant,a.internal,'bound' AS state FROM access_links l
        JOIN access_apps a ON a.id=l.app
        UNION ALL SELECT i.username,a.hostname,a.tenant,a.internal,
        CASE WHEN i.pending IS NULL THEN 'invited' ELSE 'waiting' END
        FROM access_invites i JOIN access_apps a ON a.id=i.app WHERE i.expires>:t""",
        t=t,
    ).mappings()
    for r in rows:
        if r["username"] in out and (tenant is None or r["tenant"] == tenant):
            out[r["username"]]["addresses"].append(
                {
                    "hostname": r["hostname"],
                    "state": r["state"],
                    "internal": bool(r["internal"]),
                }
            )
    return out


def directory(c, user, everyone: bool = False) -> list[dict]:
    """People with access to the active organization, or with ``everyone`` (Global
    administrators only) every account and its organizations."""
    if not everyone:
        people = list_members(c, user)
        facts = _facts(c, [p["username"] for p in people], user["tenant"])
        source = dict(
            run(
                c,
                "SELECT username,source FROM memberships WHERE tenant=:t",
                t=user["tenant"],
            ).all()
        )
        return [
            p | facts.get(p["username"], {}) | {"source": source.get(p["username"])}
            for p in people
        ]
    require_admin(user, platform=True)
    names = [r[0] for r in run(c, "SELECT name FROM users ORDER BY name")]
    facts = _facts(c, names, None)
    orgs: dict[str, list] = {}
    for r in run(
        c,
        """SELECT m.username,o.id,o.name,m.access,m.source FROM memberships m
        JOIN organizations o ON o.id=m.tenant ORDER BY o.name""",
    ).mappings():
        orgs.setdefault(r["username"], []).append(
            {
                "id": r["id"],
                "name": r["name"],
                "access": r["access"],
                "source": r["source"],
            }
        )
    return [
        {"username": n, "organizations": orgs.get(n, [])} | facts.get(n, {})
        for n in names
    ]


class NewAdministrator(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    username: str = Field(pattern=r"^[\w.@-]{1,100}$")
    display_name: str = Field(default="", max_length=120)
    email: str = Field(default="", max_length=254)
    # Organization access, as on the Change access form. Ignored for a Global administrator.
    access: Literal["full", "read", "none"] = "none"
    sites: list[SiteGrant] = Field(default_factory=list, max_length=500)
    tags: list[TagGrant] = Field(default_factory=list, max_length=50)
    global_admin: bool = False
    # access: invited to a Cloudflare Access address; password: a local account
    # (only while Cloudflare Access sign-in is off); existing: an account that exists.
    sign_in: Literal["access", "password", "existing"] = "access"
    app: str | None = Field(default=None, pattern=r"^[a-f0-9]{16}$")
    password: SecretStr | None = Field(default=None, min_length=14, max_length=512)


def create(c, user, data: NewAdministrator) -> dict:
    """The Add administrator wizard in one transaction: account, access, and the
    Cloudflare Access invitation. Nothing is created if any part is refused."""
    email = data.email.lower()
    if email and not EMAIL.match(email):
        raise HTTPException(422, "Enter a valid email address")
    exists = run(c, "SELECT 1 FROM users WHERE name=:n", n=data.username).first()
    if data.sign_in == "existing" and not exists:
        raise HTTPException(404, "Unknown account")
    if data.sign_in != "existing" and exists:
        raise HTTPException(
            409, "That username is taken. Choose Existing account to give it access."
        )
    if data.sign_in == "access":
        if not email:
            raise HTTPException(
                422, "Enter the Microsoft 365 email the person signs in with"
            )
        if not data.app:
            raise HTTPException(
                422, "Choose the Cloudflare Access address they sign in at"
            )
    if data.sign_in == "password":
        if cf_access.state()["mode"] != "off":
            raise HTTPException(
                409,
                "Cloudflare Access handles sign-in. Invite the person to an address instead.",
            )
        if not data.password:
            raise HTTPException(
                422, "A new account requires a password of at least 14 characters"
            )
        import security

        if problem := security.password_problem(
            data.password.get_secret_value(), data.username
        ):
            raise HTTPException(422, problem)
    new_account = (
        {
            "digest": sso.UNUSABLE_DIGEST,
            "sso_provider": ACCESS_PROVIDER,
            "email": email,
            "display_name": data.display_name,
        }
        if data.sign_in == "access"
        else None
    )
    if data.global_admin:
        require_admin(user, platform=True)
        if exists:
            raise HTTPException(
                409, "Use Make Global administrator on the existing account"
            )
        run(
            c,
            """INSERT INTO users(name,digest,role,admin_source,sso_provider,email,display_name)
            VALUES(:n,:d,'admin','direct',:p,:e,:dn)""",
            n=data.username,
            d=new_account["digest"] if new_account else _digest(data.password),
            p=ACCESS_PROVIDER if new_account else None,
            e=email,
            dn=data.display_name,
        )
        log(
            c,
            user["name"],
            "add global administrator",
            data.username,
            detail={"before": None, "after": {"global": True, "sign_in": data.sign_in}},
        )
    else:
        member = Member(
            username=data.username,
            access=data.access,
            sites=data.sites,
            tags=data.tags,
            password=data.password if data.sign_in == "password" else None,
        )
        assign(c, user, member, new_account=new_account)
        if data.sign_in == "password" and (email or data.display_name):
            run(
                c,
                "UPDATE users SET email=:e,display_name=:dn WHERE name=:n",
                e=email,
                dn=data.display_name,
                n=data.username,
            )
    invited = None
    if data.sign_in == "access" or (data.sign_in == "existing" and data.app and email):
        invited = cf_access.invite(
            c, user, cf_access.Invite(app=data.app, username=data.username, email=email)
        )
    return {"username": data.username, "invited": invited}


def _digest(password: SecretStr | None) -> str:
    from db import digest

    return digest(password.get_secret_value())


class Copy(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source: str = Field(pattern=r"^[\w.@-]{1,100}$")
    target: str = Field(pattern=r"^[\w.@-]{1,100}$")


def copy(c, user, data: Copy):
    """Give an existing account the same access as another in this organization."""
    delegation(user)
    if data.source == data.target:
        raise HTTPException(422, "Choose two different people")
    snapshot = access_snapshot(c, user["tenant"], data.source)
    if snapshot is None:
        raise HTTPException(404, "That person has no access here")
    if not run(c, "SELECT 1 FROM users WHERE name=:n", n=data.target).first():
        raise HTTPException(404, "Unknown account")
    member = Member(
        username=data.target,
        access=snapshot["access"],
        sites=[SiteGrant(site=s, privilege=p) for s, p in snapshot["sites"].items()],
        tags=[TagGrant(tag=t, privilege=p) for t, p in snapshot["tags"].items()],
    )
    assign(c, user, member)
    log(
        c, user["name"], "copy access", f"{data.source} → {data.target}", user["tenant"]
    )
    return True


class Profile(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    username: str = Field(pattern=r"^[\w.@-]{1,100}$")
    display_name: str = Field(default="", max_length=120)
    email: str = Field(default="", max_length=254)


def profile(c, user, data: Profile):
    """Name and email shown on the Administrators page. The email is a contact
    detail: it never links a sign-in or grants anything."""
    require_admin(user, organization=True)
    row = (
        run(
            c,
            "SELECT role,email,display_name FROM users WHERE name=:n",
            n=data.username,
        )
        .mappings()
        .first()
    )
    if row is None:
        raise HTTPException(404, "Unknown account")
    email = data.email.lower()
    if email and not EMAIL.match(email):
        raise HTTPException(422, "Enter a valid email address")
    if not user["platform_admin"]:
        orgs = {
            r[0]
            for r in run(
                c, "SELECT tenant FROM memberships WHERE username=:n", n=data.username
            )
        }
        if row["role"] == "admin" or orgs != {user["tenant"]}:
            denied(user, "administrator profile")
            raise HTTPException(403, "Account outside your delegated access")
    run(
        c,
        "UPDATE users SET email=:e,display_name=:d WHERE name=:n",
        e=email,
        d=data.display_name,
        n=data.username,
    )
    log(
        c,
        user["name"],
        "update administrator profile",
        data.username,
        user["tenant"],
        detail={
            "before": {"email": row["email"], "display_name": row["display_name"]},
            "after": {"email": email, "display_name": data.display_name},
        },
    )
    return True


class OwnProfile(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    display_name: str = Field(default="", max_length=120)


def own_profile(c, name: str, data: OwnProfile):
    """The name a person gives themselves. The username stays next to it on the
    Administrators page. The email stays with administrators, because invitations
    are addressed to it."""
    before = run(c, "SELECT display_name FROM users WHERE name=:n", n=name).scalar()
    if before != data.display_name:
        run(
            c,
            "UPDATE users SET display_name=:d WHERE name=:n",
            d=data.display_name,
            n=name,
        )
        log(
            c,
            name,
            "change own display name",
            name,
            detail={"before": before, "after": data.display_name},
        )
    return {"display_name": data.display_name}


def addresses(c, user) -> list[dict]:
    """The Cloudflare Access addresses the Add administrator wizard may invite to:
    the organization's own, and for Global administrators the internal one."""
    require_admin(user)
    rows = run(
        c,
        "SELECT id,hostname,tenant,internal,status FROM access_apps ORDER BY internal DESC,hostname",
    ).mappings()
    return [
        {
            "id": r["id"],
            "hostname": r["hostname"],
            "internal": bool(r["internal"]),
            "status": r["status"],
        }
        for r in rows
        if r["tenant"] == user["tenant"] or (r["internal"] and user["platform_admin"])
    ]
