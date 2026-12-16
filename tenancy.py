"""Organization and site authorization for the read-only console."""

import ipaddress
import os
import secrets
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, Field, SecretStr, field_validator

import events
from db import digest, now, run
from drivers import permitted


class Site(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    location: str = Field(default="", max_length=160)
    networks: str = Field(default="", max_length=1024)

    @field_validator("name")
    @classmethod
    def clean(cls, value):
        if not value.strip():
            raise ValueError("Name required")
        return value.strip()

    @field_validator("networks")
    @classmethod
    def validate_networks(cls, value):
        return ", ".join(str(n) for n in ranges(value))


class Organization(Site):
    collector: str = Field(default="local", pattern=r"^[a-zA-Z0-9_.-]{1,48}$")


class Member(BaseModel):
    username: str = Field(pattern=r"^[\w.@-]{1,100}$")
    role: Literal["admin", "viewer"]
    site: str | None = Field(default=None, max_length=80, min_length=1)
    password: SecretStr | None = Field(default=None, min_length=14, max_length=512)


def ranges(csv):
    return [
        ipaddress.IPv4Network(item.strip()) for item in csv.split(",") if item.strip()
    ]


def log(c, actor, action, subject="", tenant=None, site=None):
    events.audited(actor, action, subject, tenant, site)
    run(
        c,
        """INSERT INTO audit(stamp,actor,action,subject,tenant,site)
        VALUES(:t,:a,:b,:s,:tenant,:site)""",
        t=now(),
        a=actor,
        b=action,
        s=subject,
        tenant=tenant,
        site=site,
    )


def context(c, account, requested):
    platform = account["role"] == "admin"
    if platform:
        organizations = (
            run(
                c,
                """SELECT id,name,collector,networks,'admin' AS role,
          NULL AS site FROM organizations ORDER BY name""",
            )
            .mappings()
            .all()
        )
    else:
        organizations = (
            run(
                c,
                """SELECT o.id,o.name,m.role,m.site FROM organizations o
          JOIN memberships m ON m.tenant=o.id WHERE m.username=:n ORDER BY o.name""",
                n=account["name"],
            )
            .mappings()
            .all()
        )
    choices = {o["id"]: o for o in organizations}
    active = requested or (
        "default" if "default" in choices else next(iter(choices), None)
    )
    if active not in choices:
        raise HTTPException(403, "Organization access unavailable")
    selected = choices[active]
    return {
        "name": account["name"],
        "role": selected["role"],
        "platform_admin": platform,
        "tenant": active,
        "scope": selected["site"] or "",
        "organizations": [dict(row) for row in organizations],
    }


def scope(user):
    return {"tenant": user["tenant"], "scope": user["scope"]}


def require_admin(user, *, organization=False, platform=False):
    if (
        user["role"] != "admin"
        or (organization and user["scope"])
        or (platform and not user["platform_admin"])
    ):
        raise HTTPException(403, "Insufficient administrative access")


def audit(c, user, action, subject, site=None):
    log(c, user["name"], action, subject, user["tenant"], site)


def check_networks(c, data, tenant):
    # Only platform owners define routable networks. Do not delegate overlapping ranges.
    requested = ranges(data.networks)
    allowed = ranges(os.getenv("MANAGEMENT_CIDRS", ""))
    if any(not any(net.subnet_of(parent) for parent in allowed) for net in requested):
        raise HTTPException(422, "Network outside MANAGEMENT_CIDRS")
    peers = run(
        c,
        "SELECT networks FROM organizations WHERE collector=:pool AND id<>:t",
        pool=data.collector,
        t=tenant,
    )
    for row in peers:
        if any(n.overlaps(other) for n in requested for other in ranges(row[0])):
            raise HTTPException(
                409, "Another organization uses this network on the same collector"
            )
    addresses = run(
        c, "SELECT address,tenant FROM devices WHERE collector=:p", p=data.collector
    )
    for ip, owner in addresses:
        inside = permitted(ip, data.networks)
        if (tenant != owner and inside) or (
            tenant == owner and requested and not inside
        ):
            raise HTTPException(409, "Network conflicts with existing devices")
    for row in run(c, "SELECT networks FROM sites WHERE tenant=:t", t=tenant):
        if any(
            not any(net.subnet_of(parent) for parent in requested)
            for net in ranges(row[0])
        ):
            raise HTTPException(409, "Update site networks first")


def save_organization(c, user, data, edit=False):
    require_admin(user, platform=True)
    tenant = user["tenant"] if edit else secrets.token_hex(12)
    # Serialize changes to shared collector allocations on both databases.
    run(c, "UPDATE organizations SET name=name WHERE id='default'")
    check_networks(c, data, tenant)
    if edit:
        if not run(
            c,
            """UPDATE organizations SET name=:n,networks=:r
                    WHERE id=:t AND collector=:p""",
            n=data.name,
            r=data.networks,
            t=tenant,
            p=data.collector,
        ).rowcount:
            raise HTTPException(409, "Collector assignments are immutable")
    else:
        run(
            c,
            "INSERT INTO organizations VALUES(:t,:n,:p,:r)",
            t=tenant,
            n=data.name,
            p=data.collector,
            r=data.networks,
        )
    log(
        c,
        user["name"],
        "update organization" if edit else "create organization",
        data.name,
        tenant,
    )
    return {"id": tenant}


def save_site(c, user, data, original=None):
    require_admin(user, organization=True)
    tenant = user["tenant"]
    run(c, "UPDATE organizations SET name=name WHERE id=:t", t=tenant)
    nets = check_site(c, user, data, original)
    fields = {"t": tenant, "n": data.name, "r": data.networks, "l": data.location}
    return _write_site(c, user, data, original, nets, fields)


def check_site(c, user, data, original=None):
    """Refuse subnets outside the organization, overlapping another site or its switches."""
    tenant = user["tenant"]
    parents = ranges(
        run(c, "SELECT networks FROM organizations WHERE id=:t", t=tenant).scalar_one()
    )
    nets = ranges(data.networks)
    if any(not any(n.subnet_of(p) for p in parents) for n in nets):
        raise HTTPException(
            422, "Site networks must be within the organization networks"
        )
    for row in run(
        c,
        "SELECT networks FROM sites WHERE tenant=:t AND name<>:n",
        t=tenant,
        n=original or "",
    ):
        if any(n.overlaps(peer) for n in nets for peer in ranges(row[0])):
            raise HTTPException(409, "Network already assigned to another site")
    for site, ip in run(
        c, "SELECT site,address FROM devices WHERE tenant=:t", t=tenant
    ):
        inside = permitted(ip, data.networks)
        if (site != original and inside) or (site == original and nets and not inside):
            raise HTTPException(409, "Network conflicts with enrolled switches")
    return nets


def _write_site(c, user, data, original, nets, fields):
    tenant = user["tenant"]
    if original is not None:
        if (
            not nets
            and run(
                c,
                "SELECT 1 FROM remote_sites WHERE tenant=:t AND site=:s",
                t=tenant,
                s=original,
            ).first()
        ):
            raise HTTPException(409, "Remote sites require a management network.")
        if not run(
            c,
            """UPDATE sites SET name=:n,location=:l,networks=:r
                  WHERE tenant=:t AND name=:old""",
            old=original,
            **fields,
        ).rowcount:
            raise HTTPException(404, "Site unavailable")
        run(
            c,
            "UPDATE audit SET site=:n WHERE tenant=:t AND site=:old",
            n=data.name,
            t=tenant,
            old=original,
        )
    else:
        run(
            c,
            "INSERT INTO sites(tenant,name,location,networks) VALUES(:t,:n,:l,:r)",
            **fields,
        )
    audit(c, user, "edit site" if original else "create site", data.name, data.name)
    return {"name": data.name}


def delegation(user):
    """Return what an administrator may grant in the active organization.

    Platform administrators and organization administrators manage every role and
    site. A site administrator grants only dashboard (viewer) access to their own
    site. Viewers manage nothing.
    """
    require_admin(user)
    if user["platform_admin"] or not user["scope"]:
        return {"roles": ("admin", "viewer"), "site": None}
    return {"roles": ("viewer",), "site": user["scope"]}


def list_members(c, user):
    rules = delegation(user)
    return [
        dict(r)
        for r in run(
            c,
            """SELECT username,role,site FROM memberships WHERE tenant=:t
            AND (:s='' OR site=:s) ORDER BY username""",
            t=user["tenant"],
            s=rules["site"] or "",
        ).mappings()
    ]


def _managed(c, user, rules, username):
    """Check an existing membership is inside the caller's delegation."""
    if username == user["name"]:
        raise HTTPException(403, "You cannot change your own access")
    current = (
        run(
            c,
            "SELECT role,site FROM memberships WHERE tenant=:t AND username=:n",
            t=user["tenant"],
            n=username,
        )
        .mappings()
        .first()
    )
    if (
        current
        and rules["site"]
        and (current["role"] != "viewer" or current["site"] != rules["site"])
    ):
        raise HTTPException(403, "Account outside your delegated access")
    return current


def assign(c, user, data):
    rules = delegation(user)
    if data.role not in rules["roles"] or (
        rules["site"] and data.site != rules["site"]
    ):
        raise HTTPException(403, "Insufficient administrative access")
    if (
        data.site
        and not run(
            c,
            "SELECT 1 FROM sites WHERE tenant=:t AND name=:s",
            t=user["tenant"],
            s=data.site,
        ).first()
    ):
        raise HTTPException(404, "Site unavailable")
    current = _managed(c, user, rules, data.username)
    role = run(c, "SELECT role FROM users WHERE name=:n", n=data.username).scalar()
    if role == "admin":
        raise HTTPException(409, "Platform administrators already have full access")
    if role is None:
        if not data.password:
            raise HTTPException(
                422, "A new account requires a password of at least 14 characters"
            )
        run(
            c,
            "INSERT INTO users(name,digest,role) VALUES(:n,:d,'viewer')",
            n=data.username,
            d=digest(data.password.get_secret_value()),
        )
    elif data.password:
        raise HTTPException(
            409,
            "Account exists. Leave password blank to assign access without changing it.",
        )
    elif not current and not user["platform_admin"]:
        # Accounts can span organizations. Only platform administrators link an
        # account that belongs to someone else's organization.
        raise HTTPException(
            409, "Username unavailable. Choose another or ask a platform administrator."
        )
    run(
        c,
        """INSERT INTO memberships(username,tenant,site,role) VALUES(:n,:t,:s,:r)
       ON CONFLICT(username,tenant) DO UPDATE SET site=excluded.site,role=excluded.role""",
        n=data.username,
        t=user["tenant"],
        s=data.site,
        r=data.role,
    )
    # The new scope applies on the next request, because access is read per request.
    # Open consoles notice the change and reload.
    audit(c, user, "assign " + data.role, data.username, data.site)
    return True


def revoke(c, user, username):
    rules = delegation(user)
    if not _managed(c, user, rules, username):
        raise HTTPException(404, "Unknown member")
    run(
        c,
        "DELETE FROM memberships WHERE tenant=:t AND username=:n",
        t=user["tenant"],
        n=username,
    )
    # Access is read on every request, so this organization is closed at once.
    # Sessions end only when no organization remains: an administrator here
    # cannot sign the account out of another organization.
    if not run(c, "SELECT 1 FROM memberships WHERE username=:n", n=username).first():
        run(c, "DELETE FROM sessions WHERE owner=:n", n=username)
    audit(c, user, "revoke access", username, rules["site"])
    return True


def enrollment_target(c, user, site, address, *, create_site=True):
    require_admin(user)
    if user["scope"] and user["scope"] != site:
        raise HTTPException(403, "Site outside your scope")
    run(c, "UPDATE organizations SET name=name WHERE id='default'")
    tenant = user["tenant"]
    pool, org_nets = run(
        c, "SELECT collector,networks FROM organizations WHERE id=:t", t=tenant
    ).one()
    site_nets = run(
        c, "SELECT networks FROM sites WHERE tenant=:t AND name=:s", t=tenant, s=site
    ).scalar()
    if site_nets is None:
        if user["scope"]:
            raise HTTPException(403, "Site unavailable")
        if create_site:
            save_site(c, user, Site(name=site))
        site_nets = ""
    if not permitted(address):
        raise HTTPException(422, "Address outside MANAGEMENT_CIDRS")
    if (org_nets or not user["platform_admin"]) and not permitted(address, org_nets):
        raise HTTPException(422, "Address outside assigned organization networks")
    if (site_nets or user["scope"]) and not permitted(address, site_nets):
        raise HTTPException(422, "Address outside assigned site networks")
    peers = run(
        c,
        """SELECT networks FROM organizations WHERE id<>:t AND collector=:p
                UNION ALL SELECT networks FROM sites WHERE tenant=:t AND name<>:s""",
        t=tenant,
        p=pool,
        s=site,
    )
    if any(permitted(address, row[0]) for row in peers):
        raise HTTPException(409, "Address reserved for a different scope")
    return pool
