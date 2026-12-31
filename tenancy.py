"""Organization and site authorization for the read-only console."""

import ipaddress
import json
import os
import re
import secrets
from types import SimpleNamespace
from typing import Literal

import sqlalchemy
from fastapi import HTTPException
from fastapi.exceptions import RequestValidationError
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    ValidationError,
    field_validator,
    model_validator,
)

import events
from db import digest, now, run
from drivers import networks_file, permitted, server_networks

TAG = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")
PRIVILEGES = ("full", "read", "monitor")
RANK = {"monitor": 1, "read": 2, "full": 3}


def checked(model, values):
    """A model read from inside a request, such as one step's form. FastAPI checked only
    the outer body, so what is wrong here is answered the same way as its own errors."""
    try:
        return model.model_validate(values)
    except ValidationError as exc:
        raise RequestValidationError(exc.errors()) from None


def clean_tags(value):
    """Site tags are short words separated by spaces or commas, like network tags."""
    words = []
    for word in re.split(r"[\s,]+", value or ""):
        if not word:
            continue
        if not TAG.match(word):
            raise ValueError(
                "Tags use letters, numbers, dots, dashes and underscores (32 at most)"
            )
        if word not in words:
            words.append(word)
    if len(words) > 10:
        raise ValueError("Use 10 tags or fewer")
    return " ".join(words)


class Site(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    location: str = Field(default="", max_length=160)
    networks: str = Field(default="", max_length=1024)
    tags: str = Field(default="", max_length=400)
    copy_alerts: str | None = Field(default=None, max_length=80)
    # Exact place on the site map. Left out of a request, a saved one is kept;
    # null means the map follows the address in location (places.py).
    latitude: float | None = Field(default=None, ge=-90, le=90, allow_inf_nan=False)
    longitude: float | None = Field(default=None, ge=-180, le=180, allow_inf_nan=False)

    @model_validator(mode="after")
    def both_coordinates(self):
        if (self.latitude is None) != (self.longitude is None):
            raise ValueError("Give both a latitude and a longitude")
        return self

    @field_validator("tags")
    @classmethod
    def validate_tags(cls, value):
        return clean_tags(value)

    @field_validator("name")
    @classmethod
    def clean(cls, value):
        if not value.strip():
            raise ValueError("Name required")
        return value.strip()

    @field_validator("networks")
    @classmethod
    def validate_networks(cls, value):
        return ", ".join(str(n) for n in entered_networks(value))


class Organization(Site):
    collector: str = Field(default="local", pattern=r"^[a-zA-Z0-9_.-]{1,48}$")
    # Optional profile. Left out of a request, a saved value is kept.
    display_name: str = Field(default="", max_length=120)
    customer_id: str | None = Field(default=None, pattern=r"^[a-z0-9][a-z0-9-]{1,39}$")
    timezone: str = Field(default="", max_length=64)
    contact: str = Field(default="", max_length=200)

    @field_validator("timezone")
    @classmethod
    def known_zone(cls, value):
        value = value.strip()
        if value:
            from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

            try:
                ZoneInfo(value)
            except (ZoneInfoNotFoundError, ValueError):
                raise ValueError("Choose a time zone such as America/Chicago") from None
        return value

    @field_validator("display_name", "contact")
    @classmethod
    def trimmed(cls, value):
        return value.strip()


ORGANIZATION_STATUS = ("draft", "active", "suspended", "archived")
PROFILE = ("display_name", "customer_id", "timezone", "contact")


class Administrator(BaseModel):
    """An organization administrator a platform administrator adds directly.

    A new account needs a password. An existing account is linked without one,
    and keeps its password and its access to other organizations.
    """

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    username: str = Field(pattern=r"^[\w.@-]{1,100}$")
    password: SecretStr | None = Field(default=None, min_length=14, max_length=512)


class NewOrganization(Organization):
    """A new organization, optionally with its first site and administrator."""

    site: Site | None = None
    administrator: Administrator | None = None


class OrganizationAdministrator(Administrator):
    organization: str = Field(pattern=r"^[a-z0-9]{1,64}$")


class SiteGrant(BaseModel):
    site: str = Field(min_length=1, max_length=80)
    privilege: Literal["full", "read", "monitor"]


class TagGrant(BaseModel):
    tag: str = Field(pattern=r"^[A-Za-z0-9_.-]{1,32}$")
    privilege: Literal["full", "read", "monitor"]


class Member(BaseModel):
    """Organization access is Full, Read-only or None. With None, access comes
    from per-site privileges, given by site or by site tag.

    The older form (role plus an optional single site) is still accepted.
    """

    username: str = Field(pattern=r"^[\w.@-]{1,100}$")
    role: Literal["admin", "viewer"] | None = None
    site: str | None = Field(default=None, max_length=80, min_length=1)
    access: Literal["full", "read", "none"] | None = None
    sites: list[SiteGrant] = Field(default_factory=list, max_length=500)
    tags: list[TagGrant] = Field(default_factory=list, max_length=50)
    password: SecretStr | None = Field(default=None, min_length=14, max_length=512)

    def grants(self):
        """Return (organization access, site grants, tag grants)."""
        if self.access is None:
            if self.role is None:
                raise HTTPException(422, "Choose organization access")
            if self.site:
                privilege = "full" if self.role == "admin" else "read"
                return "none", {self.site: privilege}, {}
            return ("full" if self.role == "admin" else "read"), {}, {}
        if self.access != "none":
            return self.access, {}, {}
        sites, tags = {}, {}
        for g in self.sites:
            sites[g.site] = g.privilege
        for grant in self.tags:
            tags[grant.tag] = grant.privilege
        if not sites and not tags:
            raise HTTPException(
                422,
                "Give access to at least one site or site tag, or choose organization access",
            )
        return "none", sites, tags


def ranges(csv):
    return [
        ipaddress.IPv4Network(item.strip()) for item in csv.split(",") if item.strip()
    ]


def entered_networks(text):
    """Networks as a person types them: commas or spaces, an address inside the
    network (10.42.10.10/24 means 10.42.10.0/24), or one address for a /32. The
    error names the entry that is wrong."""
    found = []
    for item in re.split(r"[,;\s]+", text.strip()):
        if not item:
            continue
        try:
            network = ipaddress.IPv4Network(item, strict=False)
        except ValueError:
            raise ValueError(
                f"{item[:40]} is not an IPv4 network. Enter it like 10.42.10.0/24."
            ) from None
        if network not in found:
            found.append(network)
    return found


def _plain(value):
    if isinstance(value, (set, frozenset)):
        return sorted(value)
    return value


def changes(before: dict | None, after: dict | None, *, skip=()) -> dict | None:
    """{"before": …, "after": …} with only what differs, or None when nothing does.

    A field whose name says it is a secret is reported as changed, never with its value.
    """
    old, new = before or {}, after or {}
    out: dict[str, dict] = {"before": {}, "after": {}}
    for key in sorted({*old, *new}):
        was, is_ = _plain(old.get(key)), _plain(new.get(key))
        if key in skip or was == is_:
            continue
        if events._SECRET.search(key):
            was, is_ = ("set" if was else None), ("changed" if is_ else None)
        out["before"][key], out["after"][key] = was, is_
    return out if out["after"] else None


def _detail(detail):
    text = json.dumps(detail, sort_keys=True, default=str) if detail else None
    if text and len(text) > 8000:
        # Cut JSON cannot be read back: name what changed instead.
        fields = detail.get("after")
        text = json.dumps(
            {
                "too_long": sorted(
                    map(str, fields if isinstance(fields, dict) else detail)
                )
            }
        )[:8000]
    return text


def log(c, actor, action, subject="", tenant=None, site=None, detail=None):
    """One audit row. detail (before and after access, for example) is stored as
    JSON and must never hold secrets. The client address and request id come from
    the request being served; background work has neither."""
    events.audited(actor, action, subject, tenant, site)
    run(
        c,
        """INSERT INTO audit(stamp,actor,action,subject,tenant,site,detail,ip,request_id)
        VALUES(:t,:a,:b,:s,:tenant,:site,:d,:ip,:rid)""",
        t=now(),
        a=actor,
        b=action,
        s=subject,
        tenant=tenant,
        site=site,
        d=_detail(detail),
        ip=events.client.get() or None,
        rid=events.request_id.get() or None,
    )


def denied(user, what):
    """Record a refused request (no database write: a flood must not fill the audit)."""
    events.emit(
        "auth.permission.denied",
        actor=(user or {}).get("name", ""),
        tenant=(user or {}).get("tenant"),
        site=(user or {}).get("scope") or None,
        subject=what[:120],
    )


def site_privileges(c, username, tenant):
    """Per-site privileges of an account with no organization-wide access.

    Grants by tag cover every site carrying that tag now, so new sites with the
    tag are included at once. The highest privilege wins.
    """
    best = {}
    for site, privilege in run(
        c,
        "SELECT site,privilege FROM site_access WHERE username=:n AND tenant=:t",
        n=username,
        t=tenant,
    ):
        best[site] = privilege
    tags = dict(
        run(
            c,
            "SELECT tag,privilege FROM tag_access WHERE username=:n AND tenant=:t",
            n=username,
            t=tenant,
        ).all()
    )
    if tags:
        for name, labels in run(
            c, "SELECT name,tags FROM sites WHERE tenant=:t", t=tenant
        ):
            for tag in (labels or "").split():
                privilege = tags.get(tag)
                if privilege and RANK[privilege] > RANK.get(best.get(name, ""), 0):
                    best[name] = privilege
    return dict(sorted(best.items()))


def closed_reason(c, account):
    """Why an account that signed in has nothing to open, and who can fix it.

    Only for a request that names no organization: it speaks about the account's
    own memberships, so it never says whether another organization exists.
    """
    restricted = account.get("app_tenant")
    rows = run(
        c,
        """SELECT o.name,o.display_name,o.status FROM organizations o
        JOIN memberships m ON m.tenant=o.id WHERE m.username=:n"""
        + (" AND o.id=:only" if restricted is not None else "")
        + " ORDER BY o.name",
        n=account["name"],
        only=restricted,
    ).all()
    if not rows:
        return (
            "Your account has no access to an organization here. Ask your Stratum"
            " administrator to give you access."
        )
    order = ("active", "draft", "suspended", "archived")
    row = min(rows, key=lambda r: order.index(r.status))
    name = row.display_name or row.name
    if row.status == "active":
        # Organization access is None, and no site matches the grants any more.
        return (
            f"Your account cannot open any site in {name} right now. Ask an"
            f" administrator of {name} to change your access under"
            " Administration › Administrators."
        )
    if row.status == "draft":
        return (
            f"{name} is still being set up and is not open yet. Ask a Global"
            " administrator to finish it under Organizations › Onboarding drafts."
        )
    return (
        f"{name} is {row.status} in Stratum. Ask a Global administrator to reopen it."
    )


def context(c, account, requested, site=None):
    # A session that came through a customer's Cloudflare Access address
    # (cf_access.py) opens that organization only and never platform rights,
    # whatever the account holds elsewhere.
    restricted = account.get("app_tenant")
    platform = account["role"] == "admin" and restricted is None
    if platform:
        # Archived organizations open only when asked for by id.
        organizations = (
            run(
                c,
                """SELECT id,name,collector,networks,'admin' AS role,
          'full' AS access,status,display_name FROM organizations
          WHERE status<>'archived' OR id=:r ORDER BY name""",
                r=requested or "",
            )
            .mappings()
            .all()
        )
    else:
        # Only active organizations: a draft is not open yet, a suspended or
        # archived customer is closed to its own people.
        organizations = (
            run(
                c,
                """SELECT o.id,o.name,m.role,m.access,o.status,o.display_name
          FROM organizations o JOIN memberships m ON m.tenant=o.id
          WHERE m.username=:n AND o.status='active'"""
                + (" AND o.id=:only" if restricted is not None else "")
                + " ORDER BY o.name",
                n=account["name"],
                only=restricted,
            )
            .mappings()
            .all()
        )
    choices, allowed = {}, {}
    for o in organizations:
        if o["access"] == "none":
            allowed[o["id"]] = site_privileges(c, account["name"], o["id"])
            # An account whose sites were all removed has no access here.
            if not allowed[o["id"]]:
                continue
        choices[o["id"]] = dict(o)
    active = requested or (
        "default" if "default" in choices else next(iter(choices), None)
    )
    if active not in choices:
        denied(account, "organization")
        raise HTTPException(
            403,
            "Organization access unavailable"
            if requested
            else closed_reason(c, account),
        )
    selected = choices[active]
    org_access = selected["access"]
    sites = None
    if org_access == "none":
        sites = allowed[active]
        current = site if site in sites else next(iter(sites))
        privilege = sites[current]
        role = "admin" if privilege == "full" else "viewer"
    else:
        current = ""
        privilege = org_access
        role = "admin" if org_access == "full" else "viewer"
    level = (
        "global"
        if platform
        else "organization"
        if org_access == "full"
        else "organization-read"
        if org_access == "read"
        else {"full": "site", "read": "read", "monitor": "monitor"}[privilege]
    )
    return {
        "name": account["name"],
        "role": role,
        "platform_admin": platform,
        # global, organization, organization-read, site, read or monitor.
        "level": level,
        "tenant": active,
        "scope": current,
        # Organization access: full, read or none (site privileges only).
        "access": org_access,
        "privilege": privilege,
        "monitor_only": privilege == "monitor",
        # Sites an account without organization access may switch between.
        "sites": list(sites) if sites is not None else None,
        "organizations": [
            {k: v for k, v in row.items() if k != "role"}
            | {"role": row["role"] if row["access"] != "none" else "site"}
            for row in choices.values()
        ],
    }


def scope(user):
    return {"tenant": user["tenant"], "scope": user["scope"]}


def require_clients(user):
    """Monitor-only access shows device health but no client details."""
    if user.get("monitor_only"):
        raise HTTPException(403, "Monitor-only access does not include client details")


def require_admin(user, *, organization=False, platform=False):
    if (
        user["role"] != "admin"
        or (organization and user["scope"])
        or (platform and not user["platform_admin"])
    ):
        denied(user, "administration")
        raise HTTPException(403, "Insufficient administrative access")


def audit(c, user, action, subject, site=None, detail=None):
    log(c, user["name"], action, subject, user["tenant"], site, detail)


def outside_message(outside, allowed):
    """Say in plain words which networks the server does not allow and the fix."""
    networks = ", ".join(outside)
    command = "cd /opt/stratum && sudo ./stratumctl set-networks " + ",".join(
        [*map(str, allowed), *outside]
    )
    if not allowed:
        return (
            f"This server does not allow any management networks yet, so {networks}"
            " cannot be used. The format is correct. A platform administrator can"
            f" add it, or on the server run: {command}"
        )
    return (
        f"{networks} is outside the networks this server allows"
        f" ({', '.join(map(str, allowed))}). The format is correct. A platform"
        f" administrator can add it, or on the server run: {command}"
    )


def allowed_networks():
    return ranges(server_networks())


def allow_networks(c, user, networks):
    """A platform administrator allows new management networks for this server.

    They are added to the state volume file next to MANAGEMENT_CIDRS, which
    only the server's .env can narrow. Writes go through a temporary file.
    """
    require_admin(user, platform=True)
    path = networks_file()
    current = ranges(",".join(path.read_text().split())) if path.is_file() else []
    merged = list(dict.fromkeys([*map(str, current), *map(str, networks)]))
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text("\n".join(merged) + "\n", encoding="ascii")
    os.replace(temporary, path)
    log(c, user["name"], "allow management networks", ", ".join(map(str, networks)))


def relay_only(networks, parent):
    """The networks of a site that its organization was not given: an organization or
    site administrator entered them on the site.

    They work through a Stratum Relay at that site and nowhere else. The server itself
    never connects to them, so nobody can point it at another customer's network or at
    its own surroundings by typing an address range."""
    given = ranges(parent or "")
    return ",".join(
        str(n)
        for n in ranges(networks or "")
        if not any(n.subnet_of(parent) for parent in given)
    )


def within(address, place):
    """Whether an address belongs to a site, whose row has networks, parent (those of
    its organization) and remote (a Stratum Relay reads it)."""
    return permitted(address, place.networks or "") and (
        permitted(address, place.parent or "")
        or bool(place.remote)
        and permitted(address, relay_only(place.networks, place.parent))
    )


def reach(networks, parent):
    """What Stratum may contact through the relay of a site: what the server, the
    organization and the site all allow, and what was entered on the site only."""

    def common(one, other):
        return {a if a.subnet_of(b) else b for a in one for b in other if a.overlaps(b)}

    given = common(ranges(networks or ""), ranges(parent or ""))
    own = ranges(relay_only(networks, parent))
    return ",".join(map(str, sorted({*common(given, allowed_networks()), *own})))


def reachable(address, place):
    """within, and the server's own list for what it was given."""
    if place.remote:
        return permitted(address, reach(place.networks, place.parent))
    return within(address, place) and permitted(address)


def site_place(c, tenant, site):
    """{networks, parent, remote} of a site, or None."""
    return run(
        c,
        """SELECT s.networks,o.networks AS parent,EXISTS(SELECT 1 FROM remote_sites r
        WHERE r.tenant=s.tenant AND r.site=s.name) AS remote
        FROM sites s JOIN organizations o ON o.id=s.tenant
        WHERE s.tenant=:t AND s.name=:s""",
        t=tenant,
        s=site,
    ).first()


def needs_relay(c, tenant, site):
    """Refuse to let this server read a site itself while it has devices in networks
    that were entered on the site only (relay_only)."""
    place = site_place(c, tenant, site)
    own = relay_only(place.networks, place.parent) if place else ""
    if not own:
        return
    found = run(
        c,
        f"""SELECT address FROM devices WHERE tenant=:t AND site=:s AND {NOT_CLOUD}
        UNION SELECT address FROM firewalls WHERE tenant=:t AND site=:s""",
        t=tenant,
        s=site,
    ).all()
    for (address,) in found:
        try:
            there = permitted(address, own)
        except ValueError:  # a cloud address or a name
            continue
        if there:
            raise HTTPException(
                409,
                f"{own} was entered on this site only, so its devices are read through"
                " a Stratum Relay there. A platform administrator can add it to the"
                " organization; then this server can read them itself.",
            )


def held_elsewhere(c, tenant, pool):
    """(organization, networks) of every other organization on a collector pool: what
    it was given, and what was entered on its sites."""
    return run(
        c,
        """SELECT name,networks FROM organizations WHERE id<>:t AND collector=:p
        UNION ALL SELECT o.name,s.networks FROM sites s JOIN organizations o
        ON o.id=s.tenant WHERE o.id<>:t AND o.collector=:p""",
        t=tenant,
        p=pool,
    ).all()


# A larger range than this could hold the networks of other customers, now or later.
OWN_SMALLEST_PREFIX = 16


def check_own_networks(c, user, pool, nets):
    """Networks an organization or site administrator enters on a site, beyond what the
    organization was given. See relay_only for what they are good for."""
    for net in nets:
        if net.is_loopback or net.is_link_local or not net.is_private:
            raise HTTPException(
                422,
                f"{net} is not a private network. Only a platform administrator can"
                " add a public one.",
            )
        if net.prefixlen < OWN_SMALLEST_PREFIX:
            raise HTTPException(
                422,
                f"{net} is too large. Enter the subnets of this site, each a"
                f" /{OWN_SMALLEST_PREFIX} or smaller, or ask a platform administrator.",
            )
    taken = [
        n for row in held_elsewhere(c, user["tenant"], pool) for n in ranges(row[1])
    ]
    taken += [
        ipaddress.IPv4Network(ip)
        for (ip,) in run(
            c,
            f"SELECT address FROM devices WHERE collector=:p AND tenant<>:t AND {NOT_CLOUD}",
            p=pool,
            t=user["tenant"],
        )
    ]
    for net in nets:
        if any(net.overlaps(other) for other in taken):
            # Another customer's network: do not say whose. Refusals are logged, so
            # somebody who tries range after range can be seen.
            denied(user, f"site network {net}")
            raise HTTPException(
                409,
                f"{net} cannot be used here because it is already in use on this"
                " server. Ask a platform administrator.",
            )


def check_networks(c, data, tenant, user=None):
    # Only platform owners define what the server itself may reach. Organizations on one
    # collector pool never share a range.
    requested = ranges(data.networks)
    for net in requested:
        if (
            net.prefixlen < 8
            or not (net.is_private or net.is_global)
            or (net.is_loopback or net.is_link_local or net.is_multicast)
        ):
            raise HTTPException(
                422,
                f"{net} cannot be a management network. Use a range such as 10.42.50.0/24.",
            )
    allowed = allowed_networks()
    outside = [
        net for net in requested if not any(net.subnet_of(parent) for parent in allowed)
    ]
    if outside and not (user and user.get("platform_admin")):
        raise HTTPException(422, outside_message(list(map(str, outside)), allowed))
    for name, networks in held_elsewhere(c, tenant, data.collector):
        if any(n.overlaps(other) for n in requested for other in ranges(networks)):
            raise HTTPException(
                409,
                "Another organization uses this network on the same collector"
                + (f": {name}" if user and user.get("platform_admin") else ""),
            )
    # Networks entered on the sites only, which the organization need not hold.
    before = (
        run(c, "SELECT networks FROM organizations WHERE id=:t", t=tenant).scalar()
        or ""
    )
    sites = [
        r[0] for r in run(c, "SELECT networks FROM sites WHERE tenant=:t", t=tenant)
    ]
    own = ",".join(filter(None, (relay_only(nets, before) for nets in sites)))
    # Meraki organizations, switches and appliances are read from the cloud API:
    # their addresses are not management targets (see meraki.py).
    addresses = run(
        c,
        f"SELECT address,tenant FROM devices WHERE collector=:p AND {NOT_CLOUD}",
        p=data.collector,
    )
    for ip, owner in addresses:
        inside = permitted(ip, data.networks)
        if (tenant != owner and inside) or (
            tenant == owner and requested and not inside and not permitted(ip, own)
        ):
            raise HTTPException(409, "Network conflicts with existing devices")
    for nets in sites:
        if any(
            not any(net.subnet_of(parent) for parent in requested)
            and net not in ranges(own)
            for net in ranges(nets)
        ):
            raise HTTPException(409, "Update site networks first")
    if outside:
        allow_networks(c, user, outside)


def save_organization(c, user, data, edit=False):
    require_admin(user, platform=True)
    tenant = user["tenant"] if edit else secrets.token_hex(12)
    # Serialize changes to shared collector allocations on both databases.
    run(c, "UPDATE organizations SET name=name WHERE id='default'")
    check_networks(c, data, tenant, user)
    profile = {k: getattr(data, k, None) for k in PROFILE}
    if (
        profile["customer_id"]
        and run(
            c,
            "SELECT 1 FROM organizations WHERE customer_id=:k AND id<>:t",
            k=profile["customer_id"],
            t=tenant,
        ).first()
    ):
        raise HTTPException(409, "That customer identifier is already in use")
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
        for key in PROFILE:
            # Older forms send only name and networks: keep what they leave out.
            if key in data.model_fields_set:
                run(
                    c,
                    f"UPDATE organizations SET {key}=:v WHERE id=:t",
                    v=profile[key] if key != "customer_id" else profile[key] or None,
                    t=tenant,
                )
    else:
        run(
            c,
            """INSERT INTO organizations(id,name,collector,networks,status,
            display_name,customer_id,timezone,contact,created)
            VALUES(:t,:n,:p,:r,:st,:dn,:cid,:tz,:ct,:at)""",
            t=tenant,
            n=data.name,
            p=data.collector,
            r=data.networks,
            st=getattr(data, "status", None) or "active",
            dn=profile["display_name"] or "",
            cid=profile["customer_id"] or None,
            tz=profile["timezone"] or "",
            ct=profile["contact"] or "",
            at=now(),
        )
    log(
        c,
        user["name"],
        "update organization" if edit else "create organization",
        data.name,
        tenant,
    )
    site = None if edit else getattr(data, "site", None)
    if site:
        save_site(c, {**user, "tenant": tenant, "scope": "", "role": "admin"}, site)
    first = None if edit else getattr(data, "administrator", None)
    if first:
        add_administrator(c, user, tenant, first)
    return {"id": tenant}


def add_administrator(c, user, tenant, data):
    """Give an account Full access to any organization (platform administrators).

    This is how a new organization gets its own administrators without the
    platform administrator switching into it. Everything else about their
    access then belongs to that organization's administrators.
    """
    require_admin(user, platform=True)
    if not run(c, "SELECT 1 FROM organizations WHERE id=:t", t=tenant).first():
        raise HTTPException(404, "Unknown organization")
    member = Member(username=data.username, access="full", password=data.password)
    # assign() works on the active organization; act in the target one instead.
    target = {**user, "tenant": tenant, "scope": "", "role": "admin"}
    return assign(c, target, member)


class OrganizationStatus(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    id: str = Field(pattern=r"^[a-z0-9]{1,64}$")
    status: Literal["draft", "active", "suspended", "archived"]
    # The organization's name, typed to confirm suspending or archiving it.
    confirm: str = Field(default="", max_length=80)


def set_status(c, user, data):
    """Suspend, archive or reactivate a customer (Global administrators).

    Suspended and archived organizations are closed to their own people at their
    next request; monitoring and connectors keep running so nothing is lost."""
    require_admin(user, platform=True)
    row = run(c, "SELECT name,status FROM organizations WHERE id=:t", t=data.id).first()
    if row is None:
        raise HTTPException(404, "Unknown organization")
    if data.id == "default" and data.status != "active":
        raise HTTPException(
            409,
            "The first organization holds the server's own settings and stays active.",
        )
    if data.status in ("suspended", "archived") and data.confirm != row.name:
        raise HTTPException(422, "Type the organization's name to confirm.")
    if data.status == "draft" and row.status != "draft":
        raise HTTPException(
            409, "An organization that was active cannot become a draft again."
        )
    run(c, "UPDATE organizations SET status=:s WHERE id=:t", s=data.status, t=data.id)
    log(
        c,
        user["name"],
        f"organization {data.status}",
        row.name,
        data.id,
        detail={"before": row.status, "after": data.status},
    )
    return {"id": data.id, "status": data.status}


# ------------------------------------------------------------ accounts


def active_globals(c, besides=""):
    return run(
        c,
        """SELECT COUNT(*) FROM users WHERE role='admin' AND disabled IS NULL
        AND name<>:n""",
        n=besides,
    ).scalar_one()


class GlobalRole(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    username: str = Field(pattern=r"^[\w.@-]{1,100}$")
    enabled: bool


def set_global(c, user, data):
    """Grant or remove Global administrator. Only Global administrators may, and
    the last active one cannot be removed."""
    require_admin(user, platform=True)
    row = run(c, "SELECT role FROM users WHERE name=:n", n=data.username).first()
    if row is None:
        raise HTTPException(404, "Unknown account")
    if data.username == user["name"]:
        raise HTTPException(403, "You cannot change your own Global administrator role")
    if not data.enabled and not active_globals(c, data.username):
        raise HTTPException(
            409, "Stratum needs at least one active Global administrator"
        )
    role = "admin" if data.enabled else "viewer"
    run(
        c,
        "UPDATE users SET role=:r,admin_source=:s WHERE name=:n",
        r=role,
        s="direct" if data.enabled else None,
        n=data.username,
    )
    log(
        c,
        user["name"],
        "grant global administrator" if data.enabled else "remove global administrator",
        data.username,
        detail={"before": row.role, "after": role},
    )
    return True


class AccountState(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    username: str = Field(pattern=r"^[\w.@-]{1,100}$")
    disabled: bool


def set_disabled(c, user, data):
    """Disable or enable a whole account (Global administrators only: an
    organization administrator removes access to their organization instead)."""
    require_admin(user, platform=True)
    row = run(
        c, "SELECT role,disabled FROM users WHERE name=:n", n=data.username
    ).first()
    if row is None:
        raise HTTPException(404, "Unknown account")
    if data.username == user["name"]:
        raise HTTPException(403, "You cannot disable your own account")
    if data.disabled and row.role == "admin" and not active_globals(c, data.username):
        raise HTTPException(
            409, "Stratum needs at least one active Global administrator"
        )
    run(
        c,
        "UPDATE users SET disabled=:d WHERE name=:n",
        d=now() if data.disabled else None,
        n=data.username,
    )
    if data.disabled:
        end_all_sessions(c, data.username)
    log(
        c,
        user["name"],
        "disable account" if data.disabled else "enable account",
        data.username,
        detail={
            "before": "disabled" if row.disabled else "active",
            "after": "disabled" if data.disabled else "active",
        },
    )
    return True


def forget_phones(c, username):
    """Stop the phone app's alerts (mobile.py) on every phone of an account. A phone gets
    them without a session, so whatever ends the account's other sessions calls this:
    otherwise somebody who used a stolen session keeps hearing about the network."""
    return run(c, "DELETE FROM push_phones WHERE owner=:n", n=username).rowcount


def end_all_sessions(c, username):
    forget_phones(c, username)
    # A lost phone may hold one of the passkeys (signin.py).
    run(c, "DELETE FROM passkeys WHERE owner=:n", n=username)
    run(c, "DELETE FROM sessions WHERE owner=:n", n=username)
    run(c, "DELETE FROM setup_sessions WHERE owner=:n", n=username)


def end_sessions(c, user, username):
    """Sign an account out everywhere. Global administrators may for anyone; an
    organization administrator only for people whose access is all inside their
    organization (never a Global administrator or a shared account)."""
    require_admin(user, organization=True)
    row = run(c, "SELECT role FROM users WHERE name=:n", n=username).first()
    if row is None:
        raise HTTPException(404, "Unknown account")
    if not user["platform_admin"]:
        elsewhere = run(
            c,
            "SELECT 1 FROM memberships WHERE username=:n AND tenant<>:t",
            n=username,
            t=user["tenant"],
        ).first()
        inside = run(
            c,
            "SELECT 1 FROM memberships WHERE username=:n AND tenant=:t",
            n=username,
            t=user["tenant"],
        ).first()
        if row.role == "admin" or elsewhere or not inside:
            denied(user, "end sessions")
            raise HTTPException(403, "Account outside your delegated access")
    end_all_sessions(c, username)
    audit(c, user, "end sessions", username)
    return True


def access_snapshot(c, tenant, username):
    """One account's access in one organization, for before/after audit detail."""
    row = run(
        c,
        "SELECT access,source FROM memberships WHERE username=:n AND tenant=:t",
        n=username,
        t=tenant,
    ).first()
    if row is None:
        return None
    sites, tags = _grants(c, tenant, [username])
    return {
        "access": row.access,
        "sites": {g["site"]: g["privilege"] for g in sites.get(username, [])},
        "tags": {g["tag"]: g["privilege"] for g in tags.get(username, [])},
    }


class Removal(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    id: str = Field(pattern=r"^[a-z0-9]{1,64}$")
    confirm: str = Field(max_length=80)


def delete_organization(c, user, data):
    """Remove an organization that no longer holds devices or connectors.

    Sites, people's access, alert rules, tokens and logs of the organization go with
    it. Devices, connectors and archives must be removed first, so that nothing that
    still polls or holds device history disappears by one click.
    """
    require_admin(user, platform=True)
    # The same lock save_organization takes.
    run(c, "UPDATE organizations SET name=name WHERE id='default'")
    if data.id == "default":
        raise HTTPException(
            409,
            "The first organization holds the server's own settings and cannot be "
            "deleted. Rename it instead.",
        )
    name = run(c, "SELECT name FROM organizations WHERE id=:t", t=data.id).scalar()
    if name is None:
        raise HTTPException(404, "Unknown organization")
    if data.confirm != name:
        raise HTTPException(422, "Type the organization's name to confirm.")

    def count(sql):
        return run(c, sql, t=data.id).scalar() or 0

    holds = [
        (count("SELECT COUNT(*) FROM devices WHERE tenant=:t"), "device", "devices"),
        (
            count(
                "SELECT COUNT(*) FROM site_connectors WHERE tenant=:t AND revoked IS NULL"
            ),
            "connector",
            "connectors",
        ),
        (
            count("SELECT COUNT(*) FROM device_archives WHERE tenant=:t"),
            "offboarded archive",
            "offboarded archives",
        ),
    ]
    left = [f"{n} {one if n == 1 else many}" for n, one, many in holds if n]
    if left:
        raise HTTPException(
            409,
            f"{name} still has {', '.join(left)}. Delete or move them first, then "
            "delete the organization.",
        )
    inspector = sqlalchemy.inspect(c)
    ordered = [t for t, _ in inspector.get_sorted_table_and_fkc_names() if t]
    for table in reversed(ordered):
        if table == "organizations" or not re.fullmatch(r"[a-z_0-9]+", table):
            continue
        if any(col["name"] == "tenant" for col in inspector.get_columns(table)):
            run(c, f"DELETE FROM {table} WHERE tenant=:t", t=data.id)
    run(c, "DELETE FROM organizations WHERE id=:t", t=data.id)
    log(c, user["name"], "delete organization", name, "default")
    return True


def _own_site(c, user, data, original):
    """What an administrator of one site may save: its networks, nothing else. Its tags
    decide who has access and its name is the organization's."""
    require_admin(user)
    if original != user["scope"]:
        denied(user, "administration")
        raise HTTPException(403, "Insufficient administrative access")
    held = _site_facts(c, user["tenant"], original)
    if held is None:
        raise HTTPException(404, "Site unavailable")
    if (
        any(
            getattr(data, key) != (held[key] or "")
            for key in {"name", "location", "tags"} & data.model_fields_set
        )
        or {"latitude", "longitude", "copy_alerts"} & data.model_fields_set
    ):
        denied(user, "administration")
        raise HTTPException(
            403,
            "You can change the subnets of this site. An organization administrator"
            " changes the rest.",
        )
    return Site(
        name=held["name"],
        location=held["location"] or "",
        tags=held["tags"] or "",
        networks=data.networks
        if "networks" in data.model_fields_set
        else held["networks"] or "",
    )


def save_site(c, user, data, original=None):
    require_admin(user, organization=not (user["scope"] and original))
    tenant = user["tenant"]
    # Networks are compared with every organization's, as in save_organization.
    run(c, "UPDATE organizations SET name=name WHERE id='default'")
    run(c, "UPDATE organizations SET name=name WHERE id=:t", t=tenant)
    if user["scope"]:
        data = _own_site(c, user, data, original)
    nets = check_site(c, user, data, original)
    fields = {
        "t": tenant,
        "n": data.name,
        "r": data.networks,
        "l": data.location,
        "g": data.tags,
        "lat": data.latitude,
        "lon": data.longitude,
        "placed": int(bool({"latitude", "longitude"} & data.model_fields_set)),
    }
    return _write_site(c, user, data, original, nets, fields)


def check_site(c, user, data, original=None):
    """Refuse subnets of another organization, another site or another site's switches."""
    tenant = user["tenant"]
    org = run(
        c, "SELECT networks,collector FROM organizations WHERE id=:t", t=tenant
    ).one()
    parents = ranges(org.networks)
    nets = ranges(data.networks)
    held = run(
        c,
        "SELECT networks FROM sites WHERE tenant=:t AND name=:n",
        t=tenant,
        n=original or "",
    ).scalar()
    # What the site has already was checked when it was entered. Saving the site for
    # another reason must not hand it to the server too.
    kept = ranges(held or "")
    missing = [
        n for n in nets if n not in kept and not any(n.subnet_of(p) for p in parents)
    ]
    if missing and user.get("platform_admin") and user["role"] == "admin":
        # A platform administrator could add the range to the organization
        # first; do it for them with the same checks instead of a dead end.
        wider = ",".join(map(str, [*parents, *missing]))
        check_networks(
            c, SimpleNamespace(networks=wider, collector=org.collector), tenant, user
        )
        run(c, "UPDATE organizations SET networks=:r WHERE id=:t", r=wider, t=tenant)
        log(c, user["name"], "extend organization networks", wider, tenant)
    elif missing:
        check_own_networks(c, user, org.collector, missing)
    for row in run(
        c,
        "SELECT networks FROM sites WHERE tenant=:t AND name<>:n",
        t=tenant,
        n=original or "",
    ):
        if any(n.overlaps(peer) for n in nets for peer in ranges(row[0])):
            raise HTTPException(409, "Network already assigned to another site")
    for site, ip in run(
        c, f"SELECT site,address FROM devices WHERE tenant=:t AND {NOT_CLOUD}", t=tenant
    ):
        inside = permitted(ip, data.networks)
        if (site != original and inside) or (site == original and nets and not inside):
            raise HTTPException(409, "Network conflicts with enrolled switches")
    return nets


def _site_facts(c, tenant, name):
    row = run(
        c,
        """SELECT name,location,networks,tags,latitude,longitude FROM sites
        WHERE tenant=:t AND name=:n""",
        t=tenant,
        n=name,
    ).first()
    return dict(row._mapping) if row else None


def _write_site(c, user, data, original, nets, fields):
    tenant = user["tenant"]
    before = _site_facts(c, tenant, original) if original is not None else None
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
            """UPDATE sites SET name=:n,location=:l,networks=:r,tags=:g,
                  latitude=CASE WHEN :placed=1 THEN :lat ELSE latitude END,
                  longitude=CASE WHEN :placed=1 THEN :lon ELSE longitude END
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
        if data.name != original:
            import mail

            mail.rename_site(c, tenant, original, data.name)
    else:
        source = data.copy_alerts
        if (
            source
            and not run(
                c, "SELECT 1 FROM sites WHERE tenant=:t AND name=:s", t=tenant, s=source
            ).first()
        ):
            raise HTTPException(404, "Site to copy from is unavailable")
        run(
            c,
            """INSERT INTO sites(tenant,name,location,networks,tags,latitude,longitude)
            VALUES(:t,:n,:l,:r,:g,:lat,:lon)""",
            **{k: v for k, v in fields.items() if k != "placed"},
        )
        if source:
            # Like cloning a network: the new site starts with the same alert rules.
            run(
                c,
                """INSERT INTO alert_rules(tenant,site,kind,channels,snapshot,due)
                SELECT tenant,:n,kind,channels,'{}',0 FROM alert_rules
                WHERE tenant=:t AND site=:s""",
                t=tenant,
                n=data.name,
                s=source,
            )
            # Channels that belong to the other site stay there.
            foreign = {
                "ch:" + i
                for (i,) in run(
                    c,
                    "SELECT id FROM alert_channels WHERE tenant=:t AND site IS NOT NULL",
                    t=tenant,
                )
            }
            for kind, channels in run(
                c,
                "SELECT kind,channels FROM alert_rules WHERE tenant=:t AND site=:n",
                t=tenant,
                n=data.name,
            ).all():
                run(
                    c,
                    "UPDATE alert_rules SET channels=:v WHERE tenant=:t AND site=:n AND kind=:k",
                    v=json.dumps([x for x in json.loads(channels) if x not in foreign]),
                    t=tenant,
                    n=data.name,
                    k=kind,
                )
    audit(
        c,
        user,
        "edit site" if original else "create site",
        data.name,
        data.name,
        detail=changes(before, _site_facts(c, tenant, data.name)),
    )
    return {"name": data.name}


def delegation(user):
    """Return what an administrator may grant in the active organization.

    Platform administrators and organization administrators (Full organization
    access) manage every privilege and site. A site administrator (Full on the
    site they are working in) grants Read-only or Monitor-only access to that
    site. Everyone else manages nothing.
    """
    require_admin(user)
    if user["platform_admin"] or not user["scope"]:
        return {"privileges": PRIVILEGES, "site": None}
    return {"privileges": ("read", "monitor"), "site": user["scope"]}


def _grants(c, tenant, usernames=None):
    sites: dict[str, list[dict]] = {}
    tags: dict[str, list[dict]] = {}
    for name, site, privilege in run(
        c,
        "SELECT username,site,privilege FROM site_access WHERE tenant=:t ORDER BY site",
        t=tenant,
    ):
        sites.setdefault(name, []).append({"site": site, "privilege": privilege})
    for name, tag, privilege in run(
        c,
        "SELECT username,tag,privilege FROM tag_access WHERE tenant=:t ORDER BY tag",
        t=tenant,
    ):
        tags.setdefault(name, []).append({"tag": tag, "privilege": privilege})
    return sites, tags


def _describe(row, sites, tags):
    granted = sites.get(row["username"], [])
    by_tag = tags.get(row["username"], [])
    access = row["access"]
    # role and site keep the older single-site shape for existing scripts.
    role = (
        "admin"
        if access == "full" or any(g["privilege"] == "full" for g in granted + by_tag)
        else "viewer"
    )
    return {
        "username": row["username"],
        "access": access,
        "sites": granted if access == "none" else [],
        "tags": by_tag if access == "none" else [],
        "role": role,
        "site": granted[0]["site"] if access == "none" and granted else None,
    }


def list_members(c, user):
    rules = delegation(user)
    sites, tags = _grants(c, user["tenant"])
    rows = run(
        c,
        "SELECT username,access FROM memberships WHERE tenant=:t ORDER BY username",
        t=user["tenant"],
    ).mappings()
    people = [_describe(r, sites, tags) for r in rows]
    if rules["site"]:
        # A site administrator sees the people whose access is only to their site.
        people = [
            p
            for p in people
            if p["access"] == "none"
            and not p["tags"]
            and [g["site"] for g in p["sites"]] == [rules["site"]]
        ]
    return people


def _managed(c, user, rules, username):
    """Check an existing membership is inside the caller's delegation."""
    if username == user["name"]:
        raise HTTPException(403, "You cannot change your own access")
    current = (
        run(
            c,
            "SELECT username,access FROM memberships WHERE tenant=:t AND username=:n",
            t=user["tenant"],
            n=username,
        )
        .mappings()
        .first()
    )
    if current and rules["site"]:
        sites, tags = _grants(c, user["tenant"])
        person = _describe(current, sites, tags)
        if (
            person["access"] != "none"
            or person["tags"]
            or [g["site"] for g in person["sites"]] != [rules["site"]]
            or person["sites"][0]["privilege"] not in rules["privileges"]
        ):
            raise HTTPException(403, "Account outside your delegated access")
    return current


def assign(c, user, data, new_account=None):
    """Grant access in the active organization. ``new_account`` (a dict of
    users columns) creates an account without a Stratum password, one that
    signs in through Cloudflare Access (administrators.py)."""
    rules = delegation(user)
    access, sites, tags = data.grants()
    if rules["site"] and (
        access != "none"
        or tags
        or set(sites) != {rules["site"]}
        or sites[rules["site"]] not in rules["privileges"]
    ):
        raise HTTPException(403, "Insufficient administrative access")
    for site in sites:
        if not run(
            c,
            "SELECT 1 FROM sites WHERE tenant=:t AND name=:s",
            t=user["tenant"],
            s=site,
        ).first():
            raise HTTPException(404, "Site unavailable")
    current = _managed(c, user, rules, data.username)
    before = access_snapshot(c, user["tenant"], data.username)
    role = run(c, "SELECT role FROM users WHERE name=:n", n=data.username).scalar()
    if role == "admin":
        raise HTTPException(409, "Platform administrators already have full access")
    if role is None and new_account:
        run(
            c,
            """INSERT INTO users(name,digest,role,sso_provider,email,display_name)
            VALUES(:n,:d,'viewer',:p,:e,:dn)""",
            n=data.username,
            d=new_account["digest"],
            p=new_account["sso_provider"],
            e=new_account.get("email", ""),
            dn=new_account.get("display_name") or "",
        )
    elif role is None:
        if not data.password:
            raise HTTPException(
                422, "A new account requires a password of at least 14 characters"
            )
        import security

        if problem := security.password_problem(
            data.password.get_secret_value(), data.username
        ):
            raise HTTPException(422, problem)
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
    full = access == "full" or "full" in sites.values() or "full" in tags.values()
    run(
        c,
        """INSERT INTO memberships(username,tenant,site,role,access,source)
        VALUES(:n,:t,NULL,:r,:a,'direct')
       ON CONFLICT(username,tenant) DO UPDATE SET site=NULL,role=excluded.role,
       access=excluded.access,source='direct'""",
        n=data.username,
        t=user["tenant"],
        r="admin" if full else "viewer",
        a=access,
    )
    key = {"n": data.username, "t": user["tenant"]}
    run(c, "DELETE FROM site_access WHERE username=:n AND tenant=:t", **key)
    run(c, "DELETE FROM tag_access WHERE username=:n AND tenant=:t", **key)
    for site, privilege in sites.items():
        run(
            c,
            "INSERT INTO site_access VALUES(:n,:t,:s,:p)",
            s=site,
            p=privilege,
            **key,
        )
    for tag, privilege in tags.items():
        run(c, "INSERT INTO tag_access VALUES(:n,:t,:g,:p)", g=tag, p=privilege, **key)
    # The new scope applies on the next request, because access is read per request.
    # Open consoles notice the change and reload.
    summary = {"full": "full", "read": "read-only", "none": "site"}[access]
    log(
        c,
        user["name"],
        "assign " + summary + " access",
        data.username,
        user["tenant"],
        rules["site"],
        detail={
            "before": before,
            "after": access_snapshot(c, user["tenant"], data.username),
        },
    )
    return True


def revoke(c, user, username):
    rules = delegation(user)
    if not _managed(c, user, rules, username):
        raise HTTPException(404, "Unknown member")
    key = {"t": user["tenant"], "n": username}
    before = access_snapshot(c, user["tenant"], username)
    run(c, "DELETE FROM site_access WHERE tenant=:t AND username=:n", **key)
    run(c, "DELETE FROM tag_access WHERE tenant=:t AND username=:n", **key)
    run(c, "DELETE FROM memberships WHERE tenant=:t AND username=:n", **key)
    # Access is read on every request, so this organization is closed at once.
    # Sessions end only when no organization remains: an administrator here
    # cannot sign the account out of another organization.
    if not run(c, "SELECT 1 FROM memberships WHERE username=:n", n=username).first():
        forget_phones(c, username)
        run(c, "DELETE FROM sessions WHERE owner=:n", n=username)
    log(
        c,
        user["name"],
        "revoke access",
        username,
        user["tenant"],
        rules["site"],
        detail={"before": before, "after": None},
    )
    return True


# FortiSwitches and FortiAPs are reached through their FortiGate (see fortinet.py).
# Hosted UniFi controllers (unifi_hosted.py) have an address with a slash, and their
# switches keep an address on the customer's network that Stratum never contacts.
NOT_CLOUD = (
    "platform NOT IN ('meraki','meraki-ms','meraki-mx','fortiswitch','fortiap')"
    " AND address NOT LIKE '%/%' AND (parent IS NULL OR parent NOT IN"
    " (SELECT id FROM devices WHERE address LIKE '%/%'))"
)


def enrollment_target(c, user, site, address, *, create_site=True, cloud=False):
    """The collector pool for a new device at a site, after scope and address checks.

    ``cloud`` is a cloud API (a Meraki organization): it has no management address,
    so only the scope and site are checked."""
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
    if cloud:
        return pool
    place = site_place(c, tenant, site)
    own = permitted(address, relay_only(site_nets, org_nets))
    if own and not (place and place.remote) and not permitted(address, org_nets):
        raise HTTPException(
            422,
            f"The subnet of {address} was entered on this site only, so it is reached"
            " through a Stratum Relay there. Set up the Stratum Relay first, or ask a"
            " platform administrator to add the subnet to the organization.",
        )
    if not own:
        if not permitted(address):
            raise HTTPException(422, "Address outside MANAGEMENT_CIDRS")
        if (org_nets or not user["platform_admin"]) and not permitted(
            address, org_nets
        ):
            raise HTTPException(422, "Address outside assigned organization networks")
    if (site_nets or user["scope"]) and not permitted(address, site_nets):
        raise HTTPException(422, "Address outside assigned site networks")
    peers = [networks for _, networks in held_elsewhere(c, tenant, pool)]
    peers += [
        row[0]
        for row in run(
            c,
            "SELECT networks FROM sites WHERE tenant=:t AND name<>:s",
            t=tenant,
            s=site,
        )
    ]
    if any(permitted(address, networks) for networks in peers):
        raise HTTPException(409, "Address reserved for a different scope")
    return pool


def overview(c, user, offline_seconds):
    """Every organization the account sees as a whole, with health and counts.

    Platform administrators see all organizations. Others see the ones where
    they have Full or Read-only organization access; site-only access is left
    out, as it covers no organization-wide view.
    """

    visible = [o for o in user["organizations"] if o["access"] != "none"]
    ids = [o["id"] for o in visible]
    stamp = now()
    rows = {
        o["id"]: {
            "id": o["id"],
            "name": o["name"],
            "access": o["access"],
            # draft, active, suspended or archived (Global administrators see all).
            "lifecycle": o.get("status") or "active",
            "sites": 0,
            "devices": 0,
            "online": 0,
            "attention": 0,
            "offline": 0,
            "pending": 0,
            "connectors": 0,
            "connected": 0,
            "people": 0,
            # Names of Full organization members, for those who manage people there.
            "administrators": [] if o["access"] == "full" else None,
            "firmware_mismatch": 0,
            "tags": [],
        }
        for o in visible
    }
    if not ids:
        return []
    targets = {}
    for tenant, platform, version in run(
        c, "SELECT tenant,platform,version FROM firmware_targets"
    ):
        targets[(tenant, platform)] = version
    for tenant, labels in run(c, "SELECT tenant,tags FROM sites"):
        if tenant in rows:
            rows[tenant]["sites"] += 1
            for tag in (labels or "").split():
                if tag not in rows[tenant]["tags"]:
                    rows[tenant]["tags"].append(tag)
    # Read three fields of each snapshot in the database (one parse per row on
    # PostgreSQL) instead of decoding every port list in the API process.
    if c.dialect.name == "postgresql":
        fields = """SELECT d.tenant,d.platform,d.due,j.stamp,j.status,j.release
        FROM devices d, json_to_record(CAST(COALESCE(d.latest,'{}') AS json))
        AS j(stamp text, status text, release text) WHERE d.parent IS NULL AND d.offline_at IS NULL"""
    else:
        fields = """SELECT tenant,platform,due,json_extract(latest,'$.stamp'),
        json_extract(latest,'$.status'),json_extract(latest,'$.release')
        FROM devices WHERE parent IS NULL AND offline_at IS NULL"""
    for tenant, platform, due, reported, state, release in run(c, fields):
        if tenant not in rows:
            continue
        row = rows[tenant]
        data = {"stamp": reported, "status": state, "release": release}
        row["devices"] += 1
        if not data.get("stamp") or str(data["stamp"]) == "0":
            row["pending"] += 1
        elif due and stamp > due + 60:
            row["offline"] += 1
        elif data.get("status") == "online":
            row["online"] += 1
        elif data.get("status") == "error":
            row["offline"] += 1
        else:
            row["attention"] += 1
        target = targets.get((tenant, platform))
        if target and data.get("release") and data["release"] != target:
            row["firmware_mismatch"] += 1
    for tenant, total, live in run(
        c,
        """SELECT tenant,COUNT(*),
        SUM(CASE WHEN session_id IS NOT NULL AND last_seen>:cut THEN 1 ELSE 0 END)
        FROM site_connectors WHERE revoked IS NULL GROUP BY tenant""",
        cut=stamp - offline_seconds,
    ):
        if tenant in rows:
            rows[tenant]["connectors"] = int(total or 0)
            rows[tenant]["connected"] = int(live or 0)
    for tenant, total in run(
        c, "SELECT tenant,COUNT(*) FROM memberships GROUP BY tenant"
    ):
        if tenant in rows:
            rows[tenant]["people"] = int(total)
    for tenant, username in run(
        c,
        "SELECT tenant,username FROM memberships WHERE access='full' ORDER BY username",
    ):
        if tenant in rows and rows[tenant]["administrators"] is not None:
            rows[tenant]["administrators"].append(username)
    for row in rows.values():
        row["tags"].sort()
        row["status"] = (
            "offline"
            if row["offline"] or row["connected"] < row["connectors"]
            else "attention"
            if row["attention"]
            else "online"
            if row["online"]
            else "empty"
            if not row["devices"]
            else "pending"
        )
    return list(rows.values())
