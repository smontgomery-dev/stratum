"""Single sign-on through SAML 2.0 or OpenID Connect identity providers, such
as Microsoft 365 (Entra ID, as an enterprise application or app registration),
Duo, Okta and Google Workspace.

Each sign-in method is a *connection* with its own id, which appears in its
addresses (/auth/saml/<id>/acs, /auth/oidc/<id>/callback) and in
users.sso_provider. Settings saved before connections existed (one Duo and one
Entra slot) are read as connections ``duo`` and ``entra``, so their addresses
and accounts are unchanged.

How a sign-in runs
------------------
1. The sign-in page links to /auth/sso/<provider>/start. Stratum records a
   short-lived flow (sso_flows) and sets a SameSite=Strict cookie that binds
   the flow to this browser, then redirects to the identity provider.
2. The identity provider returns to the callback (OpenID Connect: GET with a
   code; SAML: POST of a signed SAML response). That request comes from another site,
   so the browser does not send Strict cookies. Stratum verifies the answer
   against the flow (state, nonce, PKCE, InResponseTo) and stores the verified
   identity on the flow, then answers with a small page that continues to
   /auth/sso/finish from this origin.
3. /auth/sso/finish arrives with the Strict cookie. The flow must belong to
   this browser and is spent once. Groups are mapped to access, the account is
   created or updated and an ordinary Stratum session starts.

Access comes only from the group mappings on Settings → Authentication and is
rewritten at every SSO sign-in. Local accounts with passwords stay available as
the break-glass path; ``python db.py --sso-off`` turns single sign-on off from
the host if an identity provider is ever unusable.
"""

from __future__ import annotations

import base64
import hashlib
import html
import io
import json
import re
import secrets
import time
import uuid
import zlib
from datetime import UTC, datetime
from typing import Any, Literal
from urllib.parse import urlencode, urlsplit

import httpx
from fastapi import HTTPException
from pydantic import BaseModel, Field, SecretStr, field_validator

import db
import security
from db import now, run
from tenancy import RANK, log
from tenancy import changes as differs

FLOW_SECONDS = 600
SKEW = 180
COOKIE = "stratum_sso"
UNUSABLE_DIGEST = "sso!"  # never equals a computed scrypt digest
USERNAME = re.compile(r"[^\w.@-]")
GUID = re.compile(r"^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$")
# Connection ids appear in URLs (/auth/saml/<id>/acs) and users.sso_provider.
CONNECTION_ID = re.compile(r"^[a-z0-9][a-z0-9-]{1,31}$")
CLAIM = re.compile(r"^[\w.:/#-]{1,256}$")
MAX_CONNECTIONS = 12
# What a connection's vendor changes: default button label, and for Microsoft the
# claim names Entra ID uses and the tenant-based OpenID configuration.
VENDORS = {
    "entra": "Microsoft",
    "duo": "Duo",
    "okta": "Okta",
    "google": "Google",
    "other": "single sign-on",
}
MS_GROUPS = "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups"
MS_ROLES = "http://schemas.microsoft.com/ws/2008/06/identity/claims/role"
MS_GROUPS_LINK = "http://schemas.microsoft.com/claims/groups.link"
DISPLAY_ATTRIBUTES = (
    "displayName",
    "Display Name",
    "http://schemas.microsoft.com/identity/claims/displayname",
    "name",
)
# Tests replace this with httpx.MockTransport.
transport: httpx.BaseTransport | None = None


# ------------------------------------------------------------------ settings


class Mapping(BaseModel):
    """One identity provider group (or app role) and the access it gives."""

    group: str = Field(min_length=1, max_length=256)
    level: Literal["platform", "organization", "site", "tag"]
    tenant: str = Field(default="", max_length=64)
    target: str = Field(default="", max_length=80)
    privilege: Literal["full", "read", "monitor"] = "read"

    @field_validator("group", "target")
    @classmethod
    def strip(cls, value):
        return value.strip()


class Connection(BaseModel):
    """One way to sign in: a SAML 2.0 or OpenID Connect identity provider."""

    id: str = Field(min_length=2, max_length=32)
    protocol: Literal["saml", "oidc"]
    vendor: Literal["entra", "duo", "okta", "google", "other"] = "other"
    enabled: bool = False
    label: str = Field(default="", max_length=40)
    # SAML 2.0
    idp_entity_id: str = Field(default="", max_length=512)
    sso_url: str = Field(default="", max_length=1024)
    certificate: str | None = Field(default=None, max_length=40000)
    metadata_xml: str | None = Field(default=None, max_length=400000)
    metadata_url: str = Field(default="", max_length=1024)
    username_attribute: str = Field(default="", max_length=256)
    groups_attribute: str = Field(default="", max_length=600)
    # OpenID Connect
    tenant_id: str = Field(default="", max_length=255)
    issuer: str = Field(default="", max_length=512)
    client_id: str = Field(default="", max_length=255)
    client_secret: SecretStr | None = Field(default=None, max_length=2048)
    # Microsoft Entra: prove the app with a certificate Stratum creates (the key
    # never leaves Stratum) instead of a shared client secret.
    credential: Literal["secret", "certificate"] = "secret"
    username_claim: str = Field(default="preferred_username", max_length=128)
    groups_claim: str = Field(default="groups", max_length=128)
    scopes: str = Field(default="openid profile email", max_length=300)
    mappings: list[Mapping] = Field(default_factory=list, max_length=200)

    @field_validator(
        "id",
        "label",
        "idp_entity_id",
        "sso_url",
        "metadata_url",
        "username_attribute",
        "groups_attribute",
        "issuer",
        "username_claim",
        "groups_claim",
        "scopes",
    )
    @classmethod
    def strip(cls, value):
        return value.strip()


class Settings(BaseModel):
    connections: list[Connection] = Field(
        default_factory=list, max_length=MAX_CONNECTIONS
    )
    # Who may still sign in with a Stratum password while SSO is on.
    local: Literal["everyone", "admins"] = "everyone"


def blank(cid: str, protocol: str, vendor: str = "other") -> dict:
    """A stored connection with every default filled in."""
    item = Connection.model_validate(
        {"id": cid, "protocol": protocol, "vendor": vendor}
    ).model_dump(mode="json", exclude={"metadata_xml", "client_secret"})
    item["client_certificate"] = None
    item["next_certificate"] = None
    item["label"] = VENDORS.get(vendor, "single sign-on")
    item["groups_attribute"] = (
        f"{MS_GROUPS}, {MS_ROLES}" if vendor == "entra" else "groups"
    )
    return item


def _upgrade(stored: dict, secret: dict) -> tuple[list[dict], dict]:
    """Settings saved before connections (one Duo and one Entra slot)."""
    if "connections" in stored:
        return stored["connections"], secret.get("client_secret", {})
    out = []
    duo = stored.get("duo") or {}
    if any(duo.get(k) for k in ("enabled", "idp_entity_id", "certificate", "mappings")):
        out.append(blank("duo", "saml", "duo") | duo)
    entra = stored.get("entra") or {}
    if any(entra.get(k) for k in ("enabled", "tenant_id", "client_id", "mappings")):
        out.append(blank("entra", "oidc", "entra") | entra)
    secrets_ = {}
    if secret.get("entra_client_secret"):
        secrets_["entra"] = secret["entra_client_secret"]
    return out, secrets_


def read(c) -> tuple[dict, dict, dict]:
    """(config, client secrets by connection id, meta) with defaults filled in."""
    row = (
        run(c, "SELECT config,secret,updated,actor FROM sso_settings WHERE name='sso'")
        .mappings()
        .first()
    )
    config: dict[str, Any] = {"connections": [], "local": "everyone"}
    secret: dict[str, str] = {}
    meta = {"updated": None, "actor": ""}
    if row:
        stored = json.loads(row["config"])
        raw = (
            json.loads(db.vault().decrypt(row["secret"].encode()))
            if row["secret"]
            else {}
        )
        items, secret = _upgrade(stored, raw)
        config["connections"] = [
            blank(i["id"], i["protocol"], i.get("vendor", "other")) | i for i in items
        ]
        config["local"] = stored.get("local", "everyone")
        meta = {"updated": row["updated"], "actor": row["actor"]}
    return config, secret, meta


def connection(config: dict, cid: str) -> dict | None:
    return next((i for i in config["connections"] if i["id"] == cid), None)


def enabled(c) -> list[dict]:
    config, secret, _ = read(c)
    return [
        {"id": i["id"], "label": i["label"], "vendor": i["vendor"]}
        for i in config["connections"]
        if i["enabled"] and ready(i, secret)[0]
    ]


def local_policy(c) -> str:
    """everyone, or admins when SSO is on and only platform admins keep passwords."""
    config, _, _ = read(c)
    if config["local"] == "admins" and enabled(c):
        return "admins"
    return "everyone"


def ready(item: dict, secret: dict) -> tuple[bool, str]:
    """Whether a connection has everything it needs, and what is missing."""
    if item["protocol"] == "saml":
        if not item["idp_entity_id"] or not item["sso_url"]:
            return False, "Enter the identity provider's Entity ID and sign-on URL."
        if not item.get("certificate"):
            return False, "Add the identity provider's signing certificate."
        return True, ""
    if item["vendor"] == "entra":
        if not item["tenant_id"] or not item["client_id"]:
            return False, "Enter the directory (tenant) ID and application (client) ID."
    elif not item["issuer"] or not item["client_id"]:
        return False, "Enter the issuer URL and client ID."
    if item.get("credential") == "certificate":
        if not secret.get(key_name(item["id"])) or not item.get("client_certificate"):
            return False, "Create the sign-in certificate and upload it to Microsoft."
        if certificate_info(item["client_certificate"])["expires"] <= now():
            return False, "The sign-in certificate has expired. Create a new one."
        return True, ""
    if not secret.get(item["id"]):
        return False, "Enter a client secret."
    return True, ""


def key_name(cid: str) -> str:
    """Where a connection's certificate key is kept among the encrypted secrets."""
    return cid + "#key"


def next_key_name(cid: str) -> str:
    return cid + "#next"


def _https(url, what):
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise HTTPException(422, f"{what} must be an https:// address")
    return url


def certificate_info(pem: str) -> dict:
    """The first (active) certificate of a PEM bundle."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes

    cert = x509.load_pem_x509_certificates(pem.encode())[0]
    expires = cert.not_valid_after_utc
    return {
        "subject": cert.subject.rfc4514_string()[:200],
        "expires": int(expires.timestamp()),
        "sha256": cert.fingerprint(hashes.SHA256()).hex(":").upper(),
    }


def _pem(body: str) -> str:
    lines = "\n".join(body[i : i + 64] for i in range(0, len(body), 64))
    return f"-----BEGIN CERTIFICATE-----\n{lines}\n-----END CERTIFICATE-----\n"


def normalize_certificate(text: str) -> str:
    """Accept PEM (one or more certificates), or the bare base64 body an identity
    provider shows, and return PEM."""
    text = text or ""
    blocks = re.findall(
        r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", text, re.DOTALL
    ) or [text]
    out = []
    for block in blocks:
        body = re.sub(r"\s", "", block)
        if not body or not re.fullmatch(r"[A-Za-z0-9+/=]+", body):
            raise HTTPException(422, "The certificate is not valid PEM")
        out.append(_pem(body))
    pem = "".join(dict.fromkeys(out))
    try:
        certificate_info(pem)
    except ValueError:
        raise HTTPException(422, "The certificate is not valid PEM") from None
    return pem


def certificates(pem: str) -> list[str]:
    return re.findall(
        r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----\n?",
        pem or "",
        re.DOTALL,
    )


MD = "urn:oasis:names:tc:SAML:2.0:metadata"
DS = "http://www.w3.org/2000/09/xmldsig#"
SAMLP = "urn:oasis:names:tc:SAML:2.0:protocol"
SAML = "urn:oasis:names:tc:SAML:2.0:assertion"
REDIRECT = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"


def _parser():
    from lxml import etree

    return etree.XMLParser(
        resolve_entities=False, no_network=True, huge_tree=False, load_dtd=False
    )


def read_metadata(xml: str) -> dict:
    """Entity ID, redirect SSO URL and signing certificates from IdP metadata."""
    from lxml import etree

    try:
        root = etree.fromstring(xml.strip().encode(), _parser())
    except (etree.XMLSyntaxError, ValueError):
        raise HTTPException(422, "The metadata is not valid XML") from None
    if root.tag != f"{{{MD}}}EntityDescriptor":
        raise HTTPException(422, "The metadata has no EntityDescriptor")
    idp = root.find(f"{{{MD}}}IDPSSODescriptor")
    if idp is None:
        raise HTTPException(422, "The metadata does not describe an identity provider")
    sso = [
        s.get("Location", "")
        for s in idp.findall(f"{{{MD}}}SingleSignOnService")
        if s.get("Binding") == REDIRECT
    ]
    # Every signing certificate: Microsoft lists the next one during a rollover.
    certs = []
    for key in idp.findall(f"{{{MD}}}KeyDescriptor"):
        if key.get("use") in (None, "signing"):
            for found in key.findall(f".//{{{DS}}}X509Certificate"):
                if found.text and found.text.strip():
                    certs.append(_pem(re.sub(r"\s", "", found.text)))
    if not sso or not certs:
        raise HTTPException(
            422,
            "The metadata needs an HTTP-Redirect sign-on URL and a signing certificate",
        )
    return {
        "idp_entity_id": root.get("entityID", ""),
        "sso_url": sso[0],
        "certificate": normalize_certificate("".join(dict.fromkeys(certs))),
    }


def fetch_metadata(url: str) -> dict:
    """Read IdP metadata from its URL (for example Entra's App Federation
    Metadata Url). Only HTTPS, no redirects, at most 1 MB."""
    _https(url, "The metadata URL")
    try:
        with _client() as client:
            response = client.get(url, headers={"Accept": "application/xml"})
    except httpx.HTTPError:
        raise HTTPException(
            422, "Stratum could not reach the metadata URL. Check the address."
        ) from None
    if response.status_code != 200:
        raise HTTPException(
            422, f"The metadata URL answered HTTP {response.status_code}."
        )
    if len(response.content) > 1_000_000:
        raise HTTPException(422, "The metadata is too large.")
    return read_metadata(response.text)


def check_mappings(c, mappings: list[Mapping]):
    organizations = {r[0] for r in run(c, "SELECT id FROM organizations")}
    for m in mappings:
        if m.level == "platform":
            m.tenant, m.target, m.privilege = "", "", "full"
            continue
        if m.tenant not in organizations:
            raise HTTPException(422, f"Choose an organization for group {m.group}")
        if m.level == "organization":
            m.target = ""
            if m.privilege == "monitor":
                raise HTTPException(
                    422,
                    "Organization access is Full or Read-only. Give Monitor-only by site or tag.",
                )
        elif m.level == "site":
            if not run(
                c,
                "SELECT 1 FROM sites WHERE tenant=:t AND name=:s",
                t=m.tenant,
                s=m.target,
            ).first():
                raise HTTPException(422, f"Site {m.target or '(none)'} is unavailable")
        elif not re.fullmatch(r"[A-Za-z0-9_.-]{1,32}", m.target):
            raise HTTPException(422, f"Enter a site tag for group {m.group}")


def _clean(c, item: Connection, before: dict | None, secret: dict) -> dict:
    """Validate one connection and return what is stored."""
    name = item.label or VENDORS[item.vendor]
    if not CONNECTION_ID.match(item.id):
        raise HTTPException(422, f"{name}: the id uses a-z, 0-9 and dashes")
    if before and before["protocol"] != item.protocol:
        raise HTTPException(
            422, f"{name}: add a new sign-in method to change its protocol"
        )
    stored = blank(item.id, item.protocol, item.vendor)
    keep = before or {}
    data = item.model_dump(mode="json", exclude={"metadata_xml", "client_secret"})
    if item.protocol == "saml":
        found = None
        if item.metadata_xml and item.metadata_xml.strip():
            found = read_metadata(item.metadata_xml)
        elif item.metadata_url and (
            item.metadata_url != keep.get("metadata_url") or not keep.get("certificate")
        ):
            found = fetch_metadata(item.metadata_url)
        if found:
            data |= found
        else:
            # Values read earlier stay unless new ones are entered.
            for key in ("idp_entity_id", "sso_url"):
                data[key] = data[key] or keep.get(key, "")
            data["certificate"] = (
                normalize_certificate(item.certificate)
                if item.certificate and item.certificate.strip()
                else keep.get("certificate")
            )
        if data["sso_url"]:
            _https(data["sso_url"], f"{name}: the sign-on URL")
        if item.metadata_url:
            _https(item.metadata_url, f"{name}: the metadata URL")
        for key in ("username_attribute",):
            if data[key] and not CLAIM.match(data[key]):
                raise HTTPException(422, f"{name}: the username attribute is not valid")
        names = [
            g.strip()
            for g in (data["groups_attribute"] or stored["groups_attribute"]).split(",")
            if g.strip()
        ]
        if not names or not all(CLAIM.match(g) for g in names):
            raise HTTPException(422, f"{name}: enter the groups attribute name")
        data["groups_attribute"] = ", ".join(names)
    else:
        tenant_id = item.tenant_id.strip().lower()
        client_id = item.client_id.strip()
        if item.vendor == "entra":
            if tenant_id and not (
                GUID.match(tenant_id)
                or re.fullmatch(r"[a-z0-9.-]{3,253}\.[a-z]{2,}", tenant_id)
            ):
                raise HTTPException(
                    422, "Enter the directory (tenant) ID or a verified domain"
                )
            if tenant_id in ("common", "organizations", "consumers"):
                raise HTTPException(
                    422, "Use your own tenant ID, not a multi-tenant endpoint"
                )
            client_id = client_id.lower()
            if client_id and not GUID.match(client_id):
                raise HTTPException(422, "The application (client) ID is a GUID")
        else:
            tenant_id = ""
            if item.issuer:
                _https(item.issuer, f"{name}: the issuer")
            if client_id and not re.fullmatch(r"[\w.@:/-]{1,255}", client_id):
                raise HTTPException(422, f"{name}: the client ID is not valid")
        for key, what in (("username_claim", "username"), ("groups_claim", "groups")):
            if not CLAIM.match(data[key]):
                raise HTTPException(422, f"{name}: enter the {what} claim name")
        scopes = data["scopes"].split()
        if "openid" not in scopes:
            scopes.insert(0, "openid")
        if not all(re.fullmatch(r"[\w.:/-]{1,100}", s) for s in scopes):
            raise HTTPException(422, f"{name}: the scopes are not valid")
        data |= {
            "tenant_id": tenant_id,
            "client_id": client_id,
            "issuer": item.issuer.rstrip("/"),
            "scopes": " ".join(dict.fromkeys(scopes)),
        }
        if item.client_secret and item.client_secret.get_secret_value().strip():
            secret[item.id] = item.client_secret.get_secret_value().strip()
        if item.credential == "certificate" and item.vendor != "entra":
            raise HTTPException(
                422, f"{name}: certificate sign-in is offered for Microsoft 365"
            )
    check_mappings(c, item.mappings)
    data["mappings"] = [m.model_dump(mode="json") for m in item.mappings]
    data["label"] = name
    stored |= data
    # Created by Stratum (new_certificate), never sent by the browser.
    stored["client_certificate"] = keep.get("client_certificate")
    stored["next_certificate"] = keep.get("next_certificate")
    ok, missing = ready(stored, secret)
    if stored["enabled"] and not ok:
        raise HTTPException(422, f"{name}: {missing}")
    if stored["enabled"] and not stored["mappings"]:
        raise HTTPException(422, f"{name}: map at least one group to access first")
    return stored


def _grant_text(m: dict) -> str:
    where = {
        "platform": "platform administrator",
        "organization": m["tenant"],
        "site": f"{m['tenant']} site {m['target']}",
        "tag": f"{m['tenant']} sites tagged {m['target']}",
    }[m["level"]]
    return f"{m['group']} → {where} ({m['privilege']})"


def _facts(item: dict | None) -> dict:
    """What the audit log records about a sign-in method: no secret or key. Who gets
    in, and as what, is decided by the group mappings, so those are listed."""
    if not item:
        return {}
    keep = "enabled idp_entity_id sso_url metadata_url tenant_id issuer client_id credential username_attribute groups_attribute username_claim groups_claim scopes"
    facts = {k.replace("_", " "): item.get(k) for k in keep.split() if item.get(k)}
    # "credential" would read as a secret; this is only which kind is used.
    if facts.pop("credential", None) and item["protocol"] == "oidc":
        facts["signs in with"] = item["credential"]
    if item.get("certificate"):
        try:
            facts["certificate"] = certificate_info(item["certificate"])["sha256"]
        except ValueError:
            facts["certificate"] = "unreadable"
    facts["groups"] = sorted(_grant_text(m) for m in item["mappings"])
    return facts


def access_facts(c, username: str) -> dict:
    """Everything an account may reach, for the before and after of a group sync."""
    from tenancy import access_snapshot

    role = run(c, "SELECT role FROM users WHERE name=:n", n=username).scalar()
    facts: dict[str, Any] = {"platform administrator": role == "admin"}
    for tenant, name in run(
        c,
        """SELECT o.id,o.name FROM memberships m JOIN organizations o ON o.id=m.tenant
        WHERE m.username=:n ORDER BY o.name""",
        n=username,
    ).all():
        facts[name] = access_snapshot(c, tenant, username)
    return facts


def save(c, user, data: Settings, request) -> dict:
    from tenancy import require_admin

    require_admin(user, platform=True)
    config, secret, _ = read(c)
    before = {i["id"]: i for i in config["connections"]}
    ids = [i.id for i in data.connections]
    if len(set(ids)) != len(ids):
        raise HTTPException(422, "Two sign-in methods have the same id")
    labels = [(i.label or VENDORS[i.vendor]).lower() for i in data.connections]
    if len(set(labels)) != len(labels):
        raise HTTPException(422, "Give each sign-in method its own button label")
    new: dict[str, Any] = {
        "connections": [
            _clean(c, item, before.get(item.id), secret) for item in data.connections
        ],
        "local": data.local,
    }
    secret = {k: v for k, v in secret.items() if k.split("#")[0] in ids}
    new_secrets = {
        i.id
        for i in data.connections
        if i.client_secret and i.client_secret.get_secret_value().strip()
    }
    if (
        new["local"] == "admins"
        and not run(
            c,
            """SELECT 1 FROM users WHERE role='admin' AND sso_provider IS NULL
        AND digest<>:u""",
            u=UNUSABLE_DIGEST,
        ).first()
    ):
        raise HTTPException(
            409,
            "Keep at least one platform administrator with a local password before "
            "limiting password sign-in.",
        )
    _store(c, new, secret, user["name"])
    after = {i["id"]: i for i in new["connections"]}
    changes = []
    for cid, old in before.items():
        now_on = after.get(cid, {}).get("enabled", False)
        if old["enabled"] and not now_on:
            # Turning a sign-in method off (or removing it) ends the sessions it started,
            # and the alerts on the phones of those accounts.
            for table in ("sessions", "push_phones"):
                run(
                    c,
                    f"""DELETE FROM {table} WHERE owner IN
                    (SELECT name FROM users WHERE sso_provider=:p)""",
                    p=cid,
                )
        if cid not in after:
            changes.append(f"{old['label']} removed")
    changes += [
        f"{i['label']} {'on' if i['enabled'] else 'off'}" for i in new["connections"]
    ]
    facts = {"local accounts": (config["local"], new["local"])}
    for cid in dict.fromkeys([*before, *after]):
        was, is_ = _facts(before.get(cid)), _facts(after.get(cid))
        name = (after.get(cid) or before[cid])["label"]
        facts |= {f"{name}: {k}": (was.get(k), is_.get(k)) for k in {*was, *is_}}
        if cid in new_secrets:
            facts[f"{name}: client secret"] = (None, "changed")
    log(
        c,
        user["name"],
        "update single sign-on",
        ", ".join(changes) or "none",
        detail=differs(
            {k: v[0] for k, v in facts.items()}, {k: v[1] for k, v in facts.items()}
        ),
    )
    return public(c, request)


def _store(c, config: dict, secret: dict, actor: str):
    run(c, "DELETE FROM sso_settings WHERE name='sso'")
    run(
        c,
        """INSERT INTO sso_settings(name,config,secret,updated,actor)
        VALUES('sso',:cfg,:s,:t,:a)""",
        cfg=json.dumps(config),
        s=db.vault().encrypt(json.dumps({"client_secret": secret}).encode()).decode()
        if secret
        else None,
        t=now(),
        a=actor,
    )


def refresh_metadata(c, cid: str, actor: str) -> tuple[bool, str]:
    """Read the connection's metadata URL again and store a new certificate or
    sign-on URL. Returns (changed, detail)."""
    config, secret, _ = read(c)
    item = connection(config, cid)
    if not item or item["protocol"] != "saml" or not item["metadata_url"]:
        return False, ""
    found = fetch_metadata(item["metadata_url"])
    changed = any(item.get(k) != v for k, v in found.items())
    if changed:
        item |= found
        _store(c, config, secret, actor)
        log(c, actor, "update single sign-on", f"{item['label']} metadata refreshed")
    return changed, "Read the metadata URL" + (
        " and saved the new values." if changed else "."
    )


def base_url(request) -> str:
    """The address browsers use. STRATUM_PUBLIC_URL behind Cloudflare Tunnel."""
    url = security.public_url()
    if url:
        return url
    https = request.url.scheme == "https" or security.forwarded_https(request)
    host = request.headers.get("host", "localhost")
    return f"{'https' if https else 'http'}://{host}"


def urls(request, cid: str = "") -> dict:
    """The base address, or every address a connection's identity provider needs."""
    base = base_url(request)
    if not cid:
        return {"base": base}
    return {
        "base": base,
        "entity_id": f"{base}/auth/saml/{cid}/metadata",
        "acs": f"{base}/auth/saml/{cid}/acs",
        "login": f"{base}/auth/sso/{cid}/start",
        "redirect": f"{base}/auth/oidc/{cid}/callback",
        "metadata": f"{base}/auth/saml/{cid}/metadata",
    }


def public(c, request) -> dict:
    config, secret, meta = read(c)
    items = []
    for raw in config["connections"]:
        item = dict(raw)
        cert = item.pop("certificate", None)
        item["certificate"] = None
        if cert:
            try:
                item["certificate"] = certificate_info(cert)
                item["certificate"]["count"] = len(certificates(cert))
            except ValueError:
                item["certificate"] = {
                    "subject": "Unreadable certificate",
                    "expires": 0,
                }
        item["has_secret"] = bool(secret.get(item["id"]))
        for which in ("client_certificate", "next_certificate"):
            pem = raw.get(which)
            item[which] = dict(certificate_info(pem), pem=pem) if pem else None
        ok, missing = ready(raw, secret)
        item["status"] = {
            "ready": ok,
            "missing": missing,
            "accounts": run(
                c, "SELECT COUNT(*) FROM users WHERE sso_provider=:p", p=item["id"]
            ).scalar_one(),
        }
        item["urls"] = urls(request, item["id"])
        items.append(item)
    organizations = []
    for oid, name in run(c, "SELECT id,name FROM organizations ORDER BY name"):
        sites = run(
            c, "SELECT name,tags FROM sites WHERE tenant=:t ORDER BY name", t=oid
        ).all()
        tags = sorted({t for _, labels in sites for t in (labels or "").split()})
        organizations.append(
            {"id": oid, "name": name, "sites": [s for s, _ in sites], "tags": tags}
        )
    local_admins = run(
        c,
        "SELECT COUNT(*) FROM users WHERE role='admin' AND sso_provider IS NULL AND digest<>:u",
        u=UNUSABLE_DIGEST,
    ).scalar_one()
    base = urls(request)
    warnings = []
    if not base["base"].startswith("https://"):
        warnings.append(
            "Single sign-on needs HTTPS. Set STRATUM_PUBLIC_URL to the Cloudflare Tunnel "
            "address (for example https://stratum.example.net)."
        )
    elif not security.public_url():
        warnings.append(
            "STRATUM_PUBLIC_URL is not set, so these addresses come from this request. "
            "Set it so they never change."
        )
    for item in items:
        mine = item.get("client_certificate")
        if item["enabled"] and item.get("credential") == "certificate" and mine:
            days = (mine["expires"] - now()) // 86400
            if days < 30:
                warnings.append(
                    f"{item['label']}'s sign-in certificate expires in {max(days, 0)} "
                    "days. Create the next one, upload it to Microsoft, then switch."
                )
        elif (
            item["enabled"] and item["protocol"] == "oidc" and item["vendor"] == "entra"
        ):
            warnings.append(
                f"{item['label']} signs in with a client secret. A certificate is "
                "safer: Stratum keeps its key and Microsoft never sends it back."
            )
    if not local_admins:
        warnings.append(
            "No platform administrator has a local password. Create one with "
            "python db.py <name> admin so you can still sign in if SSO is unavailable."
        )
    return {
        "connections": items,
        "local": config["local"],
        "urls": base,
        "https": base["base"].startswith("https://"),
        "organizations": organizations,
        "local_admins": local_admins,
        "warnings": warnings,
        "updated": meta["updated"],
        "actor": meta["actor"],
    }


# --------------------------------------------------------------------- flows


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def start_flow(c, provider: str, extra: dict) -> tuple[str, str]:
    """Return (state handle, browser binding). Both are random and stored hashed."""
    handle, browser = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    run(c, "DELETE FROM sso_flows WHERE expires<=:t", t=now())
    run(
        c,
        """INSERT INTO sso_flows(handle,provider,browser,secret,expires)
        VALUES(:h,:p,:b,:s,:e)""",
        h=_hash(handle),
        p=provider,
        b=_hash(browser),
        s=db.vault().encrypt(json.dumps(extra).encode()).decode(),
        e=now() + FLOW_SECONDS,
    )
    return handle, browser


def open_flow(c, provider: str, handle: str) -> dict:
    """The waiting flow for a callback, or a refusal."""
    row = (
        run(
            c,
            """SELECT secret,expires,result FROM sso_flows
            WHERE handle=:h AND provider=:p""",
            h=_hash(handle or ""),
            p=provider,
        )
        .mappings()
        .first()
    )
    if not row or row["expires"] <= now() or row["result"]:
        raise SignInError("This sign-in expired or was already used. Start again.")
    return json.loads(db.vault().decrypt(row["secret"].encode()))


def verified(c, provider, handle, identity: dict):
    if not run(
        c,
        """UPDATE sso_flows SET result=:r WHERE handle=:h AND provider=:p
        AND result IS NULL AND expires>:t""",
        r=json.dumps(identity),
        h=_hash(handle),
        p=provider,
        t=now(),
    ).rowcount:
        raise SignInError("This sign-in expired or was already used. Start again.")


def finish_flow(c, handle: str, browser: str) -> tuple[str, dict]:
    row = (
        run(
            c,
            "SELECT provider,browser,expires,result FROM sso_flows WHERE handle=:h",
            h=_hash(handle or ""),
        )
        .mappings()
        .first()
    )
    # Spent whatever happens next.
    run(c, "DELETE FROM sso_flows WHERE handle=:h", h=_hash(handle or ""))
    if (
        not row
        or not row["result"]
        or row["expires"] <= now()
        or not secrets.compare_digest(row["browser"], _hash(browser or ""))
    ):
        raise SignInError(
            "This sign-in did not start in this browser or has expired. Start again."
        )
    return row["provider"], json.loads(row["result"])


class SignInError(Exception):
    """A refusal shown to the person on the sign-in error page."""


class Denied(SignInError):
    """The identity was verified but gives no access here."""

    def __init__(self, message, username="", linked=False):
        super().__init__(message)
        self.username = username
        self.linked = linked


def denied(c, exc: Denied, ip: str):
    """Record a refused SSO sign-in. A linked account loses the access it had."""
    if exc.linked:
        _clear(c, exc.username)
        run(c, "DELETE FROM sessions WHERE owner=:n", n=exc.username)
        run(c, "DELETE FROM push_phones WHERE owner=:n", n=exc.username)
        # Passkeys work again once the provider lets the person in (signin.py).
        run(c, "UPDATE users SET sso_checked=NULL WHERE name=:n", n=exc.username)
    log(
        c,
        exc.username or "sso",
        "sso sign-in failed",
        ip,
        detail={"reason": str(exc)[:300]},
    )


# ------------------------------------------------- certificate credentials

CLIENT_CERT_DAYS = 365
ASSERTION_SECONDS = 300


def _make_certificate(cid: str) -> tuple[str, str]:
    """(private key PEM, certificate PEM): RSA 3072, self-signed, one year."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, f"Stratum sign-in {cid}")]
    )
    start = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + _days(CLIENT_CERT_DAYS))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
        .add_extension(
            x509.KeyUsage(True, False, False, False, False, False, False, False, False),
            True,
        )
        .sign(key, hashes.SHA256())
    )
    return (
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode(),
        cert.public_bytes(serialization.Encoding.PEM).decode(),
    )


def _days(n):
    from datetime import timedelta

    return timedelta(days=n)


def new_certificate(c, cid: str, actor: str) -> None:
    """Create the connection's sign-in certificate.

    With none in use it becomes the certificate at once. Otherwise it waits as
    the next one, so sign-in keeps working until the administrator has uploaded
    it to Microsoft and switches (activate_certificate)."""
    config, secret, _ = read(c)
    item = connection(config, cid)
    if not item or item["protocol"] != "oidc" or item["vendor"] != "entra":
        raise HTTPException(404, "No Microsoft 365 sign-in method with that id")
    key, cert = _make_certificate(cid)
    if item.get("client_certificate") and secret.get(key_name(cid)):
        item["next_certificate"] = cert
        secret[next_key_name(cid)] = key
        detail = "next certificate created"
    else:
        item["client_certificate"] = cert
        item["next_certificate"] = None
        secret[key_name(cid)] = key
        secret.pop(next_key_name(cid), None)
        detail = "certificate created"
    _store(c, config, secret, actor)
    log(c, actor, "update single sign-on", f"{item['label']} {detail}")


def activate_certificate(c, cid: str, actor: str) -> None:
    """Start using the next certificate. The old one can then be deleted in Entra."""
    config, secret, _ = read(c)
    item = connection(config, cid)
    if (
        not item
        or not item.get("next_certificate")
        or not secret.get(next_key_name(cid))
    ):
        raise HTTPException(409, "Create the next certificate first")
    item["client_certificate"] = item.pop("next_certificate")
    item["next_certificate"] = None
    secret[key_name(cid)] = secret.pop(next_key_name(cid))
    _store(c, config, secret, actor)
    log(c, actor, "update single sign-on", f"{item['label']} switched certificate")


def client_assertion(key_pem: str, cert_pem: str, client_id: str, audience: str) -> str:
    """A signed JWT that proves the app to Microsoft (RFC 7523, PS256, x5t#S256)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding

    key = serialization.load_pem_private_key(key_pem.encode(), None)
    der = x509.load_pem_x509_certificate(cert_pem.encode()).public_bytes(
        serialization.Encoding.DER
    )

    def part(value) -> str:
        raw = value if isinstance(value, bytes) else json.dumps(value).encode()
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    t = int(time.time())
    header = {
        "alg": "PS256",
        "typ": "JWT",
        "x5t#S256": part(hashlib.sha256(der).digest()),
    }
    claims = {
        "aud": audience,
        "iss": client_id,
        "sub": client_id,
        "jti": str(uuid.uuid4()),
        "nbf": t,
        "iat": t,
        "exp": t + ASSERTION_SECONDS,
    }
    signing = f"{part(header)}.{part(claims)}"
    signature = key.sign(
        signing.encode(),
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
        hashes.SHA256(),
    )
    return f"{signing}.{part(signature)}"


# ------------------------------------------------------------ OpenID Connect

_discovery: dict[str, tuple[float, dict]] = {}
_jwks: dict[str, tuple[float, dict]] = {}
_jwks_refreshed: dict[str, float] = {}
JWKS_REFRESH_SECONDS = 60  # an unknown key id refetches the keys at most this often
MIN_RSA_BITS = 2048


def _client():
    return httpx.Client(timeout=10, transport=transport, follow_redirects=False)


def discovery_url(item: dict) -> str:
    if item["vendor"] == "entra":
        return f"https://login.microsoftonline.com/{item['tenant_id']}/v2.0/.well-known/openid-configuration"
    return item["issuer"].rstrip("/") + "/.well-known/openid-configuration"


def discovery(item: dict) -> dict:
    url = discovery_url(item)
    cached = _discovery.get(url)
    if cached and cached[0] > time.monotonic():
        return cached[1]
    who = item["label"]
    with _client() as client:
        response = client.get(url)
    if response.status_code != 200:
        if item["vendor"] == "entra":
            raise SignInError(
                f"Microsoft did not recognize tenant {item['tenant_id']} "
                f"(HTTP {response.status_code})."
            )
        raise SignInError(
            f"{who} has no OpenID configuration at {url} (HTTP {response.status_code})."
        )
    doc = response.json()
    for key in ("authorization_endpoint", "token_endpoint", "jwks_uri", "issuer"):
        if not isinstance(doc.get(key), str) or not doc[key].startswith("https://"):
            raise SignInError(f"{who}'s OpenID configuration is incomplete.")
    if item["vendor"] != "entra" and doc["issuer"].rstrip("/") != item["issuer"]:
        raise SignInError(
            f"{who}'s OpenID configuration names issuer {doc['issuer'][:200]}. "
            "Enter that address as the issuer."
        )
    _discovery[url] = (time.monotonic() + 3600, doc)
    return doc


def _jwk_keys(uri: str, refresh=False) -> dict:
    cached = _jwks.get(uri)
    if cached and cached[0] > time.monotonic() and not refresh:
        return cached[1]
    if (
        refresh
        and cached
        and time.monotonic() - _jwks_refreshed.get(uri, 0) < JWKS_REFRESH_SECONDS
    ):
        # Forged tokens with made-up key ids must not make Stratum hammer the
        # identity provider: Microsoft announces new keys well before use.
        return cached[1]
    _jwks_refreshed[uri] = time.monotonic()
    from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers

    def number(value):
        return int.from_bytes(_b64(value))

    with _client() as client:
        data = client.get(uri).json()
    keys = {}
    for item in data.get("keys", []):
        if (
            item.get("kty") == "RSA"
            and item.get("kid")
            and item.get("use", "sig") == "sig"
        ):
            key = RSAPublicNumbers(number(item["e"]), number(item["n"])).public_key()
            if key.key_size >= MIN_RSA_BITS:
                keys[item["kid"]] = key
    _jwks[uri] = (time.monotonic() + 3600, keys)
    return keys


def _b64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def verify_id_token(
    token: str, jwks_uri: str, issuer: str, audience: str, nonce: str, who="Microsoft"
):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    if not token or token.count(".") != 2 or len(token) > 32768:
        raise SignInError(f"{who} returned no usable ID token.")
    head, body, signature = token.split(".")
    try:
        header = json.loads(_b64(head))
        claims = json.loads(_b64(body))
        if header.get("typ", "JWT") != "JWT" or "crit" in header:
            raise SignInError(f"{who} returned an ID token of an unexpected type.")
        if header.get("alg") != "RS256":
            raise SignInError(
                f"{who} signed the ID token with an unexpected algorithm. "
                "Choose RS256 for the application."
            )
        keys = _jwk_keys(jwks_uri)
        key = keys.get(header.get("kid")) or _jwk_keys(jwks_uri, refresh=True).get(
            header.get("kid")
        )
        if key is None:
            raise SignInError(f"{who} signed the ID token with an unknown key.")
        key.verify(
            _b64(signature),
            f"{head}.{body}".encode(),
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
    except (ValueError, InvalidSignature, TypeError, KeyError):
        raise SignInError("The ID token signature did not verify.") from None
    t = time.time()
    audiences = claims.get("aud")
    audiences = [audiences] if isinstance(audiences, str) else audiences or []
    if audience not in audiences or claims.get("iss") != issuer:
        raise SignInError("The ID token was issued for another application or tenant.")
    if len(audiences) > 1 and claims.get("azp") != audience:
        # OpenID Connect Core 3.1.3.7: with several audiences the authorized
        # party must be this application.
        raise SignInError("The ID token was issued for another application.")
    if not isinstance(claims.get("iat"), int | float) or claims["iat"] > t + SKEW:
        raise SignInError(
            "The ID token has no valid issue time. Check the server clock."
        )
    if not isinstance(claims.get("exp"), int | float) or claims["exp"] < t - SKEW:
        raise SignInError("The ID token has expired. Check the server clock.")
    if isinstance(claims.get("nbf"), int | float) and claims["nbf"] > t + SKEW:
        raise SignInError("The ID token is not valid yet. Check the server clock.")
    if not nonce or not secrets.compare_digest(str(claims.get("nonce", "")), nonce):
        raise SignInError("The ID token does not belong to this sign-in.")
    return claims


def _scopes(item: dict) -> str:
    if item["vendor"] == "entra":
        return "openid profile email User.Read"
    return item["scopes"]


def oidc_start(c, request, item: dict) -> tuple[str, str]:
    doc = discovery(item)
    verifier = secrets.token_urlsafe(48)
    nonce = secrets.token_urlsafe(24)
    handle, browser = start_flow(c, item["id"], {"verifier": verifier, "nonce": nonce})
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        .decode()
        .rstrip("=")
    )
    query = {
        "client_id": item["client_id"],
        "response_type": "code",
        "redirect_uri": urls(request, item["id"])["redirect"],
        "scope": _scopes(item),
        "state": handle,
        "nonce": nonce,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "prompt": "select_account",
    }
    if item["vendor"] == "entra":
        query["response_mode"] = "query"
    else:
        query.pop("prompt")  # not every provider accepts select_account
    return doc["authorization_endpoint"] + "?" + urlencode(query), browser


def _graph_groups(access_token: str) -> list[str]:
    """Group IDs when the token had too many groups to list (overage)."""
    with _client() as client:
        response = client.post(
            "https://graph.microsoft.com/v1.0/me/getMemberObjects",
            headers={"Authorization": "Bearer " + access_token},
            json={"securityEnabledOnly": False},
        )
    if response.status_code != 200:
        raise SignInError(
            "You belong to too many groups for the token and Stratum could not read them "
            "from Microsoft Graph. In the app registration, set the groups claim to "
            "'Groups assigned to the application', or map app roles instead."
        )
    return [str(v) for v in response.json().get("value", [])][:2000]


def _listed(value) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(v) for v in value if isinstance(v, str | int)]
    return []


def oidc_callback(c, request, cid: str, params: dict) -> str:
    """Verify the code exchange and record the identity. Returns the flow handle."""
    handle = params.get("state", "")
    flow = open_flow(c, cid, handle)
    config, secret, _ = read(c)
    item = connection(config, cid)
    if not item or item["protocol"] != "oidc" or not item["enabled"]:
        raise SignInError("This sign-in option is turned off.")
    who = item["label"]
    if params.get("error"):
        description = str(params.get("error_description", ""))[:300].split("\r")[0]
        raise SignInError(
            f"{who} refused the sign-in: {description or params['error']}"
        )
    entra = item["vendor"] == "entra"
    doc = discovery(item)
    form = {
        "grant_type": "authorization_code",
        "code": params.get("code", ""),
        "redirect_uri": urls(request, cid)["redirect"],
        "code_verifier": flow["verifier"],
    }
    auth = None
    if entra and item.get("credential") == "certificate":
        form |= {
            "client_id": item["client_id"],
            "client_assertion_type": (
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
            ),
            "client_assertion": client_assertion(
                secret.get(key_name(cid), ""),
                item["client_certificate"],
                item["client_id"],
                doc["token_endpoint"],
            ),
            "scope": _scopes(item),
        }
    elif entra:
        form |= {
            "client_id": item["client_id"],
            "client_secret": secret.get(cid, ""),
            "scope": _scopes(item),
        }
    else:
        # client_secret_basic, the OpenID Connect default.
        auth = httpx.BasicAuth(item["client_id"], secret.get(cid, ""))
    with _client() as client:
        response = client.post(doc["token_endpoint"], data=form, auth=auth)
    if response.status_code != 200:
        try:
            reason = response.json().get("error_description", "")
        except ValueError:
            reason = ""
        # Microsoft error descriptions start with an AADSTS code that says what to fix.
        raise SignInError(
            f"{who} did not accept the sign-in code. "
            + (
                str(reason).split("\r")[0][:300]
                if reason
                else f"HTTP {response.status_code}."
            )
        )
    tokens = response.json()
    claims = verify_id_token(
        tokens.get("id_token", ""),
        doc["jwks_uri"],
        doc["issuer"],
        item["client_id"],
        flow["nonce"],
        who,
    )
    if entra:
        # The issuer names the tenant (it was checked against the tenant's own
        # discovery document), and tid must agree, also when the tenant was
        # entered as a domain name.
        tid = str(claims.get("tid", "")).lower()
        expected = (
            item["tenant_id"]
            if GUID.match(item["tenant_id"])
            else str(doc["issuer"]).rstrip("/").split("/")[-2].lower()
        )
        if not GUID.match(tid) or tid != expected:
            raise SignInError("This account belongs to another Microsoft tenant.")
        groups = _listed(claims.get("groups"))
        overage = "groups" in (claims.get("_claim_names") or {}) or claims.get(
            "hasgroups"
        )
        if overage and tokens.get("access_token"):
            groups = _graph_groups(tokens["access_token"])
        groups += _listed(claims.get("roles"))
        subject = f"{claims.get('tid', '')}/{claims.get('oid') or claims.get('sub')}"
    else:
        groups = _listed(claims.get(item["groups_claim"]))
        subject = f"{claims.get('iss', '')}/{claims.get('sub')}"
    name = (
        claims.get(item["username_claim"])
        or claims.get("preferred_username")
        or claims.get("email")
        or ""
    )
    verified(
        c,
        cid,
        handle,
        {
            "subject": subject,
            "username": str(name),
            "display": str(claims.get("name", ""))[:120],
            "groups": groups[:2000],
        },
    )
    return handle


# ------------------------------------------------------------------ SAML 2.0


def _saml_time(value) -> float | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value).timestamp()
    except ValueError:
        return None


def saml_instant(at=None) -> str:
    return datetime.fromtimestamp(at or time.time(), UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def saml_start(c, request, item: dict) -> tuple[str, str]:
    places = urls(request, item["id"])
    request_id = "_" + uuid.uuid4().hex
    handle, browser = start_flow(c, item["id"], {"request_id": request_id})
    xml = (
        f'<samlp:AuthnRequest xmlns:samlp="{SAMLP}" xmlns:saml="{SAML}" '
        f'ID="{request_id}" Version="2.0" IssueInstant="{saml_instant()}" '
        f'Destination="{html.escape(item["sso_url"], quote=True)}" '
        f'AssertionConsumerServiceURL="{html.escape(places["acs"], quote=True)}" '
        'ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">'
        f"<saml:Issuer>{html.escape(places['entity_id'])}</saml:Issuer>"
        "</samlp:AuthnRequest>"
    )
    deflated = zlib.compress(xml.encode())[2:-4]  # raw DEFLATE
    query = urlencode(
        {"SAMLRequest": base64.b64encode(deflated).decode(), "RelayState": handle}
    )
    joiner = "&" if "?" in item["sso_url"] else "?"
    return item["sso_url"] + joiner + query, browser


def start(c, request, cid: str) -> tuple[str, str]:
    config, _, _ = read(c)
    item = connection(config, cid)
    if not item:
        raise SignInError("This sign-in option is turned off.")
    if item["protocol"] == "saml":
        return saml_start(c, request, item)
    return oidc_start(c, request, item)


# Real responses stay far below these. Checking a signature means writing its XML out in
# a fixed form first, before anything shows who sent it, and that work grows with the
# namespaces in scope times the elements. A crafted response of 150 KB took minutes.
MAX_NAMESPACES = 64  # different ones in the whole response
MAX_NAMESPACE_TEXT = 1024
MAX_SIGNATURES = 4
MAX_SIGNED_INFO = 100  # elements in one SignedInfo


def _check_shape(document: bytes, who: str):
    """Refuse a response that is only built to be slow to check."""
    from lxml import etree

    seen = set()
    events = etree.iterparse(
        io.BytesIO(document),
        events=("start-ns", "end"),
        resolve_entities=False,
        no_network=True,
        load_dtd=False,
        huge_tree=False,
    )
    signatures = 0
    for event, found in events:
        if event == "start-ns":
            seen.add(found)
            fits = (
                len(seen) <= MAX_NAMESPACES
                and sum(map(len, found)) <= MAX_NAMESPACE_TEXT
            )
        elif found.tag == f"{{{DS}}}Signature":
            signatures += 1
            fits = signatures <= MAX_SIGNATURES
        elif found.tag == f"{{{DS}}}SignedInfo":
            fits = sum(1 for _ in found.iter()) <= MAX_SIGNED_INFO
        else:
            continue
        if not fits:
            raise SignInError(f"{who}'s SAML response could not be read.")


def _verify_signature(document: bytes, certificate: str, who: str):
    """Return the elements the IdP signed (Response or Assertion), verified
    against any of the saved certificates."""
    from lxml import etree
    from signxml import InvalidInput, InvalidSignature, SignatureMethod, XMLVerifier
    from signxml.verifier import SignatureConfiguration

    config = SignatureConfiguration(
        signature_methods=frozenset(
            {
                SignatureMethod.RSA_SHA256,
                SignatureMethod.RSA_SHA384,
                SignatureMethod.RSA_SHA512,
                SignatureMethod.ECDSA_SHA256,
                SignatureMethod.ECDSA_SHA384,
                SignatureMethod.ECDSA_SHA512,
            }
        ),
        # A response and its assertion may both carry a signature (Duo's default).
        expect_references=True,
    )
    for cert in certificates(certificate) or [certificate]:
        try:
            results = XMLVerifier().verify(
                document, x509_cert=cert, expect_config=config, parser=_parser()
            )
        except (InvalidSignature, InvalidInput, ValueError, etree.LxmlError):
            continue
        results = results if isinstance(results, list) else [results]
        return [r.signed_xml for r in results if r.signed_xml is not None]
    raise SignatureMismatch(
        f"{who}'s SAML signature did not verify. Check that the certificate on "
        f"Settings → Authentication matches the one {who} shows."
    )


def _text(element) -> str:
    # itertext joins every text node, so a comment cannot truncate a value.
    return "".join(element.itertext()).strip() if element is not None else ""


def read_saml_response(
    encoded: str, item: dict, expected_request_id: str, places: dict
):
    """Verify a base64 SAMLResponse and return (subject, attributes)."""
    from lxml import etree

    who = item["label"]
    if not encoded or len(encoded) > 400_000:
        raise SignInError(f"{who} sent no SAML response.")
    try:
        document = base64.b64decode(encoded, validate=False)
        outer = etree.fromstring(document, _parser())
    except (ValueError, etree.XMLSyntaxError):
        raise SignInError(f"{who}'s SAML response could not be read.") from None
    if outer.tag != f"{{{SAMLP}}}Response":
        raise SignInError(f"{who}'s SAML response could not be read.")
    if outer.find(f"{{{SAML}}}EncryptedAssertion") is not None:
        raise SignInError(
            f"Turn off assertion (token) encryption in the {who} application. Stratum "
            "accepts signed assertions over HTTPS."
        )
    status = outer.find(f"{{{SAMLP}}}Status/{{{SAMLP}}}StatusCode")
    if (
        status is None
        or status.get("Value") != "urn:oasis:names:tc:SAML:2.0:status:Success"
    ):
        message = _text(outer.find(f"{{{SAMLP}}}Status/{{{SAMLP}}}StatusMessage"))
        raise SignInError(
            f"{who} did not complete the sign-in."
            + (f" {message[:300]}" if message else "")
        )
    _check_shape(document, who)
    signed = _verify_signature(document, item["certificate"], who)
    # Read only from what the signature covers, never from the outer document.
    assertions = []
    for element in signed:
        if element.tag == f"{{{SAML}}}Assertion":
            assertions.append(element)
        elif element.tag == f"{{{SAMLP}}}Response":
            assertions += element.findall(f"{{{SAML}}}Assertion")
            if element.get("Destination") not in (None, places["acs"]):
                raise SignInError(f"{who} sent the response to another address.")
            if element.get("InResponseTo") not in (None, expected_request_id):
                raise SignInError(f"{who}'s response belongs to another sign-in.")
    unique = {id(a): a for a in assertions}
    if len(unique) != 1:
        raise SignInError(f"{who}'s response must carry exactly one signed assertion.")
    assertion = next(iter(unique.values()))
    t = time.time()
    issuer = _text(assertion.find(f"{{{SAML}}}Issuer"))
    if issuer != item["idp_entity_id"]:
        raise SignInError("The assertion came from another identity provider.")
    subject = assertion.find(f"{{{SAML}}}Subject")
    name_id = _text(subject.find(f"{{{SAML}}}NameID")) if subject is not None else ""
    bearer = None
    if subject is not None:
        for confirmation in subject.findall(f"{{{SAML}}}SubjectConfirmation"):
            if confirmation.get("Method") == "urn:oasis:names:tc:SAML:2.0:cm:bearer":
                bearer = confirmation.find(f"{{{SAML}}}SubjectConfirmationData")
    if bearer is None:
        raise SignInError("The assertion has no bearer confirmation.")
    if bearer.get("Recipient") != places["acs"]:
        raise SignInError(
            f"The assertion was issued for another address. Set {who}'s reply (ACS) "
            "URL to " + places["acs"]
        )
    if bearer.get("InResponseTo") != expected_request_id:
        raise SignInError("The assertion belongs to another sign-in. Start again.")
    until = _saml_time(bearer.get("NotOnOrAfter"))
    if until is None or until < t - SKEW:
        raise SignInError("The assertion has expired. Check the server clock.")
    conditions = assertion.find(f"{{{SAML}}}Conditions")
    if conditions is not None:
        before = _saml_time(conditions.get("NotBefore"))
        after = _saml_time(conditions.get("NotOnOrAfter"))
        if (before and before > t + SKEW) or (after and after < t - SKEW):
            raise SignInError("The assertion is outside its validity window.")
        audiences = [_text(a) for a in conditions.findall(f".//{{{SAML}}}Audience")]
        if audiences and places["entity_id"] not in audiences:
            raise SignInError(
                f"The assertion is for another application. Set {who}'s Identifier "
                "(Entity ID) to " + places["entity_id"]
            )
    attributes: dict[str, list[str]] = {}
    for attribute in assertion.findall(f".//{{{SAML}}}Attribute"):
        values = [_text(v) for v in attribute.findall(f"{{{SAML}}}AttributeValue")]
        for key in (attribute.get("Name"), attribute.get("FriendlyName")):
            if key:
                attributes.setdefault(key, []).extend(v for v in values if v)
    if not name_id:
        raise SignInError("The assertion has no NameID.")
    return name_id, attributes


class SignatureMismatch(SignInError):
    """The response did not verify with the saved certificate."""


# A response that does not verify costs its sender nothing, so the metadata is not read
# again for each one: connection -> when it last was.
REFRESH_SECONDS = 60
_refreshed: dict[str, float] = {}


def _refresh_due(cid: str) -> bool:
    t = time.monotonic()
    if t - _refreshed.get(cid, -REFRESH_SECONDS) < REFRESH_SECONDS:
        return False
    _refreshed[cid] = t
    return True


def saml_callback(c, request, cid: str, form: dict) -> str:
    handle = form.get("RelayState", "")
    flow = open_flow(c, cid, handle)
    config, _, _ = read(c)
    item = connection(config, cid)
    if not item or item["protocol"] != "saml" or not item["enabled"]:
        raise SignInError("This sign-in option is turned off.")
    places = urls(request, cid)
    try:
        name_id, attributes = read_saml_response(
            form.get("SAMLResponse", ""), item, flow["request_id"], places
        )
    except SignatureMismatch:
        # The identity provider may have rolled its certificate: read the
        # metadata URL once and try again with what it publishes now.
        if not _refresh_due(cid):
            raise
        try:
            changed = refresh_metadata(c, cid, "sso")[0]
        except HTTPException:
            changed = False
        if not changed:
            raise
        item = connection(read(c)[0], cid) or item
        name_id, attributes = read_saml_response(
            form.get("SAMLResponse", ""), item, flow["request_id"], places
        )
    wanted = item["username_attribute"].strip()
    username = (attributes.get(wanted) or [""])[0] if wanted else name_id
    groups: list[str] = []
    for key in (g.strip() for g in item["groups_attribute"].split(",")):
        groups += attributes.get(key, [])
    if not groups and MS_GROUPS_LINK in attributes:
        raise SignInError(
            "You belong to too many groups for Microsoft to list them in the sign-in. "
            "In the enterprise application, edit the group claim and choose 'Groups "
            "assigned to the application', then assign your groups to it."
        )
    display = next(
        (attributes[k][0] for k in DISPLAY_ATTRIBUTES if attributes.get(k)), ""
    )
    verified(
        c,
        cid,
        handle,
        {
            "subject": name_id,
            "username": username,
            "display": display[:120],
            "groups": groups[:2000],
        },
    )
    return handle


def sp_metadata(request, cid: str) -> str:
    places = urls(request, cid)
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<md:EntityDescriptor xmlns:md="{MD}" entityID="{html.escape(places["entity_id"], quote=True)}">'
        '<md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" '
        f'protocolSupportEnumeration="{SAMLP}">'
        "<md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>"
        '<md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" '
        f'Location="{html.escape(places["acs"], quote=True)}" index="0" isDefault="true"/>'
        "</md:SPSSODescriptor></md:EntityDescriptor>"
    )


def check(c, cid: str, actor: str) -> dict:
    """What can be checked without a person signing in."""
    config, secret, _ = read(c)
    item = connection(config, cid)
    if not item:
        raise HTTPException(404, "No such sign-in method")
    ok, missing = ready(item, secret)
    if not ok:
        return {"ok": False, "detail": missing}
    finish = f"Use Sign in with {item['label']} in a private window to finish the test."
    if item["protocol"] == "saml":
        note = ""
        if item["metadata_url"]:
            try:
                note = refresh_metadata(c, cid, actor)[1] + " "
            except HTTPException as exc:
                return {"ok": False, "detail": str(exc.detail)}
            item = connection(read(c)[0], cid) or item
        info = certificate_info(item["certificate"])
        days = (info["expires"] - now()) // 86400
        if days < 0:
            return {
                "ok": False,
                "detail": f"{item['label']}'s certificate has expired. Add the new one.",
            }
        return {
            "ok": True,
            "detail": f"{note}Certificate valid for {days} more days. {finish}",
        }
    try:
        discovery(item)
    except SignInError as exc:
        return {"ok": False, "detail": str(exc)}
    except (httpx.HTTPError, ValueError):
        return {"ok": False, "detail": f"Stratum could not reach {item['label']}."}
    who = (
        "Microsoft recognized the tenant."
        if item["vendor"] == "entra"
        else (f"{item['label']} published its OpenID configuration.")
    )
    return {"ok": True, "detail": f"{who} {finish}"}


# ------------------------------------------------------------------- access


def grants_for(mappings: list[dict], groups: list[str]) -> tuple[bool, dict]:
    """(platform administrator, {tenant: (organization access, sites, tags)})."""
    wanted = {g.strip().lower() for g in groups if g}
    platform = False
    out: dict[str, list] = {}
    for m in mappings:
        if m["group"].strip().lower() not in wanted:
            continue
        if m["level"] == "platform":
            platform = True
            continue
        entry = out.setdefault(m["tenant"], [None, {}, {}])
        privilege = m["privilege"]
        if m["level"] == "organization":
            if RANK[privilege] > RANK.get(entry[0], 0):
                entry[0] = privilege
        else:
            bucket = entry[1] if m["level"] == "site" else entry[2]
            if RANK[privilege] > RANK.get(bucket.get(m["target"]), 0):
                bucket[m["target"]] = privilege
    return platform, {t: tuple(v) for t, v in out.items()}


def account_name(raw: str) -> str:
    name = USERNAME.sub("", (raw or "").strip().lower())[:100]
    if not name:
        raise SignInError("Your identity provider sent no usable username.")
    return name


def provision(c, provider: str, identity: dict, ip: str) -> str:
    """Create or update the SSO account and its access. Returns the username."""
    config, _, _ = read(c)
    settings = connection(config, provider)
    if not settings or not settings["enabled"]:
        raise SignInError("This sign-in option is turned off.")
    label = settings["label"]
    subject = str(identity.get("subject", ""))[:400]
    username = run(
        c,
        "SELECT name FROM users WHERE sso_provider=:p AND sso_subject=:s",
        p=provider,
        s=subject,
    ).scalar()
    if username is None:
        username = account_name(identity.get("username", ""))
        existing = (
            run(
                c,
                "SELECT sso_provider,sso_subject FROM users WHERE name=:n",
                n=username,
            )
            .mappings()
            .first()
        )
        if existing:
            # Never take over a local account or another provider's account by name.
            raise Denied(
                f"A Stratum account named {username} already exists and is not linked to "
                f"{label}. Ask a platform administrator to rename or remove it."
            )
    platform, tenants = grants_for(settings["mappings"], identity.get("groups", []))
    usable = {
        t: v
        for t, v in tenants.items()
        if run(c, "SELECT 1 FROM organizations WHERE id=:t", t=t).first()
    }
    account = (
        run(
            c,
            "SELECT role,admin_source,disabled FROM users WHERE name=:n",
            n=username,
        )
        .mappings()
        .first()
    )
    if account and account["disabled"]:
        raise Denied("This Stratum account is disabled.", username=username)
    # Access an administrator assigned by hand is never rewritten by group sync:
    # organizations with a direct membership keep it, and a Global administrator
    # granted directly stays one.
    direct = {
        r[0]
        for r in run(
            c,
            "SELECT tenant FROM memberships WHERE username=:n AND source='direct'",
            n=username,
        )
    }
    kept_admin = bool(account and account["admin_source"] == "direct")
    usable = {t: v for t, v in usable.items() if t not in direct}
    if not platform and not usable and not direct and not kept_admin:
        # Access is whatever the groups give now, so none means none.
        raise Denied(
            f"You signed in with {label}, but none of your groups give access to Stratum. "
            "Ask a platform administrator to map one of your groups.",
            username=username,
            linked=run(
                c,
                "SELECT 1 FROM users WHERE name=:n AND sso_provider=:p",
                n=username,
                p=provider,
            ).first()
            is not None,
        )
    held = access_facts(c, username) if account else None
    role = "admin" if platform or kept_admin else "viewer"
    source = "direct" if kept_admin else "sso" if platform else None
    if account:
        run(
            c,
            "UPDATE users SET role=:r,admin_source=:s WHERE name=:n",
            r=role,
            s=source,
            n=username,
        )
    else:
        run(
            c,
            """INSERT INTO users(name,digest,role,sso_provider,sso_subject,admin_source)
            VALUES(:n,:d,:r,:p,:s,:a)""",
            n=username,
            d=UNUSABLE_DIGEST,
            r=role,
            p=provider,
            s=subject,
            a=source,
        )
    _clear(c, username)
    for tenant, (org_access, sites, tags) in usable.items():
        if org_access:
            sites, tags = {}, {}
        else:
            sites = {
                s: p
                for s, p in sites.items()
                if run(
                    c, "SELECT 1 FROM sites WHERE tenant=:t AND name=:s", t=tenant, s=s
                ).first()
            }
            if not sites and not tags:
                continue
        full = (
            org_access == "full" or "full" in sites.values() or "full" in tags.values()
        )
        run(
            c,
            """INSERT INTO memberships(username,tenant,site,role,access,source)
            VALUES(:n,:t,NULL,:r,:a,'sso')""",
            n=username,
            t=tenant,
            r="admin" if full else "viewer",
            a=org_access or "none",
        )
        for site, privilege in sites.items():
            run(
                c,
                "INSERT INTO site_access VALUES(:n,:t,:s,:p)",
                n=username,
                t=tenant,
                s=site,
                p=privilege,
            )
        for tag, privilege in tags.items():
            run(
                c,
                "INSERT INTO tag_access VALUES(:n,:t,:g,:p)",
                n=username,
                t=tenant,
                g=tag,
                p=privilege,
            )
    moved = differs(held, access_facts(c, username))
    if not account:
        log(c, "sso", f"create {label} account", username, detail=moved)
    elif moved:
        # The identity provider's groups gave this person different access.
        log(c, "sso", f"{label} group sync", username, detail=moved)
    return username


def _clear(c, username, *, everything=False):
    """Remove access that group sync gave. Directly assigned organizations stay
    unless everything is asked for."""
    tenants = [
        r[0]
        for r in run(
            c,
            "SELECT tenant FROM memberships WHERE username=:n"
            + ("" if everything else " AND source<>'direct'"),
            n=username,
        )
    ]
    for tenant in tenants:
        for table in ("site_access", "tag_access", "memberships"):
            run(
                c,
                f"DELETE FROM {table} WHERE username=:n AND tenant=:t",
                n=username,
                t=tenant,
            )


# --------------------------------------------------------------------- pages


def page(title: str, message: str, *, next_url: str = "", home: str = "/") -> str:
    """The small page between the identity provider and the console."""
    action = (
        f'<p><a id="sso-continue" class="sso-link" href="{html.escape(next_url, quote=True)}">Continue</a></p>'
        f'<script src="{html.escape(home.rstrip("/") + "/sso.js", quote=True)}"></script>'
        if next_url
        else f'<p><a class="sso-link" href="{html.escape(home, quote=True)}">Back to sign in</a></p>'
    )
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(title)} · Stratum</title>
<style>body{{font:15px/1.5 system-ui,sans-serif;background:#0f1115;color:#e8e8ea;display:grid;place-items:center;min-height:100vh;margin:0}}
main{{max-width:440px;padding:32px}}h1{{font-size:22px;margin:0 0 8px}}.sso-link{{color:#ff8a3d}}</style>
</head><body><main><h1>{html.escape(title)}</h1><p>{html.escape(message)}</p>{action}</main></body></html>"""
