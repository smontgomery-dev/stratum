"""Single sign-on: Duo as a SAML 2.0 identity provider and Microsoft Entra ID
(Azure AD) through OpenID Connect.

How a sign-in runs
------------------
1. The sign-in page links to /auth/sso/<provider>/start. Stratum records a
   short-lived flow (sso_flows) and sets a SameSite=Strict cookie that binds
   the flow to this browser, then redirects to the identity provider.
2. The identity provider returns to the callback (Entra: GET with a code;
   Duo: POST of a signed SAML response). That request comes from another site,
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
import json
import re
import secrets
import time
import uuid
import zlib
from datetime import UTC, datetime
from typing import Literal
from urllib.parse import urlencode, urlsplit

import httpx
from fastapi import HTTPException
from pydantic import BaseModel, Field, SecretStr, field_validator

import db
import security
from db import now, run
from tenancy import RANK, log

PROVIDERS = {"duo": "saml", "entra": "oidc"}
FLOW_SECONDS = 600
SKEW = 180
COOKIE = "stratum_sso"
UNUSABLE_DIGEST = "sso!"  # never equals a computed scrypt digest
USERNAME = re.compile(r"[^\w.@-]")
GUID = re.compile(r"^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$")
# Tests replace this with httpx.MockTransport.
transport: httpx.BaseTransport | None = None


# ------------------------------------------------------------------ settings


class Mapping(BaseModel):
    """One identity provider group (or Entra app role) and the access it gives."""

    group: str = Field(min_length=1, max_length=256)
    level: Literal["platform", "organization", "site", "tag"]
    tenant: str = Field(default="", max_length=64)
    target: str = Field(default="", max_length=80)
    privilege: Literal["full", "read", "monitor"] = "read"

    @field_validator("group", "target")
    @classmethod
    def strip(cls, value):
        return value.strip()


class Duo(BaseModel):
    enabled: bool = False
    label: str = Field(default="Duo", min_length=1, max_length=40)
    idp_entity_id: str = Field(default="", max_length=512)
    sso_url: str = Field(default="", max_length=1024)
    certificate: str | None = Field(default=None, max_length=20000)
    metadata_xml: str | None = Field(default=None, max_length=200000)
    username_attribute: str = Field(default="", max_length=256)
    groups_attribute: str = Field(default="groups", max_length=256)
    mappings: list[Mapping] = Field(default_factory=list, max_length=200)


class Entra(BaseModel):
    enabled: bool = False
    label: str = Field(default="Microsoft", min_length=1, max_length=40)
    tenant_id: str = Field(default="", max_length=255)
    client_id: str = Field(default="", max_length=64)
    client_secret: SecretStr | None = Field(default=None, max_length=2048)
    username_claim: Literal["preferred_username", "email", "upn"] = "preferred_username"
    mappings: list[Mapping] = Field(default_factory=list, max_length=200)


class Settings(BaseModel):
    duo: Duo = Field(default_factory=Duo)
    entra: Entra = Field(default_factory=Entra)
    # Who may still sign in with a Stratum password while SSO is on.
    local: Literal["everyone", "admins"] = "everyone"


def _blank() -> tuple[dict, dict]:
    config = Settings().model_dump(mode="json")
    config["duo"].pop("metadata_xml")
    config["entra"].pop("client_secret")
    return config, {}


def read(c) -> tuple[dict, dict, dict]:
    """(config, secrets, meta) with defaults filled in."""
    row = (
        run(c, "SELECT config,secret,updated,actor FROM sso_settings WHERE name='sso'")
        .mappings()
        .first()
    )
    config, secret = _blank()
    meta = {"updated": None, "actor": ""}
    if row:
        stored = json.loads(row["config"])
        for key in ("duo", "entra"):
            config[key].update(stored.get(key, {}))
        config["local"] = stored.get("local", "everyone")
        if row["secret"]:
            secret = json.loads(db.vault().decrypt(row["secret"].encode()))
        meta = {"updated": row["updated"], "actor": row["actor"]}
    return config, secret, meta


def enabled(c) -> list[dict]:
    config, secret, _ = read(c)
    out = []
    for provider in PROVIDERS:
        item = config[provider]
        if item["enabled"] and ready(provider, item, secret)[0]:
            out.append({"id": provider, "label": item["label"]})
    return out


def local_policy(c) -> str:
    """everyone, or admins when SSO is on and only platform admins keep passwords."""
    config, _, _ = read(c)
    if config["local"] == "admins" and enabled(c):
        return "admins"
    return "everyone"


def ready(provider, item, secret) -> tuple[bool, str]:
    """Whether a provider has everything it needs, and what is missing."""
    if provider == "duo":
        if not item["idp_entity_id"] or not item["sso_url"]:
            return False, "Enter Duo's Entity ID and Single Sign-On URL."
        if not item.get("certificate"):
            return False, "Paste Duo's signing certificate."
        return True, ""
    if not item["tenant_id"] or not item["client_id"]:
        return False, "Enter the directory (tenant) ID and application (client) ID."
    if not secret.get("entra_client_secret"):
        return False, "Enter a client secret."
    return True, ""


def _https(url, what):
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise HTTPException(422, f"{what} must be an https:// address")
    return url


def certificate_info(pem: str) -> dict:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes

    cert = x509.load_pem_x509_certificate(pem.encode())
    expires = cert.not_valid_after_utc
    return {
        "subject": cert.subject.rfc4514_string()[:200],
        "expires": int(expires.timestamp()),
        "sha256": cert.fingerprint(hashes.SHA256()).hex(":").upper(),
    }


def normalize_certificate(text: str) -> str:
    """Accept PEM, or the bare base64 body Duo shows, and return PEM."""
    body = re.sub(r"-----(BEGIN|END) CERTIFICATE-----|\s", "", text or "")
    if not body or not re.fullmatch(r"[A-Za-z0-9+/=]+", body):
        raise HTTPException(422, "The certificate is not valid PEM")
    lines = "\n".join(body[i : i + 64] for i in range(0, len(body), 64))
    pem = f"-----BEGIN CERTIFICATE-----\n{lines}\n-----END CERTIFICATE-----\n"
    try:
        certificate_info(pem)
    except ValueError:
        raise HTTPException(422, "The certificate is not valid PEM") from None
    return pem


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
    """Entity ID, redirect SSO URL and signing certificate from IdP metadata."""
    from lxml import etree

    try:
        root = etree.fromstring(xml.strip().encode(), _parser())
    except etree.XMLSyntaxError:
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
    cert = None
    for key in idp.findall(f"{{{MD}}}KeyDescriptor"):
        if key.get("use") in (None, "signing"):
            found = key.find(f".//{{{DS}}}X509Certificate")
            if found is not None and found.text:
                cert = found.text
                break
    if not sso or not cert:
        raise HTTPException(
            422,
            "The metadata needs an HTTP-Redirect sign-on URL and a signing certificate",
        )
    return {
        "idp_entity_id": root.get("entityID", ""),
        "sso_url": sso[0],
        "certificate": normalize_certificate(cert),
    }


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


def save(c, user, data: Settings, request) -> dict:
    from tenancy import require_admin

    require_admin(user, platform=True)
    config, secret, _ = read(c)
    before = {p: config[p]["enabled"] for p in PROVIDERS}
    duo = data.duo
    if duo.metadata_xml and duo.metadata_xml.strip():
        found = read_metadata(duo.metadata_xml)
        duo.idp_entity_id, duo.sso_url = found["idp_entity_id"], found["sso_url"]
        duo.certificate = found["certificate"]
    if duo.sso_url:
        _https(duo.sso_url, "Duo's Single Sign-On URL")
    certificate = (
        normalize_certificate(duo.certificate)
        if duo.certificate and duo.certificate.strip()
        else config["duo"].get("certificate")
    )
    entra = data.entra
    tenant_id = entra.tenant_id.strip().lower()
    if tenant_id and not (
        GUID.match(tenant_id)
        or re.fullmatch(r"[a-z0-9.-]{3,253}\.[a-z]{2,}", tenant_id)
    ):
        raise HTTPException(422, "Enter the directory (tenant) ID or a verified domain")
    if tenant_id in ("common", "organizations", "consumers"):
        raise HTTPException(422, "Use your own tenant ID, not a multi-tenant endpoint")
    client_id = entra.client_id.strip().lower()
    if client_id and not GUID.match(client_id):
        raise HTTPException(422, "The application (client) ID is a GUID")
    if entra.client_secret and entra.client_secret.get_secret_value().strip():
        secret["entra_client_secret"] = entra.client_secret.get_secret_value().strip()
    check_mappings(c, duo.mappings)
    check_mappings(c, entra.mappings)
    new = {
        "duo": duo.model_dump(mode="json", exclude={"metadata_xml"})
        | {"certificate": certificate, "idp_entity_id": duo.idp_entity_id.strip()},
        "entra": entra.model_dump(mode="json", exclude={"client_secret"})
        | {"tenant_id": tenant_id, "client_id": client_id},
        "local": data.local,
    }
    for provider in PROVIDERS:
        ok, missing = ready(provider, new[provider], secret)
        if new[provider]["enabled"] and not ok:
            raise HTTPException(422, f"{new[provider]['label']}: {missing}")
        if new[provider]["enabled"] and not new[provider]["mappings"]:
            raise HTTPException(
                422,
                f"{new[provider]['label']}: map at least one group to access first",
            )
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
    run(c, "DELETE FROM sso_settings WHERE name='sso'")
    run(
        c,
        """INSERT INTO sso_settings(name,config,secret,updated,actor)
        VALUES('sso',:cfg,:s,:t,:a)""",
        cfg=json.dumps(new),
        s=db.vault().encrypt(json.dumps(secret).encode()).decode() if secret else None,
        t=now(),
        a=user["name"],
    )
    for provider in PROVIDERS:
        if before[provider] and not new[provider]["enabled"]:
            # Turning a provider off ends the sessions it started.
            run(
                c,
                """DELETE FROM sessions WHERE owner IN
                (SELECT name FROM users WHERE sso_provider=:p)""",
                p=provider,
            )
    summary = ", ".join(
        f"{new[p]['label']} {'on' if new[p]['enabled'] else 'off'}" for p in PROVIDERS
    )
    log(c, user["name"], "update single sign-on", summary)
    return public(c, request)


def base_url(request) -> str:
    """The address browsers use. STRATUM_PUBLIC_URL behind Cloudflare Tunnel."""
    url = security.public_url()
    if url:
        return url
    https = request.url.scheme == "https" or security.forwarded_https(request)
    host = request.headers.get("host", "localhost")
    return f"{'https' if https else 'http'}://{host}"


def urls(request) -> dict:
    base = base_url(request)
    return {
        "base": base,
        "duo_entity_id": base + "/auth/saml/duo/metadata",
        "duo_acs": base + "/auth/saml/duo/acs",
        "duo_login": base + "/auth/sso/duo/start",
        "entra_redirect": base + "/auth/oidc/entra/callback",
    }


def public(c, request) -> dict:
    config, secret, meta = read(c)
    duo = dict(config["duo"])
    cert = duo.pop("certificate", None)
    duo["certificate"] = None
    if cert:
        try:
            duo["certificate"] = certificate_info(cert)
        except ValueError:
            duo["certificate"] = {"subject": "Unreadable certificate", "expires": 0}
    entra = dict(config["entra"])
    entra["has_secret"] = bool(secret.get("entra_client_secret"))
    organizations = []
    for oid, name in run(c, "SELECT id,name FROM organizations ORDER BY name"):
        sites = run(
            c, "SELECT name,tags FROM sites WHERE tenant=:t ORDER BY name", t=oid
        ).all()
        tags = sorted({t for _, labels in sites for t in (labels or "").split()})
        organizations.append(
            {"id": oid, "name": name, "sites": [s for s, _ in sites], "tags": tags}
        )
    counts = {
        p: run(c, "SELECT COUNT(*) FROM users WHERE sso_provider=:p", p=p).scalar_one()
        for p in PROVIDERS
    }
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
    if not local_admins:
        warnings.append(
            "No platform administrator has a local password. Create one with "
            "python db.py <name> admin so you can still sign in if SSO is unavailable."
        )
    return {
        "duo": duo,
        "entra": entra,
        "local": config["local"],
        "status": {
            p: {"ready": ready(p, config[p], secret)[0], "accounts": counts[p]}
            for p in PROVIDERS
        },
        "urls": base,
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
    log(c, exc.username or "sso", "sso sign-in failed", ip)


# ---------------------------------------------------------------- Entra OIDC

_discovery: dict[str, tuple[float, dict]] = {}
_jwks: dict[str, tuple[float, dict]] = {}


def _client():
    return httpx.Client(timeout=10, transport=transport, follow_redirects=False)


def discovery(tenant_id: str) -> dict:
    cached = _discovery.get(tenant_id)
    if cached and cached[0] > time.monotonic():
        return cached[1]
    url = f"https://login.microsoftonline.com/{tenant_id}/v2.0/.well-known/openid-configuration"
    with _client() as client:
        response = client.get(url)
    if response.status_code != 200:
        raise SignInError(
            f"Microsoft did not recognize tenant {tenant_id} (HTTP {response.status_code})."
        )
    doc = response.json()
    for key in ("authorization_endpoint", "token_endpoint", "jwks_uri", "issuer"):
        if not isinstance(doc.get(key), str) or not doc[key].startswith("https://"):
            raise SignInError("Microsoft's OpenID configuration is incomplete.")
    _discovery[tenant_id] = (time.monotonic() + 3600, doc)
    return doc


def _jwk_keys(uri: str, refresh=False) -> dict:
    cached = _jwks.get(uri)
    if cached and cached[0] > time.monotonic() and not refresh:
        return cached[1]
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
            keys[item["kid"]] = RSAPublicNumbers(
                number(item["e"]), number(item["n"])
            ).public_key()
    _jwks[uri] = (time.monotonic() + 3600, keys)
    return keys


def _b64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def verify_id_token(token: str, jwks_uri: str, issuer: str, audience: str, nonce: str):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    if not token or token.count(".") != 2 or len(token) > 32768:
        raise SignInError("Microsoft returned no usable ID token.")
    head, body, signature = token.split(".")
    try:
        header = json.loads(_b64(head))
        claims = json.loads(_b64(body))
        if header.get("alg") != "RS256":
            raise SignInError(
                "Microsoft signed the ID token with an unexpected algorithm."
            )
        keys = _jwk_keys(jwks_uri)
        key = keys.get(header.get("kid")) or _jwk_keys(jwks_uri, refresh=True).get(
            header.get("kid")
        )
        if key is None:
            raise SignInError("Microsoft signed the ID token with an unknown key.")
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
    if not isinstance(claims.get("exp"), int | float) or claims["exp"] < t - SKEW:
        raise SignInError("The ID token has expired. Check the server clock.")
    if isinstance(claims.get("nbf"), int | float) and claims["nbf"] > t + SKEW:
        raise SignInError("The ID token is not valid yet. Check the server clock.")
    if not nonce or not secrets.compare_digest(str(claims.get("nonce", "")), nonce):
        raise SignInError("The ID token does not belong to this sign-in.")
    return claims


def entra_start(c, request) -> tuple[str, str]:
    config, _, _ = read(c)
    entra = config["entra"]
    doc = discovery(entra["tenant_id"])
    verifier = secrets.token_urlsafe(48)
    nonce = secrets.token_urlsafe(24)
    handle, browser = start_flow(c, "entra", {"verifier": verifier, "nonce": nonce})
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        .decode()
        .rstrip("=")
    )
    query = urlencode(
        {
            "client_id": entra["client_id"],
            "response_type": "code",
            "redirect_uri": urls(request)["entra_redirect"],
            "response_mode": "query",
            "scope": "openid profile email User.Read",
            "state": handle,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "prompt": "select_account",
        }
    )
    return doc["authorization_endpoint"] + "?" + query, browser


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


def entra_callback(c, request, params: dict) -> str:
    """Verify the code exchange and record the identity. Returns the flow handle."""
    handle = params.get("state", "")
    flow = open_flow(c, "entra", handle)
    if params.get("error"):
        description = str(params.get("error_description", ""))[:300].split("\r")[0]
        raise SignInError(
            f"Microsoft refused the sign-in: {description or params['error']}"
        )
    config, secret, _ = read(c)
    entra = config["entra"]
    if not entra["enabled"]:
        raise SignInError("Microsoft sign-in is turned off.")
    doc = discovery(entra["tenant_id"])
    with _client() as client:
        response = client.post(
            doc["token_endpoint"],
            data={
                "grant_type": "authorization_code",
                "client_id": entra["client_id"],
                "client_secret": secret.get("entra_client_secret", ""),
                "code": params.get("code", ""),
                "redirect_uri": urls(request)["entra_redirect"],
                "code_verifier": flow["verifier"],
                "scope": "openid profile email User.Read",
            },
        )
    if response.status_code != 200:
        try:
            reason = response.json().get("error_description", "")
        except ValueError:
            reason = ""
        # Microsoft error descriptions start with an AADSTS code that says what to fix.
        raise SignInError(
            "Microsoft did not accept the sign-in code. "
            + (
                reason.split("\r")[0][:300]
                if reason
                else f"HTTP {response.status_code}."
            )
        )
    tokens = response.json()
    claims = verify_id_token(
        tokens.get("id_token", ""),
        doc["jwks_uri"],
        doc["issuer"],
        entra["client_id"],
        flow["nonce"],
    )
    if (
        GUID.match(entra["tenant_id"])
        and claims.get("tid", "").lower() != entra["tenant_id"]
    ):
        raise SignInError("This account belongs to another Microsoft tenant.")
    groups = [str(g) for g in claims.get("groups") or []]
    overage = "groups" in (claims.get("_claim_names") or {}) or claims.get("hasgroups")
    if overage and tokens.get("access_token"):
        groups = _graph_groups(tokens["access_token"])
    groups += [str(r) for r in claims.get("roles") or []]
    name = (
        claims.get(entra["username_claim"])
        or claims.get("preferred_username")
        or claims.get("email")
        or ""
    )
    subject = f"{claims.get('tid', '')}/{claims.get('oid') or claims.get('sub')}"
    verified(
        c,
        "entra",
        handle,
        {
            "subject": subject,
            "username": str(name),
            "display": str(claims.get("name", ""))[:120],
            "groups": groups,
        },
    )
    return handle


# ------------------------------------------------------------------- Duo SAML


def _saml_time(value) -> float | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def saml_instant(at=None) -> str:
    return datetime.fromtimestamp(at or time.time(), UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def duo_start(c, request) -> tuple[str, str]:
    config, _, _ = read(c)
    duo = config["duo"]
    places = urls(request)
    request_id = "_" + uuid.uuid4().hex
    handle, browser = start_flow(c, "duo", {"request_id": request_id})
    xml = (
        f'<samlp:AuthnRequest xmlns:samlp="{SAMLP}" xmlns:saml="{SAML}" '
        f'ID="{request_id}" Version="2.0" IssueInstant="{saml_instant()}" '
        f'Destination="{html.escape(duo["sso_url"], quote=True)}" '
        f'AssertionConsumerServiceURL="{html.escape(places["duo_acs"], quote=True)}" '
        'ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">'
        f"<saml:Issuer>{html.escape(places['duo_entity_id'])}</saml:Issuer>"
        "</samlp:AuthnRequest>"
    )
    deflated = zlib.compress(xml.encode())[2:-4]  # raw DEFLATE
    query = urlencode(
        {"SAMLRequest": base64.b64encode(deflated).decode(), "RelayState": handle}
    )
    joiner = "&" if "?" in duo["sso_url"] else "?"
    return duo["sso_url"] + joiner + query, browser


def _verify_signature(document: bytes, certificate: str):
    """Return the element the IdP signed (Response or Assertion), verified."""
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
    try:
        results = XMLVerifier().verify(
            document, x509_cert=certificate, expect_config=config, parser=_parser()
        )
    except (InvalidSignature, InvalidInput, ValueError) as exc:
        raise SignInError(
            "Duo's SAML signature did not verify. Check that the certificate on "
            "Settings → Authentication matches the one Duo shows."
        ) from exc
    results = results if isinstance(results, list) else [results]
    return [r.signed_xml for r in results if r.signed_xml is not None]


def _text(element) -> str:
    # itertext joins every text node, so a comment cannot truncate a value.
    return "".join(element.itertext()).strip() if element is not None else ""


def read_saml_response(encoded: str, duo: dict, expected_request_id: str, places: dict):
    """Verify a base64 SAMLResponse and return (subject, attributes)."""
    from lxml import etree

    if not encoded or len(encoded) > 400_000:
        raise SignInError("Duo sent no SAML response.")
    try:
        document = base64.b64decode(encoded, validate=False)
        outer = etree.fromstring(document, _parser())
    except (ValueError, etree.XMLSyntaxError):
        raise SignInError("Duo's SAML response could not be read.") from None
    if outer.tag != f"{{{SAMLP}}}Response":
        raise SignInError("Duo's SAML response could not be read.")
    if outer.find(f"{{{SAML}}}EncryptedAssertion") is not None:
        raise SignInError(
            "Turn off assertion encryption in the Duo application. Stratum accepts "
            "signed assertions over HTTPS."
        )
    status = outer.find(f"{{{SAMLP}}}Status/{{{SAMLP}}}StatusCode")
    if (
        status is None
        or status.get("Value") != "urn:oasis:names:tc:SAML:2.0:status:Success"
    ):
        raise SignInError("Duo did not complete the sign-in.")
    signed = _verify_signature(document, duo["certificate"])
    # Read only from what the signature covers, never from the outer document.
    assertions = []
    for element in signed:
        if element.tag == f"{{{SAML}}}Assertion":
            assertions.append(element)
        elif element.tag == f"{{{SAMLP}}}Response":
            assertions += element.findall(f"{{{SAML}}}Assertion")
            if element.get("Destination") not in (None, places["duo_acs"]):
                raise SignInError("Duo sent the response to another address.")
            if element.get("InResponseTo") not in (None, expected_request_id):
                raise SignInError("Duo's response belongs to another sign-in.")
    unique = {id(a): a for a in assertions}
    if len(unique) != 1:
        raise SignInError("Duo's response must carry exactly one signed assertion.")
    assertion = next(iter(unique.values()))
    t = time.time()
    issuer = _text(assertion.find(f"{{{SAML}}}Issuer"))
    if issuer != duo["idp_entity_id"]:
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
    if bearer.get("Recipient") != places["duo_acs"]:
        raise SignInError(
            "The assertion was issued for another address. Set Duo's ACS URL to "
            + places["duo_acs"]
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
        if audiences and places["duo_entity_id"] not in audiences:
            raise SignInError(
                "The assertion is for another application. Set Duo's Entity ID to "
                + places["duo_entity_id"]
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


def duo_callback(c, request, form: dict) -> str:
    handle = form.get("RelayState", "")
    flow = open_flow(c, "duo", handle)
    config, _, _ = read(c)
    duo = config["duo"]
    if not duo["enabled"]:
        raise SignInError("Duo sign-in is turned off.")
    name_id, attributes = read_saml_response(
        form.get("SAMLResponse", ""), duo, flow["request_id"], urls(request)
    )
    wanted = duo["username_attribute"].strip()
    username = (attributes.get(wanted) or [""])[0] if wanted else name_id
    groups = attributes.get(duo["groups_attribute"].strip() or "groups", [])
    display = (attributes.get("displayName") or attributes.get("Display Name") or [""])[
        0
    ]
    verified(
        c,
        "duo",
        handle,
        {
            "subject": name_id,
            "username": username,
            "display": display[:120],
            "groups": groups[:2000],
        },
    )
    return handle


def sp_metadata(request) -> str:
    places = urls(request)
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<md:EntityDescriptor xmlns:md="{MD}" entityID="{html.escape(places["duo_entity_id"], quote=True)}">'
        '<md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" '
        f'protocolSupportEnumeration="{SAMLP}">'
        "<md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>"
        '<md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" '
        f'Location="{html.escape(places["duo_acs"], quote=True)}" index="0" isDefault="true"/>'
        "</md:SPSSODescriptor></md:EntityDescriptor>"
    )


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
    settings = config[provider]
    label = settings["label"]
    if not settings["enabled"]:
        raise SignInError(f"{label} sign-in is turned off.")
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
    if not platform and not usable:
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
    role = "admin" if platform else "viewer"
    if run(c, "SELECT 1 FROM users WHERE name=:n", n=username).first():
        run(c, "UPDATE users SET role=:r WHERE name=:n", r=role, n=username)
    else:
        run(
            c,
            """INSERT INTO users(name,digest,role,sso_provider,sso_subject)
            VALUES(:n,:d,:r,:p,:s)""",
            n=username,
            d=UNUSABLE_DIGEST,
            r=role,
            p=provider,
            s=subject,
        )
        log(c, "sso", f"create {label} account", username)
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
            """INSERT INTO memberships(username,tenant,site,role,access)
            VALUES(:n,:t,NULL,:r,:a)""",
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
    return username


def _clear(c, username):
    for table in ("site_access", "tag_access", "memberships"):
        run(c, f"DELETE FROM {table} WHERE username=:n", n=username)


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
