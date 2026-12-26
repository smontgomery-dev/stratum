"""Interactive sign-in through Cloudflare Access, one Access application per hostname.

Cloudflare Access authenticates people with each company's own identity
provider (Microsoft 365 through SAML) and adds a signed application token to
every request in the ``Cf-Access-Jwt-Assertion`` header. Stratum verifies the
token and maps the verified identity to an account that an administrator bound
to it explicitly. Authentication and authorization stay separate: Cloudflare
says who someone is; memberships, site grants and Global administrator say what
they may do (tenancy.py).

Applications (``access_apps``)
------------------------------
Each public hostname has its own record: organization (none for the internal
management application), hostname, team domain, the application's AUD tag, the
expected Microsoft Entra tenant id, the Cloudflare identity provider it is meant
to use, status (draft, operational, suspended), test result, last sign-in and
optional group mappings. The request's Host selects the record and the token
must carry exactly that record's AUD, so a token for one customer's hostname is
refused on any other hostname.

Cloudflare's ``sub`` is the same for one email across every application of a
team. It cannot tell an internal administrator from a customer identity
provider asserting the same email, so identities are bound per application
(``access_links``) and Global administrator rights exist only in sessions that
came through the internal application (tenancy.context gets ``app_tenant``).
Which identity provider may sign in to which application is enforced by
Cloudflare; Stratum checks the Entra tenant id when the application sends it.

Verification (``verify``)
-------------------------
PyJWT, RS256 only, keys from ``https://<team>/cdn-cgi/access/certs`` (cached an
hour, at most ``MAX_KEYS``, an unknown key id refetches at most once a minute;
Cloudflare rotates every six weeks and keeps the old key seven days). Exact
issuer and AUD, ``exp``/``nbf``/``iat`` with a small leeway, ``type == "app"``,
a person (``sub`` and ``email``; service tokens refused), and the Entra tenant
from the ``custom`` claim when the application expects one. Nothing logs or
stores a token; refusals carry a fixed reason code.

Binding identities
------------------
An administrator invites an account by email for an application. When that
person signs in through the application, Stratum keeps the verified identity
(subject, email, Entra tenant and object id) as pending; an administrator then
approves it, which creates the link. From the server console:
``python db.py --access-invite`` / ``--access-approve``. Email alone never links
an account.

Platform modes (``mode``)
-------------------------
off       Stratum sign-in is unchanged (the default until Sam approves more).
access    Operational applications sign people in automatically; the password
          form is refused on every Access hostname. Other addresses (the
          server's own port on the LAN) still accept passwords during the move.
enforced  Every dashboard and browser API request and the console WebSocket needs
          a valid token for an application, whatever address it arrives on.
          Password sign-in is off. Recovery: ``python db.py --access-mode off``
          on the server console.
/health, /stratum/ (site connectors with their own certificates and secrets)
and /api/v1 bearer tokens are machine paths and never ask for Access.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any, Literal

import httpx
import jwt
from fastapi import HTTPException
from pydantic import BaseModel, Field, field_validator

import db
import events
import security
from db import now, run
from tenancy import denied, log

NAME = "cloudflare_access"
HEADER = "cf-access-jwt-assertion"
SIGNED_OUT = "stratum_signed_out"
MODES = ("off", "access", "enforced")
APP_STATUS = ("draft", "operational", "suspended")
ALGORITHMS = ["RS256"]
LEEWAY = 30
MAX_TOKEN = 16384
KEY_TTL = 3600
KEY_REFRESH = 60
KEY_STALE = 24 * 3600
MAX_KEYS = 16
MAX_CERTS_BYTES = 262144
MIN_RSA_BITS = 2048
INVITE_SECONDS = 7 * 86400
TEST_DAYS = 7  # a verified test makes an application operational within this time
CACHE_SECONDS = 5
ENTRA_TENANT = "http://schemas.microsoft.com/identity/claims/tenantid"
ENTRA_OBJECT = "http://schemas.microsoft.com/identity/claims/objectidentifier"
GUID = re.compile(r"^[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}$")
TEAM = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.cloudflareaccess\.com$")
HOST = re.compile(
    r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
AUD = re.compile(r"^[A-Za-z0-9]{16,128}$")
EMAIL = re.compile(r"^[^@\s]{1,200}@[^@\s]{1,200}$")
EXEMPT = ("/health", "/stratum/")
# Tests replace this with httpx.MockTransport.
transport: httpx.BaseTransport | None = None

REASONS = {
    "missing": "This request carries no Cloudflare Access identity. Open Stratum at its public address.",
    "unknown_host": "This address is not a Stratum sign-in address.",
    "malformed": "The Cloudflare Access token is not valid.",
    "algorithm": "The Cloudflare Access token uses an algorithm Stratum does not accept.",
    "unknown_key": "The Cloudflare Access token was signed with an unknown key.",
    "keys_unavailable": "Stratum could not read Cloudflare Access's signing keys.",
    "signature": "The Cloudflare Access token's signature did not verify.",
    "audience": "The Cloudflare Access token was issued for another application.",
    "issuer": "The Cloudflare Access token was issued by another Cloudflare team.",
    "expired": "Your Cloudflare Access session has expired. Reload the page to sign in again.",
    "not_yet_valid": "The Cloudflare Access token is not valid yet. Check the server clock.",
    "issued_at": "The Cloudflare Access token has no valid issue time.",
    "type": "Only Cloudflare Access application tokens are accepted.",
    "service_token": "Service tokens cannot sign in to the dashboard.",
    "no_identity": "The Cloudflare Access token names no person.",
    "tenant": "Your account belongs to another Microsoft 365 organization than this address expects.",
    "identity_changed": "This identity no longer matches the linked Microsoft account. Ask an administrator to bind it again.",
    "unlinked": "Your identity is verified but no Stratum account is bound to it here. Ask your administrator.",
    "pending": "Your identity is verified. An administrator still has to approve it.",
    "disabled": "This Stratum account is disabled.",
    "no_access": "This Stratum account has no access through this address.",
    "suspended": "Sign-in through this address is suspended.",
    "draft": "Sign-in through this address is not open yet.",
    "signed_out": "You signed out of Stratum.",
    "conflict": "This identity is bound to another Stratum account.",
}


class AccessError(Exception):
    """A refusal with a fixed reason code. The message never echoes token content."""

    def __init__(self, reason: str):
        super().__init__(REASONS.get(reason, REASONS["malformed"]))
        self.reason = reason


@dataclass(frozen=True)
class Identity:
    app: str
    issuer: str
    subject: str
    email: str
    tenant: str | None
    object: str | None
    groups: tuple[str, ...]
    expires: int

    @property
    def ref(self) -> str:
        """Binds a session to this identity in this application (a digest)."""
        raw = f"{self.app}\n{self.issuer}\n{self.subject}"
        return hashlib.sha256(raw.encode()).hexdigest()[:40]

    def public(self) -> dict:
        return {
            "subject": self.subject,
            "email": self.email,
            "tenant": self.tenant,
            "object": self.object,
        }


# ------------------------------------------------------------------ records


def issuer(app: dict) -> str:
    return "https://" + app["team_domain"]


def _settings(c) -> dict:
    row = run(c, "SELECT config FROM sso_settings WHERE name=:n", n=NAME).scalar()
    value = {"mode": "off"}
    if row:
        value |= {k: v for k, v in json.loads(row).items() if k in ("mode",)}
    if value["mode"] not in MODES:
        value["mode"] = "off"
    return value


def _write_settings(c, value: dict, actor: str):
    run(c, "DELETE FROM sso_settings WHERE name=:n", n=NAME)
    run(
        c,
        """INSERT INTO sso_settings(name,config,secret,updated,actor)
        VALUES(:n,:cfg,NULL,:t,:a)""",
        n=NAME,
        cfg=json.dumps(value),
        t=now(),
        a=actor,
    )


def _apps(c) -> list[dict]:
    out = []
    for row in run(
        c, "SELECT * FROM access_apps ORDER BY internal DESC,hostname"
    ).mappings():
        app = dict(row)
        app["mappings"] = json.loads(app["mappings"] or "[]")
        app["internal"] = bool(app["internal"])
        out.append(app)
    return out


_cache: dict[str, Any] = {"until": 0.0, "value": None}
_cache_lock = threading.Lock()


def state() -> dict:
    """{'mode', 'apps': {hostname: app}} read again at most every few seconds."""
    with _cache_lock:
        if _cache["value"] is not None and _cache["until"] > time.monotonic():
            return _cache["value"]
    with db.engine.connect() as c:
        value = {
            "mode": _settings(c)["mode"],
            "apps": {a["hostname"]: a for a in _apps(c)},
        }
    with _cache_lock:
        _cache.update(value=value, until=time.monotonic() + CACHE_SECONDS)
    return value


def reset():
    """Forget every cache (tests, and a new database)."""
    invalidate()
    _keys.clear()
    _failures.clear()
    _last_failure.clear()
    _audited.clear()


def invalidate():
    with _cache_lock:
        _cache.update(value=None, until=0.0)
    _verified.clear()


def request_host(request) -> str:
    host = (request.headers.get("host") or "").strip().lower()
    host = host.rsplit(":", 1)[0] if not host.endswith("]") else host
    return host.rstrip(".")


def app_for(request, current: dict | None = None) -> dict | None:
    return (current or state())["apps"].get(request_host(request))


# ------------------------------------------------------------ signing keys


@dataclass
class KeySet:
    keys: dict
    fetched: float
    expires: float
    refreshed: float
    error: str = ""


_keys: dict[str, KeySet] = {}
_key_lock = threading.Lock()


class _NoKeys(Exception):
    pass


def certs_url(iss: str) -> str:
    return iss + "/cdn-cgi/access/certs"


def _download(iss: str) -> dict:
    with httpx.Client(
        timeout=5, transport=transport, follow_redirects=False, trust_env=False
    ) as client:
        response = client.get(certs_url(iss), headers={"Accept": "application/json"})
    if response.status_code != 200:
        raise _NoKeys(f"HTTP {response.status_code}")
    if len(response.content) > MAX_CERTS_BYTES:
        raise _NoKeys("response too large")
    data = response.json()
    keys: dict[str, jwt.PyJWK] = {}
    for item in (data.get("keys") if isinstance(data, dict) else None) or []:
        if not isinstance(item, dict) or len(keys) >= MAX_KEYS:
            continue
        kid = item.get("kid")
        if (
            item.get("kty") != "RSA"
            or item.get("use", "sig") != "sig"
            or item.get("alg", "RS256") != "RS256"
            or not isinstance(kid, str)
            or not 0 < len(kid) <= 128
        ):
            continue
        try:
            key = jwt.PyJWK(item, "RS256")
        except (jwt.PyJWKError, jwt.InvalidKeyError, ValueError, TypeError):
            continue
        if getattr(key.key, "key_size", 0) >= MIN_RSA_BITS:
            keys[kid] = key
    if not keys:
        raise _NoKeys("no usable RS256 keys")
    return keys


def _refresh(iss: str, entry: KeySet | None, mono: float) -> KeySet:
    try:
        keys = _download(iss)
    except (httpx.HTTPError, ValueError, _NoKeys) as exc:
        detail = str(exc)[:120] if isinstance(exc, _NoKeys) else type(exc).__name__
        if entry and entry.keys and time.time() - entry.fetched < KEY_STALE:
            entry.refreshed, entry.error = mono, detail
            entry.expires = mono + KEY_REFRESH
            return entry
        return KeySet({}, entry.fetched if entry else 0.0, mono + 5, mono, detail)
    return KeySet(keys, time.time(), mono + KEY_TTL, mono, "")


def signing_key(iss: str, kid: str) -> jwt.PyJWK:
    with _key_lock:
        mono = time.monotonic()
        entry = _keys.get(iss)
        if entry is None or entry.expires <= mono:
            entry = _keys[iss] = _refresh(iss, entry, mono)
        elif kid not in entry.keys and mono - entry.refreshed >= KEY_REFRESH:
            # A rotated key, or a forged key id: refresh at most once a minute.
            entry = _keys[iss] = _refresh(iss, entry, mono)
        if not entry.keys:
            raise AccessError("keys_unavailable")
        key = entry.keys.get(kid)
        if key is None:
            raise AccessError("unknown_key")
        return key


def refresh_keys(iss: str) -> KeySet:
    with _key_lock:
        entry = _keys[iss] = _refresh(iss, _keys.get(iss), time.monotonic())
        return entry


def key_status(team: str) -> dict:
    iss = "https://" + team
    entry = _keys.get(iss)
    return {
        "team": team,
        "url": certs_url(iss),
        "count": len(entry.keys) if entry else 0,
        "ids": sorted(k[:16] for k in entry.keys) if entry else [],
        "fetched": int(entry.fetched) if entry and entry.fetched else None,
        "error": entry.error if entry else "",
    }


# ----------------------------------------------------------- verification

_verified: dict[str, Identity] = {}
MAX_VERIFIED = 4096


def _claim(custom: dict, *names) -> str | None:
    for name in names:
        value = custom.get(name)
        if isinstance(value, list) and len(value) == 1:
            value = value[0]
        if isinstance(value, str) and GUID.match(value.strip().lower()):
            return value.strip().lower()
    return None


def _app_key(app: dict) -> str:
    return f"{app['id']}|{app['team_domain']}|{app['audience']}|{app['entra_tenant']}"


def verify(token: str, app: dict) -> Identity:
    """The verified identity in an Access token for this application, or AccessError."""
    if not token:
        raise AccessError("missing")
    if len(token) > MAX_TOKEN or token.count(".") != 2:
        raise AccessError("malformed")
    if not app.get("audience"):
        raise AccessError("audience")
    digest = hashlib.sha256((_app_key(app) + "\n" + token).encode()).hexdigest()
    cached = _verified.get(digest)
    if cached:
        if cached.expires > time.time() - LEEWAY:
            return cached
        raise AccessError("expired")
    try:
        header = jwt.get_unverified_header(token)
    except jwt.InvalidTokenError:
        raise AccessError("malformed") from None
    if header.get("alg") not in ALGORITHMS:
        raise AccessError("algorithm")
    if "crit" in header or not isinstance(header.get("kid"), str):
        raise AccessError("malformed")
    iss = issuer(app)
    key = signing_key(iss, header["kid"])
    try:
        claims = jwt.decode(
            token,
            key.key,
            algorithms=ALGORITHMS,
            audience=app["audience"],
            issuer=iss,
            leeway=LEEWAY,
            options={
                "require": ["exp", "iat", "iss", "aud", "sub"],
                "verify_signature": True,
                "verify_exp": True,
                "verify_nbf": True,
                "verify_iat": True,
                "verify_aud": True,
                "verify_iss": True,
            },
        )
    except jwt.ExpiredSignatureError:
        raise AccessError("expired") from None
    except jwt.ImmatureSignatureError:
        raise AccessError("not_yet_valid") from None
    except jwt.InvalidAudienceError:
        raise AccessError("audience") from None
    except jwt.InvalidIssuerError:
        raise AccessError("issuer") from None
    except jwt.InvalidSignatureError:
        raise AccessError("signature") from None
    except jwt.InvalidIssuedAtError:
        raise AccessError("issued_at") from None
    except jwt.InvalidTokenError:
        raise AccessError("malformed") from None
    # Signed by Cloudflare for this application from here on.
    if claims.get("common_name") or claims.get("sub") == "":
        raise AccessError("service_token")
    if claims.get("type") != "app":
        raise AccessError("type")
    if not isinstance(claims.get("nbf"), int | float):
        raise AccessError("malformed")
    subject, email = claims.get("sub"), claims.get("email")
    if (
        not isinstance(subject, str)
        or not 0 < len(subject) <= 128
        or not isinstance(email, str)
        or not EMAIL.match(email)
    ):
        raise AccessError("no_identity")
    custom = claims.get("custom") if isinstance(claims.get("custom"), dict) else {}
    tenant = _claim(custom, ENTRA_TENANT, "tid", "tenantid")
    oid = _claim(custom, ENTRA_OBJECT, "oid", "objectidentifier")
    groups = custom.get("groups")
    groups = groups if isinstance(groups, list) else [groups] if groups else []
    if app.get("entra_tenant") and tenant != app["entra_tenant"]:
        raise AccessError("tenant")
    identity = Identity(
        app=app["id"],
        issuer=iss,
        subject=subject,
        email=email.strip().lower(),
        tenant=tenant,
        object=oid if tenant else None,
        groups=tuple(g[:256] for g in groups[:200] if isinstance(g, str)),
        expires=int(claims["exp"]),
    )
    if len(_verified) >= MAX_VERIFIED:
        _verified.clear()
    _verified[digest] = identity
    return identity


# ----------------------------------------------------------- diagnostics

_failures: dict[str, int] = {}
_last_failure: dict[str, Any] = {}
_audited: dict[str, float] = {}


def record_failure(reason: str, ip: str, host: str = "", path: str = ""):
    """Count and emit every refusal; audit at most once a minute per reason,
    host and address. Never the token."""
    _failures[reason] = _failures.get(reason, 0) + 1
    _last_failure.update(at=now(), reason=reason, host=host[:120])
    key, mono = f"{reason}|{host}|{ip}", time.monotonic()
    if mono - _audited.get(key, 0) < 60:
        # Audited a moment ago: the event alone (the audit write emits it too).
        events.emit(
            "auth.access.failed", reason=reason, ip=ip, host=host[:120], path=path[:80]
        )
        return
    if len(_audited) > 5000:
        _audited.clear()
    _audited[key] = mono
    try:
        with db.engine.begin() as c:
            log(
                c,
                "cloudflare-access",
                "access sign-in failed",
                f"{reason} {host} {ip}"[:200],
            )
    except Exception:  # noqa: BLE001 - a failed audit write never opens the door
        events.emit(
            "auth.access.failed", reason=reason, ip=ip, host=host[:120], path=path[:80]
        )


# -------------------------------------------------------------- accounts


def _usable(c, username: str, app: dict) -> str | None:
    row = (
        run(c, "SELECT role,disabled FROM users WHERE name=:n", n=username)
        .mappings()
        .first()
    )
    if not row:
        return "unlinked"
    if row["disabled"]:
        return "disabled"
    if app["internal"] and row["role"] == "admin":
        return None
    if app["tenant"] is None:
        # The internal application: any organization the account belongs to.
        found = run(
            c, "SELECT 1 FROM memberships WHERE username=:n", n=username
        ).first()
    else:
        found = run(
            c,
            "SELECT 1 FROM memberships WHERE username=:n AND tenant=:t",
            n=username,
            t=app["tenant"],
        ).first()
    return None if found else "no_access"


def linked(c, ident: Identity) -> str | None:
    """The account bound to this identity in its application. Prefers the
    immutable Entra tenant and object id; follows a new Cloudflare subject only
    through them."""
    row = None
    if ident.tenant and ident.object:
        row = (
            run(
                c,
                """SELECT username,subject FROM access_links WHERE app=:a
                AND idp_tenant=:t AND idp_object=:o""",
                a=ident.app,
                t=ident.tenant,
                o=ident.object,
            )
            .mappings()
            .first()
        )
        if row and row["subject"] != ident.subject:
            other = run(
                c,
                "SELECT username FROM access_links WHERE app=:a AND subject=:s",
                a=ident.app,
                s=ident.subject,
            ).scalar()
            if other and other != row["username"]:
                raise AccessError("conflict")
            run(
                c,
                """UPDATE access_links SET subject=:s WHERE app=:a
                AND idp_tenant=:t AND idp_object=:o""",
                s=ident.subject,
                a=ident.app,
                t=ident.tenant,
                o=ident.object,
            )
    if not row:
        row = (
            run(
                c,
                """SELECT username,idp_tenant,idp_object FROM access_links
                WHERE app=:a AND subject=:s""",
                a=ident.app,
                s=ident.subject,
            )
            .mappings()
            .first()
        )
        if row and row["idp_object"]:
            # Bound to an Entra object: the token must carry the same one.
            if (row["idp_tenant"], row["idp_object"]) != (ident.tenant, ident.object):
                raise AccessError("identity_changed")
        elif row and ident.object:
            run(
                c,
                """UPDATE access_links SET idp_tenant=:t,idp_object=:o
                WHERE app=:a AND subject=:s""",
                t=ident.tenant,
                o=ident.object,
                a=ident.app,
                s=ident.subject,
            )
    return row["username"] if row else None


def notice_invite(c, app: dict, ident: Identity) -> bool:
    """An unbound identity whose email matches an open invitation for this
    application waits for approval. Returns True when it is pending."""
    row = (
        run(
            c,
            """SELECT username,pending FROM access_invites WHERE app=:a AND email=:e
            AND expires>:t""",
            a=app["id"],
            e=ident.email,
            t=now(),
        )
        .mappings()
        .first()
    )
    if not row:
        return False
    found = ident.public()
    if row["pending"] and json.loads(row["pending"]) == found:
        return True
    run(
        c,
        """UPDATE access_invites SET pending=:p,seen=:t WHERE app=:a AND username=:n""",
        p=json.dumps(found),
        t=now(),
        a=app["id"],
        n=row["username"],
    )
    # The first verified identity through this application is its test.
    _tested(
        c,
        app,
        f"Verified {ident.email}"
        + (" with Entra tenant and object IDs" if ident.object else ""),
    )
    log(
        c,
        "cloudflare-access",
        "access identity awaiting approval",
        f"{row['username']} as {ident.email} via {app['hostname']}",
        app["tenant"],
    )
    return True


def resolve(c, app: dict, ident: Identity, ip: str) -> str:
    """The account this identity signs in to through this application."""
    try:
        if app["status"] != "operational":
            raise AccessError(app["status"] if app["status"] in REASONS else "draft")
        username = linked(c, ident)
        if username is None:
            raise AccessError("pending" if notice_invite(c, app, ident) else "unlinked")
        problem = _usable(c, username, app)
        if problem:
            raise AccessError(problem)
        _apply_mappings(c, app, username, ident)
    except AccessError as exc:
        if exc.reason not in ("pending",):
            log(
                c,
                "cloudflare-access",
                "access permission denied",
                f"{exc.reason} {app['hostname']} {ip}",
                app["tenant"],
            )
        raise
    return username


def _apply_mappings(c, app: dict, username: str, ident: Identity):
    """Optional group mappings of a customer application: grants inside its own
    organization only, never platform rights, only with a verified Entra tenant,
    and never over access an administrator assigned directly."""
    if not app["mappings"] or not app["tenant"] or not app["entra_tenant"]:
        return
    if ident.tenant != app["entra_tenant"] or not ident.groups:
        return
    import sso

    tenant = app["tenant"]
    if run(
        c,
        "SELECT 1 FROM memberships WHERE username=:n AND tenant=:t AND source='direct'",
        n=username,
        t=tenant,
    ).first():
        return
    _, mapped = sso.grants_for(
        [
            m | {"tenant": tenant}
            for m in app["mappings"]
            if m.get("level") != "platform"
        ],
        list(ident.groups),
    )
    for table in ("site_access", "tag_access", "memberships"):
        run(
            c,
            f"DELETE FROM {table} WHERE username=:n AND tenant=:t",
            n=username,
            t=tenant,
        )
    if tenant not in mapped:
        return
    org, sites, tags = mapped[tenant]
    full = org == "full" or "full" in sites.values() or "full" in tags.values()
    run(
        c,
        """INSERT INTO memberships(username,tenant,site,role,access,source)
        VALUES(:n,:t,NULL,:r,:a,'sso')""",
        n=username,
        t=tenant,
        r="admin" if full else "viewer",
        a=org or "none",
    )
    if not org:
        for site, p in sites.items():
            if run(
                c, "SELECT 1 FROM sites WHERE tenant=:t AND name=:s", t=tenant, s=site
            ).first():
                run(
                    c,
                    "INSERT INTO site_access VALUES(:n,:t,:s,:p)",
                    n=username,
                    t=tenant,
                    s=site,
                    p=p,
                )
        for tag, p in tags.items():
            run(
                c,
                "INSERT INTO tag_access VALUES(:n,:t,:g,:p)",
                n=username,
                t=tenant,
                g=tag,
                p=p,
            )


def signed_in(c, app: dict, ident: Identity, username: str, ip: str):
    run(
        c,
        "UPDATE access_links SET last_used=:t WHERE app=:a AND username=:n",
        t=now(),
        a=app["id"],
        n=username,
    )
    run(
        c,
        "UPDATE access_apps SET last_success=:t,last_user=:n WHERE id=:a",
        t=now(),
        n=username,
        a=app["id"],
    )
    log(c, username, "login (cloudflare access)", ip, app["tenant"])


# ------------------------------------------------------------ sessions


def session_problem(
    current: dict,
    app: dict | None,
    ident: Identity | None,
    access_ref: str | None,
    access_app: str | None,
) -> str | None:
    """Why an existing session may not continue on this request, or None."""
    mode = current["mode"]
    if mode == "off":
        return "signed_out" if access_ref else None
    if access_ref:
        if ident is None or app is None or app["id"] != access_app:
            return "missing"
        return None if ident.ref == access_ref else "conflict"
    if mode == "enforced" or app is not None:
        # Password sessions never continue on an Access address or once enforced.
        return "missing"
    return None


def restriction(c, access_app: str | None) -> str | None:
    """The organization a session from a customer's address is limited to
    (tenancy.context's ``app_tenant``), or None for the internal address and
    password sessions."""
    if not access_app:
        return None
    row = run(
        c, "SELECT tenant,internal FROM access_apps WHERE id=:a", a=access_app
    ).first()
    if row is None:
        return "-"  # the application was removed: nothing opens
    return None if row.internal else row.tenant


def gating(app: dict | None, mode: str) -> bool:
    """Does this address sign people in through Access in this mode?"""
    return app is not None and (mode == "enforced" or app["status"] != "draft")


def password_allowed(request, current: dict | None = None) -> bool:
    current = current or state()
    if current["mode"] == "enforced":
        return False
    if current["mode"] == "off":
        return True
    return not gating(app_for(request, current), current["mode"])


def exempt(path: str, authorization: str = "") -> bool:
    if path == "/health" or path.startswith("/stratum/"):
        return True
    return path.startswith("/api/v1/") and authorization.lower().startswith("bearer ")


def identify(request, current: dict) -> tuple[dict | None, Identity | None]:
    """Verify the token on this request against its address's application
    (mode access or enforced). Raises AccessError when the request may not go on."""
    mode = current["mode"]
    app = app_for(request, current)
    if not gating(app, mode):
        if mode == "enforced":
            raise AccessError("unknown_host" if app is None else "draft")
        return None, None
    if app["status"] == "suspended":
        raise AccessError("suspended")
    token = request.headers.get(HEADER, "")
    if not token:
        raise AccessError("missing")
    return app, verify(token, app)


def sign_in_state(c, request, signed_out: bool) -> dict:
    """What the sign-in page needs: the mode, whether the password form is
    allowed here, and who Cloudflare says the visitor is on this address. An
    identity that matches an invitation is recorded for approval (even while
    the mode is off, so administrators can bind people before switching on)."""
    current = state()
    app = app_for(request, current)
    out = {
        "mode": current["mode"],
        "password": password_allowed(request, current),
        "state": "none",
    }
    if app is None:
        return out
    out |= {
        "hostname": app["hostname"],
        "logout": f"https://{app['hostname']}/cdn-cgi/access/logout",
    }
    token = request.headers.get(HEADER, "")
    if not token:
        out["state"] = "missing"
        return out
    try:
        ident = verify(token, app)
        username = linked(c, ident)
    except AccessError as exc:
        return out | {"state": "error", "reason": exc.reason, "message": str(exc)}
    out["email"] = ident.email
    if username is None:
        out["state"] = "pending" if notice_invite(c, app, ident) else "unlinked"
        out["message"] = REASONS[out["state"]]
    elif current["mode"] == "off" or app["status"] != "operational":
        out["state"] = "bound"
    else:
        out["state"] = "signed_out" if signed_out else "ready"
    return out


# ------------------------------------------------------------ settings


class App(BaseModel):
    id: str | None = Field(default=None, pattern=r"^[a-f0-9]{16}$")
    tenant: str | None = Field(default=None, pattern=r"^[a-z0-9]{1,64}$")
    hostname: str = Field(min_length=4, max_length=253)
    team_domain: str = Field(min_length=3, max_length=253)
    audience: str = Field(default="", max_length=128)
    entra_tenant: str = Field(default="", max_length=64)
    idp: str = Field(default="", max_length=128)
    mappings: list[dict] = Field(default_factory=list, max_length=100)

    @field_validator("hostname", "team_domain", "audience", "entra_tenant", "idp")
    @classmethod
    def strip(cls, value):
        return value.strip()


def _clean_app(c, data: App) -> dict:
    import sso

    host = data.hostname.lower().removeprefix("https://").rstrip("/.")
    if not HOST.match(host):
        raise HTTPException(
            422, "Enter the hostname people open, like acme.example.com"
        )
    team = data.team_domain.lower().removeprefix("https://").rstrip("/")
    if "." not in team:
        team += ".cloudflareaccess.com"
    if not TEAM.match(team):
        raise HTTPException(
            422, "The team domain looks like yourteam.cloudflareaccess.com"
        )
    if data.audience and not AUD.match(data.audience):
        raise HTTPException(
            422,
            "The Application Audience (AUD) tag is letters and digits, as Cloudflare shows it",
        )
    tid = data.entra_tenant.lower()
    if tid and not GUID.match(tid):
        raise HTTPException(422, "The Microsoft 365 tenant ID is a GUID")
    if (
        data.tenant is not None
        and not run(c, "SELECT 1 FROM organizations WHERE id=:t", t=data.tenant).first()
    ):
        raise HTTPException(404, "Unknown organization")
    if data.tenant is not None and not tid:
        raise HTTPException(
            422, "A customer's address needs its Microsoft 365 tenant ID"
        )
    if not re.fullmatch(r"[\w.:-]{0,128}", data.idp):
        raise HTTPException(
            422, "The identity provider ID is the UUID Cloudflare shows"
        )
    mappings = []
    if data.mappings:
        if data.tenant is None:
            raise HTTPException(422, "Group mappings apply to a customer's address")
        clean = [
            sso.Mapping.model_validate(m | {"tenant": data.tenant})
            for m in data.mappings
        ]
        if any(m.level == "platform" for m in clean):
            raise HTTPException(422, "Groups cannot grant Global administrator")
        sso.check_mappings(c, clean)
        mappings = [m.model_dump(mode="json") for m in clean]
    return {
        "tenant": data.tenant,
        "internal": 1 if data.tenant is None else 0,
        "hostname": host,
        "team_domain": team,
        "audience": data.audience,
        "entra_tenant": tid,
        "idp": data.idp,
        "mappings": json.dumps(mappings),
    }


def save_app(c, user, data: App) -> dict:
    from tenancy import require_admin

    require_admin(user, platform=True)
    clean = _clean_app(c, data)
    other = run(
        c,
        "SELECT id FROM access_apps WHERE hostname=:h",
        h=clean["hostname"],
    ).scalar()
    if other and other != data.id:
        raise HTTPException(409, "That hostname already has a sign-in record")
    if data.id:
        before = (
            run(c, "SELECT * FROM access_apps WHERE id=:a", a=data.id)
            .mappings()
            .first()
        )
        if before is None:
            raise HTTPException(404, "Unknown sign-in record")
        if before["tenant"] != clean["tenant"]:
            raise HTTPException(
                409, "A sign-in record keeps its organization. Add a new one instead."
            )
        changed = any(
            before[k] != clean[k]
            for k in ("hostname", "team_domain", "audience", "entra_tenant", "idp")
        )
        if (
            changed
            and before["status"] == "operational"
            and _settings(c)["mode"] == "enforced"
            and before["internal"]
        ):
            raise HTTPException(
                409, "Leave enforced mode before changing the internal address"
            )
        run(
            c,
            """UPDATE access_apps SET hostname=:hostname,team_domain=:team_domain,
            audience=:audience,entra_tenant=:entra_tenant,idp=:idp,mappings=:mappings,
            updated=:t,actor=:a"""
            + (",status='draft',tested=NULL,test_detail=''" if changed else "")
            + " WHERE id=:id",
            id=data.id,
            t=now(),
            a=user["name"],
            **{k: v for k, v in clean.items() if k not in ("tenant", "internal")},
        )
        if changed:
            # Sessions from the old settings end; people sign in again.
            run(c, "DELETE FROM sessions WHERE access_app=:a", a=data.id)
        app_id = data.id
        action, detail = (
            "update access application",
            {
                "before": {
                    k: before[k]
                    for k in (
                        "hostname",
                        "team_domain",
                        "entra_tenant",
                        "idp",
                        "status",
                    )
                },
                "after": {
                    k: clean[k]
                    for k in ("hostname", "team_domain", "entra_tenant", "idp")
                },
            },
        )
    else:
        if (
            clean["internal"]
            and run(c, "SELECT 1 FROM access_apps WHERE internal=1").first()
        ):
            raise HTTPException(409, "There is already an internal management address")
        app_id = secrets.token_hex(8)
        run(
            c,
            """INSERT INTO access_apps(id,tenant,internal,hostname,team_domain,audience,
            entra_tenant,idp,status,mappings,created,updated,actor)
            VALUES(:id,:tenant,:internal,:hostname,:team_domain,:audience,:entra_tenant,
            :idp,'draft',:mappings,:t,:t,:a)""",
            id=app_id,
            t=now(),
            a=user["name"],
            **clean,
        )
        action, detail = (
            "add access application",
            {
                "after": {
                    k: clean[k]
                    for k in ("hostname", "team_domain", "entra_tenant", "idp")
                }
            },
        )
    log(c, user["name"], action, clean["hostname"], clean["tenant"], detail=detail)
    invalidate()
    return {"id": app_id}


class AppStatus(BaseModel):
    status: Literal["draft", "operational", "suspended"]
    confirm: str = Field(default="", max_length=253)


def set_app_status(c, user, app_id: str, data: AppStatus):
    from tenancy import require_admin

    require_admin(user, platform=True)
    app = _app(c, app_id)
    if data.status == "operational":
        if not app["audience"]:
            raise HTTPException(409, "Enter the Application Audience (AUD) tag first")
        if not app["tested"] or app["tested"] < now() - TEST_DAYS * 86400:
            raise HTTPException(
                409,
                "Test it first: someone approved for this address signs in through it, then try again (within 7 days)",
            )
        if not run(
            c,
            "SELECT 1 FROM access_links l JOIN users u ON u.name=l.username WHERE l.app=:a AND u.disabled IS NULL",
            a=app_id,
        ).first():
            raise HTTPException(
                409,
                "Approve at least one administrator's identity for this address first",
            )
    if data.status != "operational" and app["status"] == "operational":
        if data.confirm != app["hostname"]:
            raise HTTPException(422, "Type the hostname to confirm.")
        if app["internal"] and _settings(c)["mode"] == "enforced":
            raise HTTPException(
                409, "Leave enforced mode before closing the internal address"
            )
        run(c, "DELETE FROM sessions WHERE access_app=:a", a=app_id)
    run(
        c,
        "UPDATE access_apps SET status=:s,updated=:t,actor=:a WHERE id=:i",
        s=data.status,
        t=now(),
        a=user["name"],
        i=app_id,
    )
    log(
        c,
        user["name"],
        f"access application {data.status}",
        app["hostname"],
        app["tenant"],
        detail={"before": app["status"], "after": data.status},
    )
    invalidate()
    return True


def delete_app(c, user, app_id: str, confirm: str):
    from tenancy import require_admin

    require_admin(user, platform=True)
    app = _app(c, app_id)
    if confirm != app["hostname"]:
        raise HTTPException(422, "Type the hostname to confirm.")
    if app["internal"] and _settings(c)["mode"] != "off":
        raise HTTPException(
            409,
            "Turn Cloudflare Access sign-in off before removing the internal address",
        )
    run(c, "DELETE FROM sessions WHERE access_app=:a", a=app_id)
    for table in ("access_invites", "access_links"):
        run(c, f"DELETE FROM {table} WHERE app=:a", a=app_id)
    run(c, "DELETE FROM access_apps WHERE id=:a", a=app_id)
    log(c, user["name"], "remove access application", app["hostname"], app["tenant"])
    invalidate()
    return True


def _app(c, app_id: str) -> dict:
    row = run(c, "SELECT * FROM access_apps WHERE id=:a", a=app_id).mappings().first()
    if row is None:
        raise HTTPException(404, "Unknown sign-in record")
    app = dict(row)
    app["mappings"] = json.loads(app["mappings"] or "[]")
    app["internal"] = bool(app["internal"])
    return app


def _tested(c, app: dict, detail: str):
    run(
        c,
        "UPDATE access_apps SET tested=:t,test_detail=:d WHERE id=:a",
        t=now(),
        d=detail[:300],
        a=app["id"],
    )
    invalidate()


def test_app(c, user, app_id: str, request) -> dict:
    """Read the team's signing keys and, when this request came through this
    application's hostname, verify the caller's own token."""
    from tenancy import require_admin

    require_admin(user, platform=True)
    app = _app(c, app_id)
    entry = refresh_keys(issuer(app))
    if not entry.keys:
        return {
            "ok": False,
            "detail": f"Stratum could not read the signing keys at {certs_url(issuer(app))} ({entry.error}).",
        }
    keys = f"Read {len(entry.keys)} signing key{'s' if len(entry.keys) != 1 else ''} from {app['team_domain']}."
    if request_host(request) != app["hostname"]:
        return {
            "ok": True,
            "detail": f"{keys} To finish the test, someone approved for {app['hostname']} signs in there; that sign-in marks it tested.",
        }
    token = request.headers.get(HEADER, "")
    try:
        _verified.clear()
        ident = verify(token, app)
    except AccessError as exc:
        log(
            c,
            user["name"],
            "test access application",
            f"{app['hostname']} failed: {exc.reason}",
            app["tenant"],
        )
        return {
            "ok": False,
            "detail": f"{keys} Your token was refused: {exc} ({exc.reason}).",
        }
    detail = f"Verified {ident.email}" + (
        " with Entra tenant and object IDs"
        if ident.object
        else " without Entra IDs (add the SAML attributes in Cloudflare)"
    )
    _tested(c, app, detail)
    log(
        c,
        user["name"],
        "test access application",
        f"{app['hostname']} passed",
        app["tenant"],
    )
    return {"ok": True, "detail": f"{keys} {detail}."}


class Invite(BaseModel):
    app: str = Field(pattern=r"^[a-f0-9]{16}$")
    username: str = Field(pattern=r"^[\w.@-]{1,100}$")
    email: str = Field(max_length=254)


def may_manage(c, user, app: dict, username: str):
    """Global administrators manage every address. An organization administrator
    manages their organization's customer address for people inside it."""
    if user["platform_admin"]:
        return
    from tenancy import require_admin

    require_admin(user, organization=True)
    if (
        app["internal"]
        or app["tenant"] != user["tenant"]
        or not run(
            c,
            "SELECT 1 FROM memberships WHERE username=:n AND tenant=:t",
            n=username,
            t=app["tenant"],
        ).first()
        or run(
            c, "SELECT 1 FROM users WHERE name=:n AND role='admin'", n=username
        ).first()
    ):
        denied(user, "access binding")
        raise HTTPException(403, "Outside your delegated access")


def invite(c, user, data: Invite) -> dict:
    app = _app(c, data.app)
    email = data.email.strip().lower()
    if not EMAIL.match(email):
        raise HTTPException(422, "Enter the email address the person signs in with")
    if not run(c, "SELECT 1 FROM users WHERE name=:n", n=data.username).first():
        raise HTTPException(404, "Unknown account")
    may_manage(c, user, app, data.username)
    if run(
        c,
        "SELECT 1 FROM access_links WHERE app=:a AND username=:n",
        a=app["id"],
        n=data.username,
    ).first():
        raise HTTPException(
            409,
            f"{data.username} is already bound at {app['hostname']}. Remove that first.",
        )
    run(
        c,
        "DELETE FROM access_invites WHERE app=:a AND (username=:n OR email=:e)",
        a=app["id"],
        n=data.username,
        e=email,
    )
    run(
        c,
        """INSERT INTO access_invites(app,username,email,created,expires,actor)
        VALUES(:a,:n,:e,:t,:x,:by)""",
        a=app["id"],
        n=data.username,
        e=email,
        t=now(),
        x=now() + INVITE_SECONDS,
        by=user["name"],
    )
    run(
        c,
        "UPDATE users SET email=:e WHERE name=:n AND email=''",
        e=email,
        n=data.username,
    )
    log(
        c,
        user["name"],
        "access invitation",
        f"{data.username} as {email} at {app['hostname']}",
        app["tenant"],
    )
    return {"app": app["id"], "username": data.username, "email": email}


class Approval(BaseModel):
    app: str = Field(pattern=r"^[a-f0-9]{16}$")
    username: str = Field(pattern=r"^[\w.@-]{1,100}$")


def approve(c, user, data: Approval, actor: str | None = None) -> dict:
    """Bind the verified identity an invited person presented. The pending
    identity came from a token Stratum verified for this application."""
    app = _app(c, data.app)
    if user is not None:
        may_manage(c, user, app, data.username)
    row = (
        run(
            c,
            "SELECT email,pending,expires FROM access_invites WHERE app=:a AND username=:n",
            a=app["id"],
            n=data.username,
        )
        .mappings()
        .first()
    )
    if not row or not row["pending"] or row["expires"] <= now():
        raise HTTPException(
            409, "Nothing to approve yet: the person signs in through the address first"
        )
    found = json.loads(row["pending"])
    who = actor or user["name"]
    ident = Identity(
        app=app["id"],
        issuer=issuer(app),
        subject=found["subject"],
        email=found["email"],
        tenant=found.get("tenant"),
        object=found.get("object"),
        groups=(),
        expires=0,
    )
    if linked(c, ident) is not None:
        raise HTTPException(409, "This identity is already bound to an account here")
    run(
        c,
        """INSERT INTO access_links(app,subject,username,email,idp_tenant,idp_object,created,actor)
        VALUES(:a,:s,:n,:e,:t,:o,:made,:by)""",
        a=app["id"],
        s=ident.subject,
        n=data.username,
        e=ident.email,
        t=ident.tenant,
        o=ident.object,
        made=now(),
        by=who,
    )
    run(
        c,
        "DELETE FROM access_invites WHERE app=:a AND username=:n",
        a=app["id"],
        n=data.username,
    )
    log(
        c,
        who,
        "access link",
        f"{data.username} as {ident.email} at {app['hostname']}",
        app["tenant"],
        detail={"entra_object": bool(ident.object)},
    )
    return {"username": data.username, "email": ident.email}


def unlink(c, user, data: Approval, actor: str | None = None):
    app = _app(c, data.app)
    if user is not None:
        may_manage(c, user, app, data.username)
    if app["internal"] and _settings(c)["mode"] == "enforced":
        others = run(
            c,
            """SELECT COUNT(*) FROM access_links l JOIN users u ON u.name=l.username
            WHERE l.app=:a AND u.role='admin' AND u.disabled IS NULL AND u.name<>:n""",
            a=app["id"],
            n=data.username,
        ).scalar_one()
        if not others:
            raise HTTPException(
                409,
                "This is the last Global administrator bound to the internal address while enforced",
            )
    gone = run(
        c,
        "DELETE FROM access_links WHERE app=:a AND username=:n",
        a=app["id"],
        n=data.username,
    ).rowcount
    gone += run(
        c,
        "DELETE FROM access_invites WHERE app=:a AND username=:n",
        a=app["id"],
        n=data.username,
    ).rowcount
    if not gone:
        raise HTTPException(404, "Nothing bound for that account here")
    run(
        c,
        "DELETE FROM sessions WHERE owner=:n AND access_app=:a",
        n=data.username,
        a=app["id"],
    )
    log(
        c,
        actor or user["name"],
        "access unlink",
        f"{data.username} at {app['hostname']}",
        app["tenant"],
    )
    return True


class Mode(BaseModel):
    mode: Literal["off", "access", "enforced"]
    confirm: str = Field(default="", max_length=40)


def readiness(c, request, session_app: str | None) -> dict:
    internal = run(c, "SELECT * FROM access_apps WHERE internal=1").mappings().first()
    operational = bool(internal and internal["status"] == "operational")
    admins = run(
        c,
        """SELECT COUNT(*) FROM access_links l JOIN users u ON u.name=l.username
        WHERE l.app=:a AND u.role='admin' AND u.disabled IS NULL""",
        a=internal["id"] if internal else "",
    ).scalar_one()
    via = bool(internal and session_app == internal["id"])
    return {
        "internal": operational,
        "admins": admins,
        "via_internal": via,
        "ready": operational and admins > 0 and via,
    }


def set_mode(c, user, data: Mode, request, session_app: str | None):
    from tenancy import require_admin

    require_admin(user, platform=True)
    before = _settings(c)["mode"]
    if data.mode == "enforced":
        ready = readiness(c, request, session_app)
        if not ready["internal"]:
            raise HTTPException(
                409, "Make the internal management address operational first"
            )
        if not ready["admins"]:
            raise HTTPException(
                409,
                "Bind at least one Global administrator to the internal address first",
            )
        if not ready["via_internal"]:
            raise HTTPException(
                409,
                "Sign in through the internal management address before enforcing, so you cannot lock yourself out",
            )
        if data.confirm != "ENFORCE":
            raise HTTPException(422, "Type ENFORCE to confirm")
    _write_settings(c, {"mode": data.mode}, user["name"])
    if data.mode == "off":
        run(c, "DELETE FROM sessions WHERE access_ref IS NOT NULL")
    if data.mode == "enforced":
        run(c, "DELETE FROM sessions WHERE access_ref IS NULL")
    log(
        c,
        user["name"],
        "update cloudflare access",
        f"mode {before} → {data.mode}",
        detail={"before": before, "after": data.mode},
    )
    invalidate()
    return True


def public(c, request, session_app: str | None) -> dict:
    current = _settings(c)
    apps = []
    organizations = {r[0]: r[1] for r in run(c, "SELECT id,name FROM organizations")}
    for app in _apps(c):
        app["organization"] = (
            organizations.get(app["tenant"]) if app["tenant"] else None
        )
        app["links"] = [
            dict(r)
            for r in run(
                c,
                """SELECT l.username,l.email,l.idp_object IS NOT NULL AS entra,l.created,
                l.actor,l.last_used,u.role,u.disabled FROM access_links l
                JOIN users u ON u.name=l.username WHERE l.app=:a ORDER BY l.username""",
                a=app["id"],
            ).mappings()
        ]
        app["invites"] = [
            {**dict(r), "pending": json.loads(r["pending"]) if r["pending"] else None}
            for r in run(
                c,
                """SELECT username,email,expires,actor,pending,seen FROM access_invites
                WHERE app=:a AND expires>:t ORDER BY created""",
                a=app["id"],
                t=now(),
            ).mappings()
        ]
        app["keys"] = key_status(app["team_domain"])
        app["logout"] = f"https://{app['hostname']}/cdn-cgi/access/logout"
        apps.append(app)
    warnings = []
    connector = (security.os.getenv("CONNECTOR_HOST") or "").strip().lower()
    for app in apps:
        if connector and connector == app["hostname"]:
            warnings.append(
                f"Stratum Sensors use {connector}, which is also a sign-in address. Stratum never asks "
                "Stratum Sensors for Access, but Cloudflare will: give the path /stratum/ its own Bypass or "
                "Service Auth application, or move Stratum Sensors to their own hostname (api.…)."
            )
    if security.access_settings():
        warnings.append(
            "STRATUM_ACCESS_TEAM and STRATUM_ACCESS_AUD are set on the server. They keep gating the "
            "tunnel while this is off and are ignored once sign-in through Access is on."
        )
    recent = [
        dict(r)
        for r in run(
            c,
            """SELECT stamp,actor,action,subject FROM audit WHERE action LIKE 'access %'
            OR action IN ('login (cloudflare access)','update cloudflare access',
            'add access application','update access application','remove access application',
            'test access application')
            ORDER BY stamp DESC LIMIT 20""",
        ).mappings()
    ]
    return {
        "mode": current["mode"],
        "apps": apps,
        "host": request_host(request),
        "readiness": readiness(c, request, session_app),
        "failures": dict(_failures),
        "last_failure": dict(_last_failure) or None,
        "recent": recent,
        "warnings": warnings,
    }


# --------------------------------------------------------- server console

USAGE = """Cloudflare Access from the server console (docker compose exec api python db.py …):
  --access-status                          mode, addresses, bindings and pending approvals
  --access-mode off|access                 leave enforced mode (emergency recovery)
  --access-internal HOST TEAM AUD [TID]    add or update the internal management address
  --access-invite USERNAME EMAIL [HOST]    invite an account (default: the internal address)
  --access-approve USERNAME [HOST]         bind the identity the invited person signed in with
  --access-unlink USERNAME [HOST]          remove a binding
  --disable-account USERNAME / --enable-account USERNAME"""


def _app_by_host(c, host: str | None) -> dict:
    row = run(
        c,
        "SELECT id FROM access_apps WHERE " + ("hostname=:h" if host else "internal=1"),
        h=(host or "").lower(),
    ).scalar()
    if row is None:
        raise SystemExit(
            "No such address. Add the internal one with --access-internal."
        )
    return _app(c, row)


def cli(args: list[str]) -> int:
    console = {
        "name": "local",
        "platform_admin": True,
        "role": "admin",
        "tenant": "default",
        "scope": "",
    }
    command, rest = args[0], args[1:]
    try:
        with db.engine.begin() as c:
            if command == "--access-status" and not rest:
                print(f"mode {_settings(c)['mode']}")
                for app in _apps(c):
                    print(
                        f"{app['hostname']} · {'internal' if app['internal'] else app['tenant']} · {app['status']}"
                        f" · AUD {'set' if app['audience'] else 'missing'} · tenant {app['entra_tenant'] or '-'}"
                    )
                    for r in run(
                        c,
                        "SELECT username,email FROM access_links WHERE app=:a",
                        a=app["id"],
                    ):
                        print(f"    bound   {r[0]} ← {r[1]}")
                    for r in run(
                        c,
                        "SELECT username,email,pending FROM access_invites WHERE app=:a",
                        a=app["id"],
                    ):
                        print(
                            f"    invited {r[0]} as {r[1]}"
                            + (" · signed in, waiting for approval" if r[2] else "")
                        )
                return 0
            if command == "--access-mode" and rest and rest[0] in ("off", "access"):
                _write_settings(c, {"mode": rest[0]}, "local")
                if rest[0] == "off":
                    run(c, "DELETE FROM sessions WHERE access_ref IS NOT NULL")
                log(
                    c,
                    "local",
                    "update cloudflare access",
                    f"mode {rest[0]} from the server console",
                )
                print(
                    f"Cloudflare Access sign-in is now {rest[0]}. Password sign-in works again on the server's own address."
                )
                return 0
            if command == "--access-internal" and len(rest) in (3, 4):
                existing = run(
                    c, "SELECT id FROM access_apps WHERE internal=1"
                ).scalar()
                data = App(
                    id=existing,
                    hostname=rest[0],
                    team_domain=rest[1],
                    audience=rest[2],
                    entra_tenant=rest[3] if len(rest) == 4 else "",
                )
                made = save_app(c, console, data)
                print(
                    f"Internal management address saved ({made['id']}). Invite yourself next."
                )
                return 0
            if command == "--access-invite" and len(rest) in (2, 3):
                app = _app_by_host(c, rest[2] if len(rest) == 3 else None)
                invite(
                    c, console, Invite(app=app["id"], username=rest[0], email=rest[1])
                )
                print(
                    f"Invited {rest[0]} as {rest[1].lower()} at {app['hostname']}. Open https://{app['hostname']}, "
                    f"sign in with Microsoft 365, then run --access-approve {rest[0]}."
                )
                return 0
            if command == "--access-approve" and len(rest) in (1, 2):
                app = _app_by_host(c, rest[1] if len(rest) == 2 else None)
                done = approve(
                    c, None, Approval(app=app["id"], username=rest[0]), actor="local"
                )
                if app["status"] == "draft":
                    _tested(c, app, f"Verified {done['email']}")
                print(f"{rest[0]} is bound to {done['email']} at {app['hostname']}.")
                return 0
            if command == "--access-unlink" and len(rest) in (1, 2):
                app = _app_by_host(c, rest[1] if len(rest) == 2 else None)
                unlink(
                    c, None, Approval(app=app["id"], username=rest[0]), actor="local"
                )
                print(f"{rest[0]} is no longer bound at {app['hostname']}.")
                return 0
            if command in ("--disable-account", "--enable-account") and len(rest) == 1:
                done = run(
                    c,
                    "UPDATE users SET disabled=:d WHERE name=:n",
                    d=now() if command == "--disable-account" else None,
                    n=rest[0],
                ).rowcount
                if not done:
                    raise SystemExit("Unknown account")
                if command == "--disable-account":
                    run(c, "DELETE FROM sessions WHERE owner=:n", n=rest[0])
                    run(c, "DELETE FROM push_phones WHERE owner=:n", n=rest[0])
                log(c, "local", command.strip("-").replace("-", " "), rest[0])
                print(
                    f"{rest[0]} is {'disabled' if command == '--disable-account' else 'enabled'}."
                )
                return 0
    except HTTPException as exc:
        raise SystemExit(str(exc.detail)) from None
    print(USAGE)
    return 2
