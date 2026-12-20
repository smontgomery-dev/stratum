"""Organization email over modern authentication: Google Workspace and Microsoft 365.

Each organization's administrators connect one mailbox that Stratum sends alert and
automation email from, and choose who receives alerts. A site can use its own mailbox
or its own recipients; everything it leaves unset comes from the organization.

No SMTP password is stored. Four ways to connect, all OAuth 2.0:

* Google, service account: a Google Cloud service account with domain-wide delegation
  for https://www.googleapis.com/auth/gmail.send signs a JWT (RFC 7523) as the sender
  and sends through the Gmail API.
* Google, sign in: an administrator signs in to the sending mailbox once (authorization
  code with PKCE). Stratum keeps the refresh token, encrypted.
* Microsoft, app registration: client credentials for Microsoft Graph with the
  application permission Mail.Send. Stratum creates a certificate (recommended) or
  takes a client secret, and sends with POST /users/{sender}/sendMail. Limit the app to
  the sender mailbox with Exchange Online RBAC for Applications.
* Microsoft, sign in: delegated Mail.Send through an administrator's sign-in to the
  sending mailbox (authorization code with PKCE), POST /me/sendMail.

Rows live in mail_settings keyed by (tenant, site); site '' is the organization.
Secrets (private keys, client secrets, refresh tokens) are encrypted with the
installation key and never returned to the browser or written to a log.
"""

import base64
import hashlib
import json
import re
import secrets
import threading
import time
import uuid
from email.message import EmailMessage
from email.utils import formataddr
from urllib.parse import quote, urlencode

import httpx
from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

import db
import events
import tenancy
from db import now, run

EMAIL = re.compile(r"^[^@\s,;<>\"]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,}$")
DIRECTORY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")
CLIENT_ID = re.compile(r"^[A-Za-z0-9._-]{1,200}$")
FLOW_SECONDS = 600
MAX_RECIPIENTS = 20

GOOGLE_TOKEN = "https://oauth2.googleapis.com/token"
GOOGLE_AUTH = "https://accounts.google.com/o/oauth2/v2/auth"
GMAIL_SEND = "https://gmail.googleapis.com/gmail/v1/users/me/messages/send"
GMAIL_SCOPE = "https://www.googleapis.com/auth/gmail.send"
MS_LOGIN = "https://login.microsoftonline.com"
GRAPH = "https://graph.microsoft.com/v1.0"
GRAPH_DELEGATED = (
    "offline_access openid email "
    "https://graph.microsoft.com/Mail.Send https://graph.microsoft.com/User.Read"
)

METHODS = {
    "google": ("service", "oauth"),
    "microsoft": ("app", "oauth"),
}
LABELS = {
    ("google", "service"): "Google Workspace · service account",
    ("google", "oauth"): "Google · signed-in mailbox",
    ("microsoft", "app"): "Microsoft 365 · app registration",
    ("microsoft", "oauth"): "Microsoft 365 · signed-in mailbox",
}

# Tests replace this with httpx.MockTransport.
transport = None
_tokens: dict[tuple, tuple[str, float]] = {}
_lock = threading.Lock()


class MailError(Exception):
    """A delivery problem that is safe to show an administrator."""


def _client():
    return httpx.Client(timeout=15, transport=transport, follow_redirects=False)


def _loads(value, default=None):
    try:
        return json.loads(value) if value else default
    except (TypeError, ValueError):
        return default


def _seal(value: dict) -> str:
    return db.vault().encrypt(json.dumps(value).encode()).decode()


def _open(value) -> dict:
    if not value:
        return {}
    try:
        return json.loads(db.vault().decrypt(value.encode()).decode())
    except Exception:  # noqa: BLE001 - a key change leaves the secret unreadable
        return {}


def _b64url(raw) -> str:
    raw = raw if isinstance(raw, bytes) else json.dumps(raw).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def clean_recipients(values) -> list[str]:
    out = sorted({v.strip().lower() for v in values if v and v.strip()})
    if len(out) > MAX_RECIPIENTS:
        raise HTTPException(422, f"Enter at most {MAX_RECIPIENTS} addresses")
    bad = [v for v in out if not EMAIL.match(v)]
    if bad:
        raise HTTPException(422, f"Not an email address: {bad[0][:80]}")
    return out


# ================================================================ access


def _can_org(user) -> bool:
    return user["level"] in ("global", "organization")


def _check(c, user, site: str):
    """Organization rows need organization administrators; a site row needs an
    administrator of that site (organization administrators manage every site)."""
    tenancy.require_admin(user)
    if not site:
        if not _can_org(user):
            tenancy.denied(user, "organization email")
            raise HTTPException(
                403, "Organization administrators manage the organization mailbox"
            )
        return
    if user["scope"] and user["scope"] != site:
        tenancy.denied(user, "site email")
        raise HTTPException(403, "Site unavailable")
    if not run(
        c,
        "SELECT 1 FROM sites WHERE tenant=:t AND name=:s",
        t=user["tenant"],
        s=site,
    ).first():
        raise HTTPException(404, "Site unavailable")


def _row(c, tenant, site):
    return (
        run(
            c,
            "SELECT * FROM mail_settings WHERE tenant=:t AND site=:s",
            t=tenant,
            s=site,
        )
        .mappings()
        .first()
    )


def _upsert(c, user, site, **fields):
    current = _row(c, user["tenant"], site)
    values = dict(current or {}) | fields | {"updated": now(), "actor": user["name"]}
    values.update(tenant=user["tenant"], site=site)
    defaults = {
        "provider": None,
        "method": None,
        "sender": "",
        "display": "",
        "config": "{}",
        "secret": None,
        "recipients": None,
        "status": "incomplete",
        "problem": None,
        "checked": None,
        "sent": None,
    }
    values = defaults | values
    if site and not values["provider"] and values["recipients"] is None:
        run(
            c,
            "DELETE FROM mail_settings WHERE tenant=:t AND site=:s",
            t=user["tenant"],
            s=site,
        )
        return
    run(
        c,
        "DELETE FROM mail_settings WHERE tenant=:t AND site=:s",
        t=user["tenant"],
        s=site,
    )
    run(
        c,
        """INSERT INTO mail_settings(tenant,site,provider,method,sender,display,config,
        secret,recipients,status,problem,checked,sent,updated,actor)
        VALUES(:tenant,:site,:provider,:method,:sender,:display,:config,:secret,
        :recipients,:status,:problem,:checked,:sent,:updated,:actor)""",
        **values,
    )


# ================================================================ views


def _sender_view(row) -> dict | None:
    if not row or not row["provider"]:
        return None
    config = _loads(row["config"], {})
    secret = _open(row["secret"])
    out = {
        "provider": row["provider"],
        "method": row["method"],
        "label": LABELS.get((row["provider"], row["method"]), row["provider"]),
        "sender": row["sender"],
        "display": row["display"],
        "status": row["status"],
        "problem": row["problem"],
        "checked": row["checked"],
        "sent": row["sent"],
        "updated": row["updated"],
        "actor": row["actor"],
        "directory": config.get("directory", ""),
        "client_id": config.get("client_id", ""),
        "client_email": config.get("client_email", ""),
        "credential": config.get("credential", ""),
        "secret_set": bool(
            secret.get("client_secret")
            or secret.get("private_key")
            or secret.get("key")
        ),
        "connected": bool(secret.get("refresh_token")),
    }
    if config.get("certificate"):
        out["certificate"] = config["certificate"]
        out["certificate_thumbprint"] = config.get("thumbprint", "")
        out["certificate_expires"] = config.get("certificate_expires")
    return out


def _recipients(row):
    return (
        None if not row or row["recipients"] is None else _loads(row["recipients"], [])
    )


def view(user, request=None):
    tenancy.require_admin(user)
    import sso

    with db.engine.connect() as c:
        rows = {
            r["site"]: r
            for r in run(
                c,
                "SELECT * FROM mail_settings WHERE tenant=:t",
                t=user["tenant"],
            ).mappings()
        }
        sites = [
            s
            for (s,) in run(
                c,
                "SELECT name FROM sites WHERE tenant=:t ORDER BY name",
                t=user["tenant"],
            )
            if not user["scope"] or s == user["scope"]
        ]
    org = rows.get("")
    return {
        "can_organization": _can_org(user),
        "redirect_uri": (sso.base_url(request) if request else "")
        + "/mail/oauth/callback",
        "organization": {
            "sender": _sender_view(org),
            "recipients": _recipients(org) or [],
        },
        "sites": [
            {
                "site": s,
                "sender": _sender_view(rows.get(s)),
                "recipients": _recipients(rows.get(s)),
                "effective_sender": (
                    _sender_view(rows.get(s)) or _sender_view(org) or {}
                ).get("sender", ""),
                "effective_recipients": (
                    _recipients(rows.get(s))
                    if _recipients(rows.get(s)) is not None
                    else _recipients(org) or []
                ),
            }
            for s in sites
        ],
    }


# ================================================================ save


class Sender(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    site: str = Field(default="", max_length=120)
    provider: str = Field(default="", pattern="^(|google|microsoft)$")
    method: str = Field(default="", pattern="^(|service|app|oauth)$")
    sender: str = Field(default="", max_length=254)
    display: str = Field(default="", max_length=80)
    directory: str = Field(default="", max_length=253)
    client_id: str = Field(default="", max_length=200)
    client_secret: str = Field(default="", max_length=2000)
    credential: str = Field(default="", pattern="^(|certificate|secret)$")
    service_key: str = Field(default="", max_length=10000)
    new_certificate: bool = False


class Recipients(BaseModel):
    site: str = Field(default="", max_length=120)
    # None: a site uses the organization's recipients.
    recipients: list[str] | None = Field(default=None, max_length=MAX_RECIPIENTS * 2)


class Test(BaseModel):
    site: str = Field(default="", max_length=120)
    to: str = Field(default="", max_length=254)


class Connect(BaseModel):
    site: str = Field(default="", max_length=120)


def _service_key(text: str) -> dict:
    try:
        data = json.loads(text)
    except ValueError:
        raise HTTPException(
            422, "Paste the whole service account key file (JSON)"
        ) from None
    if not isinstance(data, dict) or data.get("type") != "service_account":
        raise HTTPException(422, "This is not a Google service account key")
    for field in ("client_email", "private_key", "private_key_id", "client_id"):
        if not isinstance(data.get(field), str) or not data[field]:
            raise HTTPException(422, f"The key file has no {field}")
    if not EMAIL.match(data["client_email"]):
        raise HTTPException(422, "The key file has no valid client_email")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    try:
        key = serialization.load_pem_private_key(data["private_key"].encode(), None)
    except (ValueError, TypeError):
        raise HTTPException(422, "The key file's private key is unreadable") from None
    if not isinstance(key, rsa.RSAPrivateKey):
        raise HTTPException(422, "Google service account keys are RSA keys")
    return data


def _certificate(name: str) -> tuple[str, str, str, int]:
    """(private key, certificate, SHA-1 thumbprint as Entra shows it, expiry)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    import sso

    key, cert = sso._make_certificate(name)
    parsed = x509.load_pem_x509_certificate(cert.encode())
    der = parsed.public_bytes(serialization.Encoding.DER)
    thumb = hashlib.sha1(der, usedforsecurity=False).hexdigest().upper()
    return key, cert, thumb, int(parsed.not_valid_after_utc.timestamp())


def save_sender(user, data: Sender):
    site = data.site
    with db.engine.begin() as c:
        _check(c, user, site)
        current = _row(c, user["tenant"], site)
        if not data.provider:
            if not current or not current["provider"]:
                return view(user)
            _upsert(
                c,
                user,
                site,
                provider=None,
                method=None,
                sender="",
                display="",
                config="{}",
                secret=None,
                status="incomplete",
                problem=None,
                checked=None,
            )
            tenancy.audit(
                c, user, "Email mailbox removed", site or "organization", site or None
            )
            _forget(user["tenant"], site)
            return {"saved": True}
        if data.method not in METHODS[data.provider]:
            raise HTTPException(422, "Choose how Stratum signs in to this provider")
        same = bool(
            current
            and current["provider"] == data.provider
            and current["method"] == data.method
        )
        old_config = _loads(current["config"], {}) if same else {}
        old_secret = _open(current["secret"]) if same else {}
        sender = data.sender.lower()
        if sender and not EMAIL.match(sender):
            raise HTTPException(422, "Enter the sending mailbox's email address")
        config: dict = {}
        secret: dict = {}
        if data.provider == "google" and data.method == "service":
            if data.service_key:
                key = _service_key(data.service_key)
                config = {
                    "client_email": key["client_email"],
                    "client_id": key["client_id"],
                    "key_id": key["private_key_id"],
                }
                secret = {"private_key": key["private_key"]}
            elif old_secret.get("private_key"):
                config, secret = old_config, old_secret
            else:
                raise HTTPException(422, "Paste the service account key file")
            if not sender:
                raise HTTPException(
                    422, "Enter the Workspace mailbox the service account sends as"
                )
        else:
            if not CLIENT_ID.match(data.client_id or ""):
                raise HTTPException(422, "Enter the application (client) ID")
            config["client_id"] = data.client_id
            if data.provider == "microsoft":
                directory = data.directory or (
                    "organizations" if data.method == "oauth" else ""
                )
                if not DIRECTORY.match(directory):
                    raise HTTPException(
                        422, "Enter the directory (tenant) ID or its primary domain"
                    )
                if data.method == "app" and directory.lower() in (
                    "common",
                    "organizations",
                    "consumers",
                ):
                    raise HTTPException(
                        422, "An app registration needs your own directory (tenant) ID"
                    )
                config["directory"] = directory
            credential = (
                (data.credential or old_config.get("credential") or "certificate")
                if data.provider == "microsoft" and data.method == "app"
                else "secret"
            )
            config["credential"] = credential
            if credential == "certificate":
                if old_secret.get("key") and not data.new_certificate:
                    secret["key"] = old_secret["key"]
                    for k in ("certificate", "thumbprint", "certificate_expires"):
                        config[k] = old_config.get(k)
                else:
                    key, cert, thumb, expires = _certificate(
                        f"mail {user['tenant'][:12]} {site or 'organization'}"[:60]
                    )
                    secret["key"] = key
                    config |= {
                        "certificate": cert,
                        "thumbprint": thumb,
                        "certificate_expires": expires,
                    }
            else:
                value = data.client_secret or (
                    old_secret.get("client_secret")
                    if old_config.get("client_id") == data.client_id
                    else ""
                )
                if not value:
                    raise HTTPException(422, "Enter the client secret")
                secret["client_secret"] = value
            if data.method == "oauth":
                if (
                    old_secret.get("refresh_token")
                    and old_config.get("client_id") == config["client_id"]
                    and old_config.get("directory") == config.get("directory")
                ):
                    secret["refresh_token"] = old_secret["refresh_token"]
                    sender = current["sender"]
                elif not sender:
                    sender = ""
            elif not sender:
                raise HTTPException(422, "Enter the mailbox Stratum sends from")
        status = (
            "connect"
            if data.method == "oauth" and not secret.get("refresh_token")
            else "untested"
        )
        _upsert(
            c,
            user,
            site,
            provider=data.provider,
            method=data.method,
            sender=sender,
            display=data.display,
            config=json.dumps(config),
            secret=_seal(secret),
            status=status,
            problem=None,
            checked=None,
        )
        tenancy.audit(
            c,
            user,
            "Email mailbox saved",
            f"{LABELS[(data.provider, data.method)]} {sender}".strip(),
            site or None,
        )
    _forget(user["tenant"], site)
    return {"saved": True}


def save_recipients(user, data: Recipients):
    site = data.site
    if data.recipients is None and not site:
        data.recipients = []
    value = None if data.recipients is None else clean_recipients(data.recipients)
    with db.engine.begin() as c:
        _check(c, user, site)
        _upsert(
            c,
            user,
            site,
            recipients=None if value is None else json.dumps(value),
        )
        tenancy.audit(
            c,
            user,
            "Alert email recipients saved",
            "organization's recipients" if value is None else f"{len(value)} addresses",
            site or None,
        )
    return {"saved": True}


def rename_site(c, tenant, old, new):
    """Keep a site's mailbox when the site is renamed."""
    run(
        c,
        "UPDATE mail_settings SET site=:n WHERE tenant=:t AND site=:o",
        t=tenant,
        o=old,
        n=new,
    )


# ================================================================ resolve


def effective(c, tenant, site=None):
    """(sender row, recipients) for a site, falling back to the organization."""
    org = _row(c, tenant, "")
    own = _row(c, tenant, site) if site else None
    sender = (
        own if own and own["provider"] else org if org and org["provider"] else None
    )
    recipients = _recipients(own)
    if recipients is None:
        recipients = _recipients(org) or []
    return (dict(sender) if sender else None), recipients


# ================================================================ tokens


def _forget(tenant, site):
    with _lock:
        for key in [k for k in _tokens if k[0] == tenant and k[1] == site]:
            _tokens.pop(key, None)


def _oauth_error(response, provider) -> MailError:
    try:
        body = response.json()
    except ValueError:
        body = {}
    code = body.get("error") if isinstance(body.get("error"), str) else ""
    text = str(body.get("error_description") or "")
    who = "Google" if provider == "google" else "Microsoft"
    friendly = {
        "invalid_client": f"{who} refused the application's credentials. Check the client ID and secret or certificate.",
        "unauthorized_client": (
            "Google refused the service account. Add its client ID under Domain-wide "
            "delegation with the gmail.send scope."
            if provider == "google"
            else "Microsoft refused the application. Check that it is enabled and consented."
        ),
        "invalid_grant": f"{who} no longer accepts the saved sign-in. Connect the mailbox again."
        if provider == "google"
        else "Microsoft no longer accepts the saved sign-in. Connect the mailbox again.",
        "access_denied": f"{who} denied access.",
    }
    if provider == "microsoft":
        aadsts = re.search(r"AADSTS(\d+)", text)
        if aadsts:
            known = {
                "700016": "Microsoft does not know this application ID in that directory.",
                "7000215": "The client secret is wrong. Copy its value, not its ID.",
                "7000222": "The client secret has expired. Create a new one.",
                "700027": "Microsoft does not recognize the certificate. Upload Stratum's certificate to the app registration.",
                "90002": "Microsoft cannot find that directory (tenant).",
                "65001": "Admin consent has not been granted for this application.",
                "50173": "The saved sign-in was revoked. Connect the mailbox again.",
                "700082": "The saved sign-in expired after a long time unused. Connect the mailbox again.",
            }
            if aadsts.group(1) in known:
                return MailError(known[aadsts.group(1)])
            return MailError(
                f"Microsoft refused the sign-in (AADSTS{aadsts.group(1)})."
            )
    return MailError(
        friendly.get(code)
        or f"{who} refused the sign-in ({code or response.status_code})."
    )


def _post_token(provider, url, form):
    try:
        with _client() as http:
            response = http.post(url, data=form, headers={"accept": "application/json"})
    except httpx.HTTPError as exc:
        raise MailError(
            f"Could not reach {'Google' if provider == 'google' else 'Microsoft'} ({type(exc).__name__})"
        ) from None
    if response.status_code != 200:
        raise _oauth_error(response, provider)
    try:
        data = response.json()
    except ValueError:
        raise MailError("The sign-in service sent an unreadable answer") from None
    if not data.get("access_token"):
        raise MailError("The sign-in service sent no access token")
    return data


def _google_assertion(config, secret, sender):
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding

    key = serialization.load_pem_private_key(secret["private_key"].encode(), None)
    t = int(time.time())
    header = {"alg": "RS256", "typ": "JWT", "kid": config.get("key_id", "")}
    claims = {
        "iss": config["client_email"],
        "sub": sender,
        "scope": GMAIL_SCOPE,
        "aud": GOOGLE_TOKEN,
        "iat": t,
        "exp": t + 3600,
    }
    signing = f"{_b64url(header)}.{_b64url(claims)}"
    signature = key.sign(signing.encode(), padding.PKCS1v15(), hashes.SHA256())
    return f"{signing}.{_b64url(signature)}"


def _token_form(row, config, secret):
    provider, method = row["provider"], row["method"]
    if provider == "google" and method == "service":
        return GOOGLE_TOKEN, {
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": _google_assertion(config, secret, row["sender"]),
        }
    if provider == "google":
        if not secret.get("refresh_token"):
            raise MailError("Connect the mailbox: sign in with Google first")
        return GOOGLE_TOKEN, {
            "grant_type": "refresh_token",
            "refresh_token": secret["refresh_token"],
            "client_id": config["client_id"],
            "client_secret": secret.get("client_secret", ""),
        }
    url = f"{MS_LOGIN}/{config['directory']}/oauth2/v2.0/token"
    form = {"client_id": config["client_id"]}
    if method == "app":
        form |= {
            "grant_type": "client_credentials",
            "scope": "https://graph.microsoft.com/.default",
        }
    else:
        if not secret.get("refresh_token"):
            raise MailError("Connect the mailbox: sign in with Microsoft first")
        form |= {
            "grant_type": "refresh_token",
            "refresh_token": secret["refresh_token"],
            "scope": GRAPH_DELEGATED,
        }
    if config.get("credential") == "certificate":
        import sso

        if not secret.get("key"):
            raise MailError(
                "The certificate's private key is missing. Create a new certificate."
            )
        form |= {
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": sso.client_assertion(
                secret["key"], config["certificate"], config["client_id"], url
            ),
        }
    else:
        form["client_secret"] = secret.get("client_secret", "")
    return url, form


def access_token(row) -> str:
    key = (row["tenant"], row["site"], row["updated"], row["provider"], row["method"])
    with _lock:
        cached = _tokens.get(key)
    if cached and cached[1] > time.time() + 60:
        return cached[0]
    config = _loads(row["config"], {})
    secret = _open(row["secret"])
    if not secret:
        raise MailError(
            "The saved credentials are unreadable. Set up the mailbox again."
        )
    url, form = _token_form(row, config, secret)
    data = _post_token(row["provider"], url, form)
    rotated = data.get("refresh_token")
    if rotated and rotated != secret.get("refresh_token") and row["method"] == "oauth":
        # Microsoft rotates refresh tokens; keep the newest one.
        secret["refresh_token"] = rotated
        with db.engine.begin() as c:
            run(
                c,
                "UPDATE mail_settings SET secret=:s WHERE tenant=:t AND site=:site AND updated=:u",
                s=_seal(secret),
                t=row["tenant"],
                site=row["site"],
                u=row["updated"],
            )
    expires = time.time() + max(60, min(int(data.get("expires_in") or 3600), 3600))
    with _lock:
        _tokens[key] = (data["access_token"], expires)
    return data["access_token"]


# ================================================================ send


def _graph_error(response) -> MailError:
    try:
        error = response.json().get("error") or {}
    except ValueError:
        error = {}
    code = str(error.get("code") or "")
    known = {
        "ErrorAccessDenied": "Microsoft denied sending as this mailbox. Grant Mail.Send and include the mailbox in the app's Exchange scope.",
        "AccessDenied": "Microsoft denied sending as this mailbox. Grant Mail.Send and include the mailbox in the app's Exchange scope.",
        "ErrorInvalidUser": "Microsoft 365 has no mailbox with this address.",
        "ResourceNotFound": "Microsoft 365 has no mailbox with this address.",
        "MailboxNotEnabledForRESTAPI": "This mailbox is not in Exchange Online.",
        "ErrorSendAsDenied": "This account may not send as that address.",
        "InvalidAuthenticationToken": "Microsoft refused the access token.",
        "ErrorQuotaExceeded": "The sending mailbox is full.",
        "ErrorExceededMessageLimit": "Too many recipients for Microsoft 365.",
    }
    if response.status_code == 429:
        return MailError("Microsoft 365 is throttling this mailbox. Stratum retries.")
    return MailError(
        known.get(code)
        or f"Microsoft Graph refused the message ({code or response.status_code})."
    )


def _gmail_error(response) -> MailError:
    try:
        error = response.json().get("error") or {}
    except ValueError:
        error = {}
    status = str(error.get("status") or "")
    reason = ""
    for item in error.get("errors") or []:
        reason = str(item.get("reason") or "")
    if reason == "accessNotConfigured" or "has not been used" in str(
        error.get("message", "")
    ):
        return MailError("Turn on the Gmail API in the Google Cloud project.")
    if response.status_code == 429:
        return MailError("Gmail is rate limiting this mailbox. Stratum retries.")
    if response.status_code == 400 and reason == "failedPrecondition":
        return MailError(
            "Gmail refused: the mailbox is not a Gmail-enabled Workspace user."
        )
    if response.status_code in (401, 403):
        return MailError(
            "Gmail denied sending as this mailbox. Check the gmail.send scope."
        )
    return MailError(f"Gmail refused the message ({status or response.status_code}).")


def compose(row, recipients, subject, body) -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = formataddr((row.get("display") or "Stratum", row["sender"]))
    msg["To"] = ", ".join(recipients)
    msg["Subject"] = subject
    msg["Message-ID"] = f"<{uuid.uuid4().hex}@stratum>"
    msg.set_content(body)
    return msg


def send(row, recipients, subject, body):
    """Send one message through the row's provider. Raises MailError."""
    if not row or not row.get("provider"):
        raise MailError("No mailbox is set up for this organization")
    if not row.get("sender"):
        raise MailError("Sign in to the mailbox first (Sign in to mailbox)")
    recipients = [r for r in recipients if EMAIL.match(r)]
    if not recipients:
        raise MailError("No alert email recipients are set")
    token = access_token(row)
    headers = {"authorization": f"Bearer {token}", "content-type": "application/json"}
    try:
        with _client() as http:
            if row["provider"] == "google":
                raw = base64.urlsafe_b64encode(
                    compose(row, recipients, subject, body).as_bytes()
                ).decode()
                response = http.post(GMAIL_SEND, json={"raw": raw}, headers=headers)
                if response.status_code != 200:
                    raise _gmail_error(response)
            else:
                who = (
                    "/me"
                    if row["method"] == "oauth"
                    else "/users/" + quote(row["sender"], safe="@.")
                )
                message = {
                    "subject": subject,
                    "body": {"contentType": "Text", "content": body},
                    "toRecipients": [
                        {"emailAddress": {"address": r}} for r in recipients
                    ],
                }
                if row["method"] == "app":
                    message["from"] = {
                        "emailAddress": {
                            "address": row["sender"],
                            "name": row.get("display") or "Stratum",
                        }
                    }
                response = http.post(
                    f"{GRAPH}{who}/sendMail",
                    json={"message": message, "saveToSentItems": False},
                    headers=headers,
                )
                if response.status_code != 202:
                    if response.status_code == 401:
                        _forget(row["tenant"], row["site"])
                    raise _graph_error(response)
    except httpx.HTTPError as exc:
        raise MailError(
            f"Could not reach the mail service ({type(exc).__name__})"
        ) from None
    _mark(row, None)


def _mark(row, problem):
    with db.engine.begin() as c:
        run(
            c,
            "UPDATE mail_settings SET status=:st,problem=:p,checked=:n"
            + (",sent=:n" if problem is None else "")
            + " WHERE tenant=:t AND site=:s AND updated=:u",
            st="ready"
            if problem is None
            else "connect"
            if row.get("status") == "connect"
            else "failing",
            p=problem,
            n=now(),
            t=row["tenant"],
            s=row["site"],
            u=row["updated"],
        )


def deliver(tenant, site, subject, body, recipients=None):
    """Send to the site's (or organization's) alert recipients, or to ``recipients``.
    Returns True when sent, False when no mailbox is set up. Raises MailError."""
    with db.engine.connect() as c:
        row, default = effective(c, tenant, site)
    if not row:
        return False
    try:
        send(row, recipients if recipients is not None else default, subject, body)
    except MailError as exc:
        _mark(row, str(exc))
        raise
    return True


def test(user, data: Test):
    site = data.site
    with db.engine.connect() as c:
        _check(c, user, site)
        row, recipients = effective(c, user["tenant"], site or None)
    if data.to:
        recipients = clean_recipients([data.to])
    if not row:
        raise HTTPException(409, "Set up a mailbox first")
    where = f"site {site}" if site else "the organization"
    try:
        send(
            row,
            recipients,
            "Stratum test email",
            f"This is a test email from Stratum, sent by {user['name']} for {where}.\n\n"
            f"Alerts and automations will be delivered from {row['sender']} "
            f"({LABELS.get((row['provider'], row['method']), row['provider'])}).",
        )
    except MailError as exc:
        _mark(row, str(exc))
        events.emit(
            "alert.failed",
            "Test email failed",
            channel="email",
            kind="test",
            tenant=user["tenant"],
            site=site,
            error=str(exc)[:160],
        )
        with db.engine.begin() as c:
            tenancy.audit(c, user, "Test email failed", str(exc)[:120], site or None)
        return {"sent": False, "problem": str(exc)}
    with db.engine.begin() as c:
        tenancy.audit(
            c, user, "Test email sent", f"{len(recipients)} recipients", site or None
        )
    return {"sent": True, "recipients": len(recipients)}


# ================================================================ sign-in flows


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def start(user, data: Connect, request):
    """Start the sign-in to the sending mailbox. Returns the provider's address,
    which the console opens in a new tab."""
    import sso

    site = data.site
    with db.engine.begin() as c:
        _check(c, user, site)
        row = _row(c, user["tenant"], site)
        if not row or row["method"] != "oauth":
            raise HTTPException(409, "Save a sign-in mailbox first")
        config = _loads(row["config"], {})
        secret = _open(row["secret"])
        if not secret.get("client_secret"):
            raise HTTPException(409, "Enter the client secret first")
        state = secrets.token_urlsafe(32)
        verifier = secrets.token_urlsafe(48)
        redirect = sso.base_url(request) + "/mail/oauth/callback"
        run(c, "DELETE FROM mail_oauth_flows WHERE expires<:n", n=now())
        run(
            c,
            """INSERT INTO mail_oauth_flows(handle,tenant,site,actor,verifier,redirect,expires)
            VALUES(:h,:t,:s,:a,:v,:r,:e)""",
            h=_hash(state),
            t=user["tenant"],
            s=site,
            a=user["name"],
            v=_seal({"verifier": verifier, "updated": row["updated"]}),
            r=redirect,
            e=now() + FLOW_SECONDS,
        )
    challenge = _b64url(hashlib.sha256(verifier.encode()).digest())
    params = {
        "client_id": config["client_id"],
        "redirect_uri": redirect,
        "response_type": "code",
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    if row["sender"]:
        params["login_hint"] = row["sender"]
    if row["provider"] == "google":
        params |= {
            "scope": f"openid email {GMAIL_SCOPE}",
            "access_type": "offline",
            "prompt": "consent",
        }
        url = GOOGLE_AUTH
    else:
        params |= {
            "scope": GRAPH_DELEGATED,
            "response_mode": "query",
            "prompt": "select_account",
        }
        url = f"{MS_LOGIN}/{config['directory']}/oauth2/v2.0/authorize"
    return {"url": url + "?" + urlencode(params)}


def _id_token_email(token: str) -> str:
    # Received straight from Google's token endpoint over TLS (OpenID Connect
    # Core 3.1.3.7), so the signature check is not needed to read the address.
    try:
        payload = token.split(".")[1]
        claims = json.loads(
            base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
        )
    except (IndexError, ValueError):
        return ""
    if claims.get("email_verified") is False:
        return ""
    return str(claims.get("email") or "").lower()


def callback(params) -> tuple[bool, str]:
    """Finish a mailbox sign-in. Returns (ok, message) for the small result page."""
    state = params.get("state") or ""
    if not state or len(state) > 200:
        return (
            False,
            "This sign-in link is incomplete. Start again from Alerts › Email.",
        )
    with db.engine.begin() as c:
        flow = (
            run(
                c,
                "DELETE FROM mail_oauth_flows WHERE handle=:h RETURNING *",
                h=_hash(state),
            )
            .mappings()
            .first()
        )
    if not flow or flow["expires"] < now():
        return (
            False,
            "This sign-in expired or was already used. Start again from Alerts › Email.",
        )
    if params.get("error"):
        code = str(params.get("error"))[:60]
        return False, (
            "The mailbox owner declined access."
            if code == "access_denied"
            else f"The provider refused the sign-in ({code})."
        )
    code = params.get("code") or ""
    if not code:
        return False, "The provider sent no sign-in code. Start again."
    with db.engine.connect() as c:
        row = _row(c, flow["tenant"], flow["site"])
    stored = _open(flow["verifier"])
    if not row or row["method"] != "oauth" or row["updated"] != stored.get("updated"):
        return False, "The mailbox settings changed during the sign-in. Start again."
    config = _loads(row["config"], {})
    secret = _open(row["secret"])
    form = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": flow["redirect"],
        "client_id": config["client_id"],
        "client_secret": secret.get("client_secret", ""),
        "code_verifier": stored.get("verifier", ""),
    }
    if row["provider"] == "google":
        url = GOOGLE_TOKEN
    else:
        url = f"{MS_LOGIN}/{config['directory']}/oauth2/v2.0/token"
        form["scope"] = GRAPH_DELEGATED
    try:
        data = _post_token(row["provider"], url, form)
        if not data.get("refresh_token"):
            raise MailError(
                "The provider sent no refresh token. Remove Stratum's access in the "
                "account's security settings and connect again."
            )
        scopes = str(data.get("scope") or "")
        if row["provider"] == "google":
            mailbox = _id_token_email(data.get("id_token", ""))
            if scopes and GMAIL_SCOPE not in scopes.split():
                raise MailError("Allow Stratum to send email when Google asks.")
        else:
            with _client() as http:
                me = http.get(
                    f"{GRAPH}/me",
                    params={"$select": "mail,userPrincipalName"},
                    headers={"authorization": f"Bearer {data['access_token']}"},
                )
            if me.status_code != 200:
                raise _graph_error(me)
            info = me.json()
            mailbox = str(
                info.get("mail") or info.get("userPrincipalName") or ""
            ).lower()
        if not EMAIL.match(mailbox):
            raise MailError("Could not read the signed-in mailbox's address.")
    except MailError as exc:
        return False, str(exc)
    except httpx.HTTPError as exc:
        return False, f"Could not reach the provider ({type(exc).__name__})."
    secret["refresh_token"] = data["refresh_token"]
    stamp = now()
    with db.engine.begin() as c:
        changed = run(
            c,
            """UPDATE mail_settings SET secret=:s,sender=:m,status='untested',problem=NULL,
            updated=:n,actor=:a WHERE tenant=:t AND site=:site AND updated=:u""",
            s=_seal(secret),
            m=mailbox,
            n=stamp,
            a=flow["actor"],
            t=flow["tenant"],
            site=flow["site"],
            u=row["updated"],
        ).rowcount
        if not changed:
            return (
                False,
                "The mailbox settings changed during the sign-in. Start again.",
            )
        tenancy.log(
            c,
            flow["actor"],
            "Email mailbox connected",
            mailbox,
            flow["tenant"],
            flow["site"] or None,
        )
    _forget(flow["tenant"], flow["site"])
    return (
        True,
        f"Stratum will send alert email from {mailbox}. You can close this tab and send a test email.",
    )


def keep_alive():
    """Refresh each signed-in mailbox about once a day, so an idle refresh token
    does not lapse and a revoked one shows on the Alerts page before an alert."""
    with db.engine.connect() as c:
        rows = [
            dict(r)
            for r in run(
                c,
                """SELECT * FROM mail_settings WHERE method='oauth' AND provider IS NOT NULL
                AND (checked IS NULL OR checked<:t) AND status<>'connect'""",
                t=now() - 86400,
            ).mappings()
        ]
    for row in rows:
        try:
            _forget(row["tenant"], row["site"])
            access_token(row)
        except MailError as exc:
            _mark_checked(row, str(exc))
        else:
            _mark_checked(row, None)


def _mark_checked(row, problem):
    if problem is None:
        status = "untested" if row["status"] == "failing" else row["status"]
    else:
        status = "failing"
    with db.engine.begin() as c:
        run(
            c,
            """UPDATE mail_settings SET checked=:n,problem=:p,status=:st
            WHERE tenant=:t AND site=:s AND updated=:u""",
            n=now(),
            p=problem,
            st=status,
            t=row["tenant"],
            s=row["site"],
            u=row["updated"],
        )
