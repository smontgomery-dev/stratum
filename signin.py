"""Staying signed in on a device, and passkeys.

Staying signed in
-----------------
Without it a session ends after 30 minutes without use and after 8 hours. A person can
choose to stay signed in on a device; that session lasts as many days as a Global
administrator allows (``days``, 0 turns it off), and ends after 7 days without use.
Lowering the number shortens the sessions that are already open.

Such a session may look at everything the account may see. Changes follow the old
limits: after 30 minutes without use, or 8 hours after the last proof, it is *locked* and
the first request that changes something answers 403 with ``confirm``. The console
(signin.js) then asks for a passkey, or the password, and sends the request again.
``OPEN`` lists the requests that change nothing on the network and stay possible.

Passkeys
--------
WebAuthn, checked by the ``webauthn`` package. The phone or computer must check the
person (face, fingerprint or PIN), so a passkey counts as both steps of a sign-in. A
passkey works only at the address it was made for. The server keeps public keys only.

Accounts from single sign-on
----------------------------
Their provider decides who may enter, so neither a passkey nor a kept session outlives
the provider's last confirmation (``users.sso_checked``) by more than ``days``. After
that the person signs in with the provider once. On a Cloudflare Access address
Cloudflare signs people in by itself and passkeys are not offered.
"""

import hashlib
import json
import re
import secrets
from urllib.parse import urlsplit

import webauthn
from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, SecretStr
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

import security
from db import now, run
from tenancy import log, require_admin

DAY = 86400
CHOICES = (0, 1, 7, 14, 30, 90)
DEFAULT_DAYS = 14
UNUSED_DAYS = 7
RECENT = 600  # adding a passkey needs a proof this fresh
CHALLENGE = 300
PASSKEYS = 10  # per account
CONFIRM = "Confirm that it is you to make changes."

# Requests a locked session may still send: they read, protect the account, check the
# password themselves, or concern only this person's own alerts.
OPEN = re.compile(
    r"/(logout|login|auth/.+"
    r"|account/(confirm(/options)?|password|mfa/.+|release-seen|sessions/(revoke|end)"
    r"|passkeys/remove)"
    r"|mobile/(acknowledge|phones(/test|/remove)?)"
    r"|audit/export|authentication/log/export"
    r"|impact|search|notes/(about|search)|automations/summary"
    r"|clients/(detail|profile|facts|quarantine/about))"
)


class Confirm(Exception):
    """A locked session tried to change something."""


class Keep(BaseModel):
    model_config = ConfigDict(extra="forbid")
    days: int


class SessionId(BaseModel):
    id: str = Field(pattern=r"^[0-9a-f]{16}$")


class Passkey(BaseModel):
    """What the browser returned, as WebAuthn JSON."""

    model_config = ConfigDict(extra="forbid")
    credential: dict
    keep: bool = False


class NewPasskey(BaseModel):
    model_config = ConfigDict(extra="forbid")
    credential: dict


class PasskeyId(BaseModel):
    id: str = Field(min_length=1, max_length=1400)


class Proof(BaseModel):
    model_config = ConfigDict(extra="forbid")
    password: SecretStr | None = Field(default=None, max_length=512)
    credential: dict | None = None


# ---------------------------------------------------------------- the limit


def days(c) -> int:
    value = run(c, "SELECT value FROM signin_settings WHERE name='days'").scalar()
    return DEFAULT_DAYS if value is None else int(value)


def setting(user, c):
    require_admin(user, platform=True)
    return {
        "days": days(c),
        "choices": CHOICES,
        "unused": UNUSED_DAYS,
        "idle_minutes": security.idle_seconds() // 60,
    }


def save_setting(user, c, data: Keep):
    require_admin(user, platform=True)
    if data.days not in CHOICES:
        raise HTTPException(422, "Choose one of the offered numbers of days.")
    before = days(c)
    run(
        c,
        """INSERT INTO signin_settings(name,value,actor,updated) VALUES('days',:v,:a,:t)
        ON CONFLICT(name) DO UPDATE SET value=:v,actor=:a,updated=:t""",
        v=data.days,
        a=user["name"],
        t=now(),
    )
    log(
        c,
        user["name"],
        "stay signed in",
        "Settings",
        detail={"before": f"{before} days", "after": f"{data.days} days"},
    )
    return setting(user, c)


# ---------------------------------------------------------------- sessions


def lifetime(c, username) -> int:
    """How many seconds a kept session of this account may last from now."""
    limit = days(c) * DAY
    row = run(
        c, "SELECT sso_provider,sso_checked FROM users WHERE name=:n", n=username
    ).first()
    if row and row.sso_provider:
        limit = min(limit, (row.sso_checked or 0) + days(c) * DAY - now())
    return max(0, limit)


def confirmed(c, username) -> bool:
    """Whether the provider of a single sign-on account confirmed it lately enough for
    a passkey to stand in for it. At least a day, also when staying signed in is off."""
    checked = run(c, "SELECT sso_checked FROM users WHERE name=:n", n=username).scalar()
    return bool(checked) and checked > now() - max(1, days(c)) * DAY


def over(c, row, t) -> bool:
    """Whether a kept session has reached a limit. ``row`` has created, seen,
    sso_provider and sso_checked."""
    limit = days(c)
    if t >= (row["created"] or 0) + limit * DAY:
        return True
    if (row["seen"] or 0) < t - min(limit, UNUSED_DAYS) * DAY:
        return True
    return bool(row["sso_provider"]) and t >= (row["sso_checked"] or 0) + limit * DAY


def locked(row, t) -> bool:
    """Whether a kept session must prove who it is before it changes something."""
    return (
        not row["verified"]
        or row["verified"] < t - security.SESSION_SECONDS
        or (row["seen"] or 0) < t - security.idle_seconds()
    )


def device(agent: str) -> str:
    """'iPhone, Safari' from a User-Agent. A label for people, nothing relies on it."""
    systems = (
        ("iPad", "iPad"),
        ("iPhone", "iPhone"),
        ("Android", "Android"),
        ("Mac OS X", "Mac"),
        ("Windows", "Windows"),
        ("CrOS", "Chromebook"),
        ("Linux", "Linux"),
    )
    browsers = (
        ("Edg", "Edge"),
        ("Firefox", "Firefox"),
        ("FxiOS", "Firefox"),
        ("SamsungBrowser", "Samsung Internet"),
        ("CriOS", "Chrome"),
        ("Chrome", "Chrome"),
        ("Safari", "Safari"),
        ("AppleWebKit", "Safari"),
    )
    system = next((name for key, name in systems if key in agent), "")
    browser = next((name for key, name in browsers if key in agent), "")
    return ", ".join(x for x in (system, browser) if x) or "Unknown device"


def sessions(c, username, current):
    """The devices an account is signed in on, this one first."""
    t = now()
    found = []
    for r in run(
        c,
        """SELECT s.token,s.created,s.seen,s.kept,s.label,s.expires,
        u.sso_provider,u.sso_checked FROM sessions s JOIN users u ON u.name=s.owner
        WHERE s.owner=:n AND s.expires>:t ORDER BY s.seen DESC,s.token""",
        n=username,
        t=t,
    ).mappings():
        ended = (
            over(c, r, t)
            if r["kept"]
            else r["seen"] and r["seen"] < t - security.idle_seconds()
        )
        if ended:
            continue  # it is refused, and removed, when it is used again
        found.append(
            {
                "id": r["token"][:16],
                "label": r["label"] or "Unknown device",
                "created": r["created"],
                "seen": r["seen"],
                "kept": bool(r["kept"]),
                "ends": r["expires"],
                "current": r["token"] == current,
            }
        )
    return sorted(found, key=lambda s: not s["current"])


def end_session(c, username, data: SessionId, current):
    """Sign one device out, and stop the alerts of the phone app on it."""
    keys = [
        k
        for (k,) in run(c, "SELECT token FROM sessions WHERE owner=:n", n=username)
        if k.startswith(data.id)
    ]
    if not keys:
        raise HTTPException(404, "That device is already signed out.")
    if current in keys:
        raise HTTPException(409, "Use Log out to sign this device out.")
    phones = 0
    for key in keys:
        run(c, "DELETE FROM sessions WHERE token=:k", k=key)
        phones += run(
            c,
            "DELETE FROM push_phones WHERE owner=:n AND session=:k",
            n=username,
            k=key,
        ).rowcount
    log(c, username, "sign out a device", data.id[:8])
    return {"phones": phones}


def seen_with(c, username, phone, current):
    """The phone app was opened: remember which sign-in this phone uses now."""
    if phone:
        run(
            c,
            """UPDATE push_phones SET session=:k WHERE id=:i AND owner=:n
            AND (session IS NULL OR session<>:k)""",
            k=current,
            i=phone,
            n=username,
        )


# ---------------------------------------------------------------- passkeys


def address(request) -> tuple[str, str]:
    """(relying party id, origin) of the page that asks. The browser sets Origin, and
    the protect middleware has refused every origin that is not this server's."""
    origin = request.headers.get("origin", "").strip().lower()
    parts = urlsplit(origin)
    host = parts.hostname or ""
    if not security.allowed_origin(origin, request.headers.get("host", "")):
        raise HTTPException(400, "Open Stratum in a browser to use a passkey.")
    if (parts.scheme != "https" and host != "localhost") or not re.search(
        r"[a-z]", host.rpartition(".")[2]
    ):
        raise HTTPException(
            409,
            "Passkeys need Stratum at an https:// address with a name, "
            "not an IP address.",
        )
    return host, origin


def _digest(challenge: bytes) -> str:
    return hashlib.sha256(challenge).hexdigest()


def _challenge(c, purpose, rp, owner=None) -> bytes:
    value, t = secrets.token_bytes(32), now()
    run(c, "DELETE FROM passkey_challenges WHERE expires<=:t", t=t)
    run(
        c,
        """INSERT INTO passkey_challenges(digest,purpose,owner,rp,expires)
        VALUES(:d,:p,:o,:r,:e)""",
        d=_digest(value),
        p=purpose,
        o=owner,
        r=rp,
        e=t + CHALLENGE,
    )
    return value


def _spend(c, credential, purpose, rp, owner=None) -> bytes:
    """The challenge the browser answered, usable once and only for what it was for."""
    try:
        client = json.loads(
            base64url_to_bytes(credential["response"]["clientDataJSON"])
        )
        value = base64url_to_bytes(client["challenge"])
    except (KeyError, TypeError, ValueError):
        raise HTTPException(422, "The passkey's answer could not be read.") from None
    spent = run(
        c,
        """DELETE FROM passkey_challenges WHERE digest=:d AND purpose=:p AND rp=:r
        AND expires>:t AND (owner=:o OR (owner IS NULL AND :o=''))""",
        d=_digest(value),
        p=purpose,
        r=rp,
        t=now(),
        o=owner or "",
    ).rowcount
    if not spent:
        raise HTTPException(409, "This took too long. Try again.")
    return value


def _descriptors(c, owner, rp):
    return [
        PublicKeyCredentialDescriptor(id=base64url_to_bytes(i))
        for (i,) in run(
            c, "SELECT id FROM passkeys WHERE owner=:n AND rp=:r", n=owner, r=rp
        )
    ]


def passkeys(c, owner):
    return [
        dict(r) | {"synced": bool(r["synced"])}
        for r in run(
            c,
            """SELECT id,rp,label,synced,created,used FROM passkeys
            WHERE owner=:n ORDER BY created,id""",
            n=owner,
        ).mappings()
    ]


def offered(c) -> bool:
    """Whether the sign-in page shows the passkey button: somebody has one."""
    return bool(run(c, "SELECT 1 FROM passkeys LIMIT 1").first())


def ask(c, request, owner=None):
    """What the browser needs to use a passkey: to sign in, or to confirm ``owner``."""
    rp, _ = address(request)
    mine = _descriptors(c, owner, rp) if owner else None
    if owner and not mine:
        raise HTTPException(404, "You have no passkey for this address.")
    options = webauthn.generate_authentication_options(
        rp_id=rp,
        challenge=_challenge(c, "confirm" if owner else "login", rp, owner),
        timeout=CHALLENGE * 1000,
        allow_credentials=mine,
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    return json.loads(webauthn.options_to_json(options))


def check(c, request, credential, owner=None) -> str | None:
    """The account whose passkey answered, or None. The challenge is spent either way."""
    rp, origin = address(request)
    challenge = _spend(c, credential, "confirm" if owner else "login", rp, owner)
    row = (
        run(
            c,
            """SELECT p.*,u.passkey_handle FROM passkeys p JOIN users u ON u.name=p.owner
            WHERE p.id=:i AND p.rp=:r""",
            i=str(credential.get("id", ""))[:1400],
            r=rp,
        )
        .mappings()
        .first()
    )
    if not row or (owner and row["owner"] != owner):
        return None
    handle = credential["response"].get("userHandle")
    if handle and handle != row["passkey_handle"]:
        return None
    try:
        result = webauthn.verify_authentication_response(
            credential=credential,
            expected_challenge=challenge,
            expected_rp_id=rp,
            expected_origin=origin,
            credential_public_key=base64url_to_bytes(row["public_key"]),
            credential_current_sign_count=row["counter"],
            require_user_verification=True,
        )
    except (WebAuthnException, ValueError, TypeError, KeyError):
        return None
    run(
        c,
        "UPDATE passkeys SET counter=:s,used=:t,synced=:b WHERE id=:i",
        s=result.new_sign_count,
        t=now(),
        b=int(result.credential_backed_up),
        i=row["id"],
    )
    return row["owner"]


def begin(c, request, owner):
    """What the browser needs to make a passkey."""
    rp, _ = address(request)
    mine = _descriptors(c, owner, rp)
    if len(passkeys(c, owner)) >= PASSKEYS:
        raise HTTPException(
            409, f"An account can have {PASSKEYS} passkeys. Remove one first."
        )
    run(
        c,
        "UPDATE users SET passkey_handle=:h WHERE name=:n AND passkey_handle IS NULL",
        h=bytes_to_base64url(secrets.token_bytes(32)),
        n=owner,
    )
    row = run(
        c, "SELECT passkey_handle,display_name FROM users WHERE name=:n", n=owner
    ).one()
    options = webauthn.generate_registration_options(
        rp_id=rp,
        rp_name="Stratum",
        user_id=base64url_to_bytes(row.passkey_handle),
        user_name=owner,
        user_display_name=row.display_name or owner,
        challenge=_challenge(c, "add", rp, owner),
        timeout=CHALLENGE * 1000,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.REQUIRED,
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
        exclude_credentials=mine,
    )
    return json.loads(webauthn.options_to_json(options))


def add(c, request, owner, data: NewPasskey):
    rp, origin = address(request)
    challenge = _spend(c, data.credential, "add", rp, owner)
    try:
        made = webauthn.verify_registration_response(
            credential=data.credential,
            expected_challenge=challenge,
            expected_rp_id=rp,
            expected_origin=origin,
            require_user_verification=True,
        )
    except (WebAuthnException, ValueError, TypeError, KeyError):
        raise HTTPException(
            422, "This passkey could not be checked. Try again."
        ) from None
    label = device(request.headers.get("user-agent", ""))
    run(
        c,
        """INSERT INTO passkeys(id,owner,rp,public_key,counter,label,synced,created)
        VALUES(:i,:o,:r,:k,:s,:l,:b,:t)""",
        i=bytes_to_base64url(made.credential_id),
        o=owner,
        r=rp,
        k=bytes_to_base64url(made.credential_public_key),
        s=made.sign_count,
        l=label,
        b=int(made.credential_backed_up),
        t=now(),
    )
    log(c, owner, "passkey added", label)
    return passkeys(c, owner)


def remove(c, owner, data: PasskeyId):
    row = run(
        c,
        "DELETE FROM passkeys WHERE id=:i AND owner=:n RETURNING label",
        i=data.id,
        n=owner,
    ).first()
    if not row:
        raise HTTPException(404, "This passkey is already removed.")
    log(c, owner, "passkey removed", row.label)
    return passkeys(c, owner)
