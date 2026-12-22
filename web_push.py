"""Web Push: encrypted notifications to browsers and installed web apps.

Standards only, no account with Google or Apple: the message is encrypted for one
browser (RFC 8291, aes128gcm of RFC 8188), signed with this installation's own key
(VAPID, RFC 8292) and posted to the push service the browser named (RFC 8030). The push
service sees when a message is sent and how long it is, never what it says.
"""

import base64
import json
import os
import re
import struct
import threading
import time

import httpx
import jwt
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

import db
import security
from db import now, run

# The push services of Chrome, Edge, Firefox and Safari. A browser hands its address to
# the server, so any other host is refused: it could make Stratum call itself (SSRF).
HOSTS = re.compile(
    r"(?:fcm\.googleapis\.com|jmt17\.google\.com|web\.push\.apple\.com"
    r"|(?:[a-z0-9-]+\.)+push\.apple\.com|updates\.push\.services\.mozilla\.com"
    r"|(?:[a-z0-9-]+\.)+push\.services\.mozilla\.com"
    r"|(?:[a-z0-9-]+\.)+notify\.windows\.com)"
)
# Push services accept 4096 bytes of body: 86 of header, 17 of padding and tag.
MAX_PAYLOAD = 3900
RECORD = 4096
SIGNED = (
    12 * 3600
)  # at most 24 hours; Apple wants a signature reused for an hour or more
CONTACT = "https://github.com/smontgomery-dev/stratum"

# Tests replace this with httpx.MockTransport.
transport = None
_tokens: dict[tuple[str, str], tuple[float, str]] = {}
_guard = threading.Lock()


class PushError(Exception):
    """Safe to show. ``gone``: the browser no longer takes messages at this address.
    ``final``: sending the same again cannot work."""

    def __init__(self, text, *, gone=False, final=False):
        super().__init__(text)
        self.gone, self.final = gone, final or gone


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def check(endpoint, p256dh, auth):
    """The subscription of a browser, or ValueError in plain words."""
    try:
        url = httpx.URL(endpoint)
        port = url.port
    except (httpx.InvalidURL, TypeError, ValueError):
        raise ValueError("The browser gave an unusable push address") from None
    if (
        url.scheme != "https"
        or port not in (None, 443)
        or url.userinfo
        or not HOSTS.fullmatch(url.host)
    ):
        raise ValueError("Stratum does not know this browser's push service")
    try:
        point = unb64(p256dh)
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), point)
        if len(point) != 65 or len(unb64(auth)) != 16:
            raise ValueError
    except ValueError:
        raise ValueError("The browser gave unusable push keys") from None
    return {"endpoint": str(url), "p256dh": p256dh, "auth": auth}


def _raw(public):
    return public.public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )


def key(c):
    """(private PEM, public key as browsers want it). Made on first use and shared by
    every node. Subscriptions belong to it, so it is never replaced."""
    row = run(c, "SELECT secret,public FROM push_keys WHERE id=1").first()
    if not row:
        private = ec.generate_private_key(ec.SECP256R1())
        pem = private.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        run(
            c,
            """INSERT INTO push_keys(id,secret,public,created) VALUES(1,:s,:p,:t)
            ON CONFLICT(id) DO NOTHING""",
            s=db.vault().encrypt(pem).decode(),
            p=b64(_raw(private.public_key())),
            t=now(),
        )
        row = run(c, "SELECT secret,public FROM push_keys WHERE id=1").one()
    return db.vault().decrypt(row.secret.encode()).decode(), row.public


def _hkdf(salt, info, length, secret):
    return HKDF(hashes.SHA256(), length, salt, info).derive(secret)


def encrypt(payload, p256dh, auth, *, salt=None, sender=None):
    """One aes128gcm record for a subscription. salt and sender only for the RFC's
    test vector: both must be new for every message."""
    salt = salt or os.urandom(16)
    sender = sender or ec.generate_private_key(ec.SECP256R1())
    theirs, ours = unb64(p256dh), _raw(sender.public_key())
    shared = sender.exchange(
        ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), theirs)
    )
    secret = _hkdf(unb64(auth), b"WebPush: info\0" + theirs + ours, 32, shared)
    cipher = AESGCM(_hkdf(salt, b"Content-Encoding: aes128gcm\0", 16, secret))
    nonce = _hkdf(salt, b"Content-Encoding: nonce\0", 12, secret)
    head = salt + struct.pack(">IB", RECORD, len(ours)) + ours
    return head + cipher.encrypt(nonce, payload + b"\x02", None)


def _signature(audience, private, public):
    """The Authorization header for one push service, reused while it is valid."""
    with _guard:
        until, value = _tokens.get((audience, public), (0.0, ""))
        if until < time.time() + 3600:
            until = time.time() + SIGNED
            contact = (
                security.public_origin() if security.public_https() else ""
            ) or CONTACT
            token = jwt.encode(
                {"aud": audience, "exp": int(until), "sub": contact},
                private,
                algorithm="ES256",
            )
            value = f"vapid t={token}, k={public}"
            _tokens[(audience, public)] = until, value
    return value


def send(subscription, message, keys, *, urgent=False, topic="", ttl=86400):
    """Send one message, a dict the service worker reads. Raises PushError."""
    url = httpx.URL(subscription["endpoint"])
    if not HOSTS.fullmatch(url.host):
        raise PushError("Stratum does not know this browser's push service", final=True)
    payload = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode()
    if len(payload) > MAX_PAYLOAD:
        raise PushError("The alert is too long for a notification", final=True)
    headers = {
        "authorization": _signature(f"https://{url.host}", *keys),
        "content-encoding": "aes128gcm",
        "content-type": "application/octet-stream",
        "ttl": str(ttl),
        "urgency": "high" if urgent else "normal",
    }
    if topic:
        headers["topic"] = topic
    request = httpx.Request(
        "POST",
        url,
        content=encrypt(payload, subscription["p256dh"], subscription["auth"]),
        headers=headers,
        extensions={"timeout": httpx.Timeout(8).as_dict()},
    )
    # The transport is used directly: an httpx client logs the address at INFO, and
    # whoever has it could send to it. No redirects either.
    try:
        with transport or httpx.HTTPTransport(trust_env=False) as opened:
            response = opened.handle_request(request)
            code = response.status_code
            response.close()
    except httpx.TimeoutException:
        raise PushError(f"{url.host} did not answer in time") from None
    except httpx.TransportError:
        raise PushError(
            f"This server could not connect to {url.host}. Allow outbound HTTPS to it"
        ) from None
    if 200 <= code < 300:
        return
    if code in (404, 410):
        raise PushError("Notifications were turned off on this phone", gone=True)
    raise PushError(
        f"{url.host} refused the notification (HTTP {code})",
        final=400 <= code < 500 and code not in (408, 425, 429),
    )
