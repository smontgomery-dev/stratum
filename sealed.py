"""Data that waits on a site computer, readable only by the Stratum server.

Logs from a site can hold other people's passwords: someone types one into a
user name field, a device writes a community string. So nothing captured at a
site may reach that computer's disk in a form the computer can read back.

seal() encrypts one chunk to the server's public key. Each chunk has its own
throwaway key, which is gone when seal() returns: the connector cannot open what
it wrote a moment ago, and neither can someone who takes the disk or the whole
computer. Only the server can, with open_sealed().

The server gives each connector a target in the site settings (config["seal"]),
which names the server's public key and the connector. A chunk opens only for the
connector it was sealed for. That does not say who made it: chunks travel inside
the connector's own authenticated link, which does.

The server's key is derived from the installation key, so every backup and every
server of a high-availability pair already has it.

    target = sealed.target(connector_id)              on the server
    blob = sealed.seal(data, target)                  on the connector
    data = sealed.open_sealed(blob, connector_id)     on the server

X25519, HKDF-SHA-256 and AES-256-GCM. The connector's part needs cryptography only.
"""

import base64
import re

MAGIC = b"STRSEAL1"
LIMIT = 16 * 1024 * 1024
OVERHEAD = len(MAGIC) + 32 + 16
OWNER = re.compile(r"[A-Za-z0-9_-]{1,64}")
TARGET = re.compile(r"v1\.([A-Za-z0-9_-]{43})\.([A-Za-z0-9_-]{1,64})")


def _key(shared: bytes, ephemeral: bytes, public: bytes, owner: str) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=ephemeral + public,
        info=b"stratum sealed v1|" + owner.encode("ascii"),
    ).derive(shared)


# The key of a chunk is used once, so its nonce may be fixed.
NONCE = bytes(12)


def _parse(target) -> tuple[bytes, str]:
    match = TARGET.fullmatch(target) if isinstance(target, str) else None
    if match is None:
        raise ValueError("Unusable seal target")
    return base64.urlsafe_b64decode(match[1] + "="), match[2]


def usable(target) -> bool:
    """Whether seal() can use this target. Without one, nothing may go to disk."""
    try:
        _parse(target)
    except ValueError:
        return False
    return True


def seal(data: bytes, target: str) -> bytes:
    """Encrypt data for the server. ValueError without a usable target."""
    from cryptography.hazmat.primitives.asymmetric.x25519 import (
        X25519PrivateKey,
        X25519PublicKey,
    )
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    public, owner = _parse(target)
    if len(data) > LIMIT:
        raise ValueError("Too much for one chunk")
    once = X25519PrivateKey.generate()
    ephemeral = once.public_key().public_bytes_raw()
    shared = once.exchange(X25519PublicKey.from_public_bytes(public))
    head = MAGIC + ephemeral
    box = AESGCM(_key(shared, ephemeral, public, owner))
    return head + box.encrypt(NONCE, bytes(data), head)


# ------------------------------------------------------------------ the server


def _private():
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    import db

    raw = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"stratum sealed v1 server key",
    ).derive(base64.urlsafe_b64decode(db.installation_key()))
    return X25519PrivateKey.from_private_bytes(raw)


def target(connector: str) -> str:
    """What a connector seals to. Public: it opens nothing."""
    if not OWNER.fullmatch(connector):
        raise ValueError("Unusable Stratum Sensor id")
    public = _private().public_key().public_bytes_raw()
    return f"v1.{base64.urlsafe_b64encode(public).decode().rstrip('=')}.{connector}"


def open_sealed(blob: bytes, connector: str) -> bytes:
    """The data of a chunk this connector sealed. ValueError for anything else."""
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    if (
        not isinstance(blob, bytes)
        or not OVERHEAD <= len(blob) <= LIMIT + OVERHEAD
        or not blob.startswith(MAGIC)
        or not OWNER.fullmatch(connector)
    ):
        raise ValueError("Not a sealed chunk")
    head = blob[: len(MAGIC) + 32]
    ephemeral = head[len(MAGIC) :]
    private = _private()
    public = private.public_key().public_bytes_raw()
    try:
        shared = private.exchange(X25519PublicKey.from_public_bytes(ephemeral))
        box = AESGCM(_key(shared, ephemeral, public, connector))
        return box.decrypt(NONCE, blob[len(head) :], head)
    except InvalidTag:
        raise ValueError("Not sealed for this Stratum Sensor and server") from None
