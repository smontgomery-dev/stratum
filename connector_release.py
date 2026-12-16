"""The signed connector release that the central installation offers to its sites.

The release is the central install's own connector modules, so every connector
converges on exactly the code central runs. It is signed with an Ed25519 key
that is separate from the hub's TLS key. By default the hub creates that key in
the state volume on first start. Set CONNECTOR_SIGNING_KEY to a PEM file to
provide your own. Sites pin the public key the first time they see it, or use a
release.pub file an operator placed beside their certificates.
"""

import base64
import hashlib
import os
import re
import sys
import zlib
from functools import lru_cache
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import db
from connector_runtime import API, FORMAT, MODULES, canonical, digest

ROOT = Path(__file__).resolve().parent
FILES = tuple(f"{m}.py" for m in MODULES)


def enabled():
    """Offers are on unless turned off, for example where the key cannot persist."""
    return os.getenv("CONNECTOR_UPDATES", "1") != "0"


def folder():
    return db.root / "connector-release"


def key_path():
    return Path(os.getenv("CONNECTOR_SIGNING_KEY") or folder() / "signing.key")


def requires():
    pins = {}
    for line in (ROOT / "requirements-connector.txt").read_text().splitlines():
        match = re.fullmatch(r"\s*([A-Za-z0-9_.-]+)==([^\s;#]+)\s*", line)
        if match:
            pins[match[1].lower()] = match[2]
    return pins


def hashes():
    return {
        name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest() for name in FILES
    }


def version():
    """The release central would offer. Needs no key, so the API can show it."""
    return digest(hashes())


def label():
    tag = os.getenv("STRATUM_VERSION", "").strip()
    return tag[:40] if re.fullmatch(r"[\w.+-]{1,40}", tag) else version()[:12]


def signing_key():
    path = key_path()
    if not path.is_file():
        if os.getenv("CONNECTOR_SIGNING_KEY"):
            raise FileNotFoundError("CONNECTOR_SIGNING_KEY does not name a file")
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        generated = Ed25519PrivateKey.generate()
        pem = generated.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        temporary = path.with_suffix(".tmp")
        with os.fdopen(
            os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb"
        ) as out:
            out.write(pem)
        os.replace(temporary, path)
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise TypeError("The connector signing key must be Ed25519")
    raw = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    # The API shows the fingerprint without ever reading the private key.
    try:
        folder().mkdir(mode=0o700, parents=True, exist_ok=True)
        (folder() / "signing.pub").write_text(base64.b64encode(raw).decode())
    except OSError:
        pass  # A read-only hub still signs. The console then shows no fingerprint.
    return key, raw


def fingerprint():
    """SHA-256 of the public key, as shown in the console and logged at sites."""
    try:
        raw = base64.b64decode((folder() / "signing.pub").read_text().strip())
    except (OSError, ValueError):
        return None
    return hashlib.sha256(raw).hexdigest()


@lru_cache(maxsize=1)
def build(stamp):
    """Sign the current modules once per change. stamp is the files' state."""
    key, raw = signing_key()
    files = hashes()
    manifest = {
        "format": FORMAT,
        "version": digest(files),
        "label": label(),
        "files": files,
        "runtime_api": API,
        "python": f"{sys.version_info.major}.{sys.version_info.minor}",
        "requires": requires(),
    }
    return {
        "manifest": manifest,
        "signature": base64.b64encode(key.sign(canonical(manifest))).decode(),
        "key": base64.b64encode(raw).decode(),
        "files": {
            name: base64.b64encode(
                zlib.compress((ROOT / name).read_bytes(), 9)
            ).decode()
            for name in FILES
        },
    }


def current():
    stamp = tuple((ROOT / name).stat().st_mtime_ns for name in FILES)
    return build((stamp, str(key_path())))
