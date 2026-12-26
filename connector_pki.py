"""Built-in certificates for the connector hub, so sites can pair with one command.

When the hub has no operator certificates (no cert.pem in CONNECTOR_TLS), it
creates a private CA in the state volume and a server certificate for
CONNECTOR_HOST. A site proves a pairing code once, over TLS it has checked
against the CA fingerprint in its install token, and receives a client
certificate for a key it generated itself. Private keys never travel.
Operator-supplied certificates keep working exactly as before, without
enrollment.

Rotation (2026-12-19): nothing here lives for years any more. Site client
certificates last CONNECTOR_CERT_DAYS (45) and connectors swap them for a new
key every CONNECTOR_ROTATE_DAYS (7) over their authenticated link
(connectors.renew). The hub's own server certificate lasts 90 days and is
renewed with a new key 30 days before it ends; the hub and the API pick it up
without a restart. A copied key is therefore only useful until its next
rotation, and never beyond 45 days.
"""

import base64
import contextlib
import datetime
import hashlib
import ipaddress
import os
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

import connector_keys
import db

CA_YEARS = 10
HUB_DAYS = 90
# Renewed halfway through its life, well before the console's 30-day warning.
RENEW_DAYS = 45


def _days(name, default, low, high):
    try:
        value = int(os.getenv(name, "") or default)
    except ValueError:
        value = default
    return max(low, min(high, value))


def client_days() -> int:
    """Lifetime of a site client certificate. A connector offline this long pairs again."""
    return _days("CONNECTOR_CERT_DAYS", 45, 7, 397)


def rotate_days() -> int:
    """How often a connected site swaps its key and certificate."""
    return _days("CONNECTOR_ROTATE_DAYS", 7, 1, max(1, client_days() // 3))


def overlap_seconds() -> int:
    """How long the certificate a connector rotated away from still opens a session.

    A connector whose new key was lost (a host restored from a backup or a
    snapshot, a disk that lost its last writes) comes back with the one before
    and rotates again, instead of needing a new setup code. 0 turns this off."""
    return _days("CONNECTOR_OVERLAP_HOURS", 24, 0, 168) * 3600


CLIENT_DAYS = 45  # default of client_days(); kept for older imports


def root() -> Path:
    return Path(db.root) / "connector-pki"


def automatic(folder) -> bool:
    """True when the operator has not provided hub certificates."""
    return not (Path(folder) / "cert.pem").is_file()


def host() -> str:
    return os.getenv("CONNECTOR_HOST", "").strip().lower()


def aliases() -> list[str]:
    """Other names or addresses that reach the same hub (CONNECTOR_ALIASES).

    For example the public name for remote sites plus the LAN address for a
    connector on the server's own network. Each goes into the hub certificate.
    """
    primary = host()
    names = []
    for item in os.getenv("CONNECTOR_ALIASES", "").replace(" ", ",").split(","):
        item = item.strip().lower()
        if item and item != primary and item not in names:
            names.append(item)
    return names


@contextlib.contextmanager
def _locked():
    """The API (tunnel) and the hub may both start first. One creates, the other waits."""
    folder = root()
    folder.mkdir(parents=True, exist_ok=True)
    if sys.platform == "win32":
        yield
        return
    try:
        import fcntl
    except ImportError:  # not a hub platform; nothing else runs here
        yield
        return
    with open(folder / ".lock", "a") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def _write(path: Path, data: bytes, private=False):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name("." + path.name + ".tmp")
    temporary.write_bytes(data)
    temporary.chmod(0o600 if private else 0o644)
    os.replace(temporary, path)


def _now():
    return datetime.datetime.now(datetime.UTC)


def _key_pem(key) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def authority():
    """Load the CA, creating it on first use."""
    with _locked():
        return _authority()


def _authority():
    folder = root()
    key_path, cert_path = folder / "ca.key", folder / "ca.pem"
    if key_path.is_file() and cert_path.is_file():
        key = serialization.load_pem_private_key(key_path.read_bytes(), None)
        return key, x509.load_pem_x509_certificate(cert_path.read_bytes())
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Stratum connector CA")])
    start = _now() - datetime.timedelta(minutes=5)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + datetime.timedelta(days=365 * CA_YEARS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        )
        .sign(key, hashes.SHA256())
    )
    _write(key_path, _key_pem(key), private=True)
    _write(cert_path, cert.public_bytes(serialization.Encoding.PEM))
    return key, cert


def pin() -> str | None:
    """SHA-256 of the CA certificate, which a site checks before it trusts the hub."""
    path = root() / "ca.pem"
    if not path.is_file():
        return None
    cert = x509.load_pem_x509_certificate(path.read_bytes())
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def _subject_name(name):
    try:
        return x509.IPAddress(ipaddress.ip_address(name))
    except ValueError:
        return x509.DNSName(name)


def _subject_names(name, extra=()):
    return [_subject_name(n) for n in (name, *extra)]


def _issue(ca_key, ca_cert, public_key, common, usage, days, names=()):
    start = _now() - datetime.timedelta(minutes=5)
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common)]))
        .issuer_name(ca_cert.subject)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + datetime.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
    )
    if names:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(list(names)), critical=False
        )
    return builder.sign(ca_key, hashes.SHA256())


def hub_folder(name=None) -> Path:
    """Server certificate, key and CA for the hub, renewed when the name or expiry needs it."""
    name = (name or host()).strip().lower()
    if not name:
        raise RuntimeError("Set CONNECTOR_HOST to the address sites use for the hub")
    with _locked():
        return _hub_folder(name)


def _hub_folder(name) -> Path:
    ca_key, ca_cert = _authority()
    folder = root() / "hub"
    cert_path = folder / "cert.pem"
    wanted = _subject_names(name, aliases() if name == host() else ())
    if cert_path.is_file():
        current = x509.load_pem_x509_certificate(cert_path.read_bytes())
        try:
            names = current.extensions.get_extension_for_class(
                x509.SubjectAlternativeName
            ).value
            same = list(names) == wanted
        except x509.ExtensionNotFound:
            same = False
        fresh = current.not_valid_after_utc - _now() > datetime.timedelta(
            days=RENEW_DAYS
        )
        # Certificates from before rotation lasted 825 days: replace them now.
        lifetime = current.not_valid_after_utc - current.not_valid_before_utc
        fresh = fresh and lifetime <= datetime.timedelta(days=HUB_DAYS + 1)
        if same and fresh and (folder / "key.pem").is_file():
            return folder
    key = ec.generate_private_key(ec.SECP256R1())
    cert = _issue(
        ca_key,
        ca_cert,
        key.public_key(),
        name,
        ExtendedKeyUsageOID.SERVER_AUTH,
        HUB_DAYS,
        wanted,
    )
    _write(folder / "key.pem", _key_pem(key), private=True)
    _write(
        cert_path,
        cert.public_bytes(serialization.Encoding.PEM)
        + ca_cert.public_bytes(serialization.Encoding.PEM),
    )
    _write(folder / "ca.pem", ca_cert.public_bytes(serialization.Encoding.PEM))
    return folder


def claim_code(csr_pem: str) -> str:
    """The claim code of the key that signed this request (connector_keys.claim_code)."""
    if not isinstance(csr_pem, str) or len(csr_pem) > 8192:
        raise ValueError("Invalid request")
    request = x509.load_pem_x509_csr(csr_pem.encode("ascii"))
    if not request.is_signature_valid:
        raise ValueError("Invalid request")
    return connector_keys.claim_code(request.public_key())


def sign(csr_pem: str, name: str):
    """Client certificate for a site's own key. Returns (PEM, SHA-256 of DER, notAfter).

    Used for pairing and for every rotation. The request only contributes its
    public key: the subject, usage and lifetime come from the hub."""
    if not isinstance(csr_pem, str) or len(csr_pem) > 8192:
        raise ValueError("Invalid request")
    request = x509.load_pem_x509_csr(csr_pem.encode("ascii"))
    if not request.is_signature_valid:
        raise ValueError("Invalid request")
    public = request.public_key()
    if isinstance(public, ec.EllipticCurvePublicKey):
        if public.curve.key_size < 256:
            raise ValueError("Key too small")
    elif isinstance(public, rsa.RSAPublicKey):
        if public.key_size < 2048:
            raise ValueError("Key too small")
    else:
        raise TypeError("Unsupported key")
    ca_key, ca_cert = authority()
    # The subject comes from the registration, never from the request.
    cert = _issue(
        ca_key,
        ca_cert,
        public,
        name[:64] or "connector",
        ExtendedKeyUsageOID.CLIENT_AUTH,
        client_days(),
    )
    der = cert.public_bytes(serialization.Encoding.DER)
    return (
        cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
        hashlib.sha256(der).hexdigest(),
        int(cert.not_valid_after_utc.timestamp()),
    )


def hub_pin() -> str | None:
    """curl --pinnedpubkey value for the hub's current server key."""
    path = root() / "hub" / "cert.pem"
    if not path.is_file():
        return None
    leaf = x509.load_pem_x509_certificate(path.read_bytes())
    spki = leaf.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return "sha256//" + base64.b64encode(hashlib.sha256(spki).digest()).decode()


def ca_pem() -> str:
    return (root() / "ca.pem").read_text(encoding="ascii")
