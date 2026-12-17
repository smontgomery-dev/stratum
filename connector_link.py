"""Wire constants and trust settings shared by the hub and the site service."""

import base64
import datetime
import hashlib
import ipaddress
import json
import logging
import os
import secrets
import ssl
import struct
from pathlib import Path

PATH = "/stratum/connector/v1"
MAX_RESULT = 16 * 1024 * 1024
# Even debug logging must never include handshake contents or job payloads.
WIRE_LOG = logging.getLogger("connector.wire")
WIRE_LOG.disabled = True


# TLS 1.2 uses only forward-secret AEAD suites; TLS 1.3 suites are all AEAD already.
# (Windows 10's curl.exe has no TLS 1.3, so 1.2 stays allowed for downloads.)
CIPHERS = "ECDHE+AESGCM:ECDHE+CHACHA20"


def harden(context):
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.set_ciphers(CIPHERS)
    context.options |= ssl.OP_NO_COMPRESSION | ssl.OP_NO_RENEGOTIATION
    return context


def tls(directory, *, server):
    folder = Path(directory)
    if server:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_verify_locations(cafile=folder / "ca.pem")
    else:
        context = ssl.create_default_context(cafile=folder / "ca.pem")
    harden(context)
    context.load_cert_chain(
        folder / "cert.pem", folder / "key.pem", password=lambda: b""
    )
    return context


# ---------------------------------------------------------------------------
# Tunnel transport. Behind Cloudflare Tunnel (or any TLS-terminating proxy) the
# site's client certificate cannot reach the hub, and the hub's certificate
# cannot reach the site. Both sides then prove their keys inside the WebSocket
# and agree on fresh keys for an encrypted channel, so the proxy only relays
# ciphertext:
#
#   site -> hub   hello {v, mode, nonce, eph}            (X25519 public key)
#   hub  -> site  {nonce, eph, chain, ca, sig}           sig = hub key over T
#   both          keys = HKDF(X25519 shared, salt=T)     T = hash(hello, hub nonce, hub eph)
#   site -> hub   [encrypted] {cert, sig}                sig = site key over hash(T, hub sig)
#
# The site checks the CA against its pin (install token, or the ca.pem it saved
# when it paired) and that the hub certificate names CONNECTOR_HOST. The hub
# checks the site certificate against its CA; the caller then looks up its
# fingerprint exactly as for mutual TLS. Every later frame is AES-256-GCM with a
# per-direction counter, so frames cannot be read, changed, replayed or reordered.

TUNNEL_VERSION = 1
MODES = ("site", "enroll")
HELLO_LIMIT = 4096
PROOF_LIMIT = 32768


class TunnelRefused(PermissionError):
    """The other side failed a check. Never carries secrets."""


def tunnel_mode() -> bool:
    return os.getenv("CONNECTOR_TRANSPORT", "tls").strip().lower() == "tunnel"


def public_context():
    """TLS to the public address of a tunnel: the system's trusted CAs, or
    CONNECTOR_PUBLIC_CA for a proxy with a private certificate. The hub itself is
    authenticated inside the channel, not by this certificate."""
    return harden(
        ssl.create_default_context(cafile=os.getenv("CONNECTOR_PUBLIC_CA") or None)
    )


def access_headers() -> dict:
    """Optional Cloudflare Access service token for sites behind an Access policy."""
    client, secret = (
        os.getenv("CF_ACCESS_CLIENT_ID", "").strip(),
        os.getenv("CF_ACCESS_CLIENT_SECRET", "").strip(),
    )
    if client and secret:
        return {"CF-Access-Client-Id": client, "CF-Access-Client-Secret": secret}
    return {}


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(value, size=None, limit=8192) -> bytes:
    if not isinstance(value, str) or len(value) > limit:
        raise TunnelRefused()
    try:
        data = base64.b64decode(value, validate=True)
    except ValueError:
        raise TunnelRefused() from None
    if size is not None and len(data) != size:
        raise TunnelRefused()
    return data


def _digest(label: bytes, *parts: bytes) -> bytes:
    h = hashlib.sha256(b"stratum-tunnel-v1|" + label)
    for part in parts:
        h.update(struct.pack(">I", len(part)) + part)
    return h.digest()


def _sign(key, data: bytes) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

    if isinstance(key, ec.EllipticCurvePrivateKey):
        return key.sign(data, ec.ECDSA(hashes.SHA256()))
    if isinstance(key, rsa.RSAPrivateKey):
        return key.sign(data, padding.PKCS1v15(), hashes.SHA256())
    raise TunnelRefused()


def _verify(public, signature: bytes, data: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

    try:
        if isinstance(public, ec.EllipticCurvePublicKey):
            public.verify(signature, data, ec.ECDSA(hashes.SHA256()))
        elif isinstance(public, rsa.RSAPublicKey):
            public.verify(signature, data, padding.PKCS1v15(), hashes.SHA256())
        else:
            return False
    except InvalidSignature:
        return False
    return True


def issued_by(leaf, ca) -> bool:
    """True when ca signed leaf. Only the pinned CA is trusted, nothing else."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

    key = ca.public_key()
    try:
        if isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(
                leaf.signature,
                leaf.tbs_certificate_bytes,
                ec.ECDSA(leaf.signature_hash_algorithm),
            )
        elif isinstance(key, rsa.RSAPublicKey):
            key.verify(
                leaf.signature,
                leaf.tbs_certificate_bytes,
                padding.PKCS1v15(),
                leaf.signature_hash_algorithm,
            )
        else:
            return False
    except InvalidSignature:
        return False
    return leaf.issuer == ca.subject


def _current(cert) -> bool:
    moment = datetime.datetime.now(datetime.UTC)
    return cert.not_valid_before_utc <= moment <= cert.not_valid_after_utc


def _end_entity(cert) -> bool:
    from cryptography import x509

    try:
        return not cert.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value.ca
    except x509.ExtensionNotFound:
        return True


def names(cert) -> set:
    from cryptography import x509

    found = set()
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        found |= {n.lower() for n in san.get_values_for_type(x509.DNSName)}
        found |= {str(a) for a in san.get_values_for_type(x509.IPAddress)}
    except x509.ExtensionNotFound:
        from cryptography.x509.oid import NameOID

        found |= {
            str(a.value).lower()
            for a in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        }
    return found


def _host_matches(cert, host: str) -> bool:
    host = host.strip().lower()
    try:
        host = str(ipaddress.ip_address(host))
    except ValueError:
        pass
    return host in names(cert)


def _load_key(path):
    from cryptography.hazmat.primitives import serialization

    data = Path(path).read_bytes()
    try:
        return serialization.load_pem_private_key(data, None)
    except TypeError:
        return serialization.load_pem_private_key(data, b"")


def _keys(shared: bytes, transcript: bytes):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    material = HKDF(
        hashes.SHA256(), 64, salt=transcript, info=b"stratum-tunnel-v1 keys"
    ).derive(shared)
    return material[:32], material[32:]  # site->hub, hub->site


class SecureChannel:
    """send/recv/close over an established tunnel, like a WebSocket of text frames."""

    def __init__(self, link, send_key: bytes, recv_key: bytes, label: bytes):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        self.link = link
        self._send = AESGCM(send_key)
        self._recv = AESGCM(recv_key)
        self._out = 0
        self._in = 0
        self._label = label  # direction of this side's own frames

    @staticmethod
    def _nonce(counter: int) -> bytes:
        if counter >= 2**63:
            raise TunnelRefused()
        return b"\0\0\0\0" + struct.pack(">Q", counter)

    async def send(self, text):
        data = text.encode("utf-8") if isinstance(text, str) else bytes(text)
        sealed = self._send.encrypt(self._nonce(self._out), data, self._label)
        self._out += 1
        await self.link.send(sealed)

    async def recv(self):
        from cryptography.exceptions import InvalidTag

        sealed = await self.link.recv()
        if not isinstance(sealed, bytes | bytearray):
            raise TunnelRefused()
        peer = b"hub" if self._label == b"site" else b"site"
        try:
            data = self._recv.decrypt(self._nonce(self._in), bytes(sealed), peer)
        except InvalidTag:
            raise TunnelRefused() from None
        self._in += 1
        return data.decode("utf-8")

    async def close(self, code=1000, reason=""):
        await self.link.close(code, reason)


async def tunnel_client(ws, host, mode, *, folder=None, pin=None, timeout=10):
    """Site side. Returns (SecureChannel, CA PEM). folder holds cert/key/ca once paired;
    pin (CA SHA-256) is used to enroll."""
    import asyncio

    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import (
        X25519PrivateKey,
        X25519PublicKey,
    )

    if mode not in MODES:
        raise ValueError(mode)
    ephemeral = X25519PrivateKey.generate()
    hello = json.dumps(
        {
            "v": TUNNEL_VERSION,
            "mode": mode,
            "nonce": _b64(secrets.token_bytes(32)),
            "eph": _b64(
                ephemeral.public_key().public_bytes(
                    serialization.Encoding.Raw, serialization.PublicFormat.Raw
                )
            ),
        },
        separators=(",", ":"),
    )
    await ws.send(hello)
    raw = await asyncio.wait_for(ws.recv(), timeout)
    if not isinstance(raw, str) or len(raw) > PROOF_LIMIT:
        raise TunnelRefused()
    reply = json.loads(raw)
    if not isinstance(reply, dict) or not isinstance(reply.get("chain"), list):
        raise TunnelRefused()
    hub_nonce = _unb64(reply.get("nonce"), 32)
    hub_eph = _unb64(reply.get("eph"), 32)
    signature = _unb64(reply.get("sig"), limit=2048)
    ca_pem = reply.get("ca")
    if not isinstance(ca_pem, str) or not reply["chain"]:
        raise TunnelRefused()
    ca = x509.load_pem_x509_certificate(ca_pem.encode("ascii"))
    ca_der = ca.public_bytes(serialization.Encoding.DER)
    if pin is not None:
        if hashlib.sha256(ca_der).hexdigest() != pin:
            raise TunnelRefused("ca")
    else:
        saved = x509.load_pem_x509_certificate((Path(folder) / "ca.pem").read_bytes())
        if saved.public_bytes(serialization.Encoding.DER) != ca_der:
            raise TunnelRefused("ca")
    leaf = x509.load_pem_x509_certificate(str(reply["chain"][0]).encode("ascii"))
    if not (
        issued_by(leaf, ca)
        and _current(leaf)
        and _end_entity(leaf)
        and _host_matches(leaf, host)
    ):
        raise TunnelRefused("hub")
    transcript = _digest(b"hub", hello.encode(), hub_nonce, hub_eph)
    if not _verify(leaf.public_key(), signature, transcript):
        raise TunnelRefused("hub")
    shared = ephemeral.exchange(X25519PublicKey.from_public_bytes(hub_eph))
    outbound, inbound = _keys(shared, transcript)
    channel = SecureChannel(ws, outbound, inbound, b"site")
    if mode == "site":
        folder = Path(folder)
        proof = _sign(
            _load_key(folder / "key.pem"), _digest(b"site", transcript, signature)
        )
        await channel.send(
            json.dumps(
                {
                    "cert": (folder / "cert.pem").read_text(encoding="ascii"),
                    "sig": _b64(proof),
                }
            )
        )
    return channel, ca_pem


class HubIdentity:
    """The hub's key, certificate chain and CA, loaded from a TLS folder."""

    def __init__(self, folder):
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization

        folder = Path(folder)
        self.key = _load_key(folder / "key.pem")
        chain = x509.load_pem_x509_certificates((folder / "cert.pem").read_bytes())
        self.leaf_pem = chain[0].public_bytes(serialization.Encoding.PEM).decode()
        self.ca = x509.load_pem_x509_certificate((folder / "ca.pem").read_bytes())
        self.ca_pem = self.ca.public_bytes(serialization.Encoding.PEM).decode()

    def client(self, pem: str):
        """A site certificate issued by this CA and valid now, or TunnelRefused."""
        from cryptography import x509

        if not isinstance(pem, str) or len(pem) > PROOF_LIMIT:
            raise TunnelRefused()
        cert = x509.load_pem_x509_certificate(pem.encode("ascii"))
        if not (issued_by(cert, self.ca) and _current(cert) and _end_entity(cert)):
            raise TunnelRefused()
        return cert


async def tunnel_server(ws, identity: HubIdentity, *, enrollment=True, timeout=10):
    """Hub side. Returns (SecureChannel, mode, site certificate or None)."""
    import asyncio

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import (
        X25519PrivateKey,
        X25519PublicKey,
    )

    hello = await asyncio.wait_for(ws.recv(), 5)
    if not isinstance(hello, str) or len(hello) > HELLO_LIMIT:
        raise TunnelRefused()
    request = json.loads(hello)
    if (
        not isinstance(request, dict)
        or request.get("v") != TUNNEL_VERSION
        or request.get("mode") not in MODES
    ):
        raise TunnelRefused()
    _unb64(request.get("nonce"), 32)
    site_eph = _unb64(request.get("eph"), 32)
    mode = request["mode"]
    if mode == "enroll" and not enrollment:
        raise TunnelRefused()
    ephemeral = X25519PrivateKey.generate()
    hub_eph = ephemeral.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    hub_nonce = secrets.token_bytes(32)
    transcript = _digest(b"hub", hello.encode(), hub_nonce, hub_eph)
    signature = _sign(identity.key, transcript)
    await ws.send(
        json.dumps(
            {
                "nonce": _b64(hub_nonce),
                "eph": _b64(hub_eph),
                "chain": [identity.leaf_pem],
                "ca": identity.ca_pem,
                "sig": _b64(signature),
            }
        )
    )
    shared = ephemeral.exchange(X25519PublicKey.from_public_bytes(site_eph))
    inbound, outbound = _keys(shared, transcript)
    channel = SecureChannel(ws, outbound, inbound, b"hub")
    if mode == "enroll":
        return channel, mode, None
    proof = json.loads(await asyncio.wait_for(channel.recv(), timeout))
    if not isinstance(proof, dict) or not isinstance(proof.get("cert"), str):
        raise TunnelRefused()
    cert = identity.client(proof["cert"])
    if not _verify(
        cert.public_key(),
        _unb64(proof.get("sig"), limit=2048),
        _digest(b"site", transcript, signature),
    ):
        raise TunnelRefused()
    return channel, mode, cert


# Paired sites download install files through the tunnel with a signed request
# instead of a client certificate. A signature is good for five minutes.
FETCH_SKEW = 300


def fetch_headers(folder, path: str, moment: int | None = None) -> dict:
    import time

    folder = Path(folder)
    stamp = str(int(time.time() if moment is None else moment))
    cert_pem = (folder / "cert.pem").read_bytes()
    signature = _sign(
        _load_key(folder / "key.pem"), _digest(b"fetch", path.encode(), stamp.encode())
    )
    return {
        "X-Stratum-Cert": _b64(cert_pem),
        "X-Stratum-Time": stamp,
        "X-Stratum-Signature": _b64(signature),
    }


def fetch_certificate(identity: HubIdentity, path: str, headers, moment: int):
    """The signing site certificate for a fetch, or None."""
    try:
        stamp = headers.get("x-stratum-time", "")
        if not stamp.isdigit() or abs(int(stamp) - moment) > FETCH_SKEW:
            return None
        pem = _unb64(headers.get("x-stratum-cert", ""), limit=PROOF_LIMIT).decode()
        cert = identity.client(pem)
        signature = _unb64(headers.get("x-stratum-signature", ""), limit=2048)
        if _verify(
            cert.public_key(),
            signature,
            _digest(b"fetch", path.encode(), stamp.encode()),
        ):
            return cert
    except (TunnelRefused, ValueError, UnicodeDecodeError):
        return None
    return None
