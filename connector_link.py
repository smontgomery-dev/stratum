"""Wire constants and trust settings shared by the hub and the site service."""

import asyncio
import base64
import contextlib
import datetime
import hashlib
import ipaddress
import json
import logging
import os
import re
import secrets
import ssl
import struct
from pathlib import Path

try:
    import connector_keys
except ImportError:  # a launcher from before 2026-12-19 takes six modules only
    connector_keys = None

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


def protected(folder) -> bool:
    """True when this identity's key is in a TPM or Windows key storage.

    Such a key cannot be handed to TLS as a client certificate. The site then
    checks the hub with TLS as usual and proves its own key inside the channel
    below, exactly as it does through Cloudflare Tunnel."""
    if connector_keys is None:
        return False
    return connector_keys.store_of(Path(folder) / "key.pem") in connector_keys.PROTECTED


def key_store(folder) -> str:
    if connector_keys is None:
        return "file"
    return connector_keys.store_of(Path(folder) / "key.pem") or "file"


def hub_context(directory):
    """TLS to the hub itself, checked against the CA saved at pairing, without a
    client certificate (the site's key signs inside the channel instead)."""
    return harden(ssl.create_default_context(cafile=Path(directory) / "ca.pem"))


def channel_mode(folder=None) -> bool:
    """Whether the site proves its key inside the channel instead of in TLS."""
    return tunnel_mode() or (folder is not None and protected(folder))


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


def web_context():
    """TLS to public servers: the system's trusted CAs plus the public ones that
    come with this software (certifi, installed with httpx). Windows adds a public
    root only when one of its own programs needs it, and a locked-down server never
    does, so its store alone can lack the root of an ordinary public site."""
    context = ssl.create_default_context()
    try:
        import certifi

        context.load_verify_locations(cafile=certifi.where())
    except (ImportError, OSError):
        pass  # the system's own CAs still count
    return context


def public_context():
    """TLS to the public address of a tunnel: publicly trusted CAs, or only
    CONNECTOR_PUBLIC_CA for a proxy with a private certificate. The hub itself is
    authenticated inside the channel, not by this certificate."""
    private = os.getenv("CONNECTOR_PUBLIC_CA")
    return harden(
        ssl.create_default_context(cafile=private) if private else web_context()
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
    if hasattr(key, "store"):
        # A site key, wherever it lives (connector_keys): TPM, Windows or a file.
        return key.sign(data)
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


def _usage(cert, oid) -> bool:
    """True when the certificate may be used for oid. A certificate without an
    extended key usage (some operator CAs) is accepted, as TLS does."""
    from cryptography import x509

    try:
        usages = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        return True
    return oid in usages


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


def is_hub(leaf, ca, host: str) -> bool:
    """True when leaf is a current server certificate for host issued by ca.

    A site's own certificate comes from the same CA, so the issuer alone is not
    enough: without the usage and name checks any paired site could pose as the hub."""
    from cryptography.x509.oid import ExtendedKeyUsageOID

    return (
        issued_by(leaf, ca)
        and _current(leaf)
        and _end_entity(leaf)
        and _usage(leaf, ExtendedKeyUsageOID.SERVER_AUTH)
        and _host_matches(leaf, host)
    )


def _load_key(path):
    data = Path(path).read_bytes()
    if connector_keys is not None:
        # A PEM key, or a reference to a key in the TPM or Windows key storage.
        return connector_keys.load_pem(data)
    from cryptography.hazmat.primitives import serialization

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


# Through Cloudflare a single WebSocket message stays at or below this size: the
# channel splits larger ones into records and joins them again on the other side.
# Both sides announce support ("frag") in the handshake; older peers send whole
# messages as before. A message of bytes (switch software, an installer package) ends
# with BINARY instead of LAST, so it arrives as bytes and never as text. Only a peer
# that announced "bin" gets that mark: an older one would refuse it.
RECORD = 512 * 1024
MORE, LAST, BINARY = b"\x01", b"\x00", b"\x02"


class SecureChannel:
    """send/recv/close over an established tunnel, like a WebSocket: text arrives
    as str and bytes as bytes."""

    def __init__(
        self,
        link,
        send_key: bytes,
        recv_key: bytes,
        label: bytes,
        frag=False,
        binary=False,
    ):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        self.link = link
        self._send = AESGCM(send_key)
        self._recv = AESGCM(recv_key)
        self._out = 0
        self._in = 0
        self._label = label  # direction of this side's own frames
        self.frag = frag
        self.binary = binary and frag  # the mark sits in the record header
        self.limit = MAX_RESULT + 65536

    @staticmethod
    def _nonce(counter: int) -> bytes:
        if counter >= 2**63:
            raise TunnelRefused()
        return b"\0\0\0\0" + struct.pack(">Q", counter)

    async def _seal(self, data: bytes):
        sealed = self._send.encrypt(self._nonce(self._out), data, self._label)
        self._out += 1
        await self.link.send(sealed)

    async def send(self, text):
        data = text.encode("utf-8") if isinstance(text, str) else bytes(text)
        if not self.frag:
            await self._seal(data)
            return
        last = BINARY if self.binary and not isinstance(text, str) else LAST
        for start in range(0, max(len(data), 1), RECORD):
            part = data[start : start + RECORD]
            await self._seal((MORE if start + RECORD < len(data) else last) + part)

    async def _open(self) -> bytes:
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
        return data

    async def recv(self):
        data, binary = await self._message()
        return data if binary else data.decode("utf-8")

    async def recv_bytes(self):
        """The bytes of one message, also from a peer that does not mark them (the
        relay expects nothing else)."""
        return (await self._message())[0]

    async def _message(self):
        """(bytes, whether the peer marked them as such)."""
        if not self.frag:
            return await self._open(), False
        parts, size = [], 0
        while True:
            record = await self._open()
            if not record or record[:1] not in (MORE, LAST, BINARY):
                raise TunnelRefused()
            size += len(record) - 1
            if size > self.limit:
                raise TunnelRefused()
            parts.append(record[1:])
            if record[:1] != MORE:
                return b"".join(parts), record[:1] == BINARY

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
            "frag": 1,
            "bin": 1,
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
        # The saved file may hold more than one CA while the hub rolls its CA over.
        saved = x509.load_pem_x509_certificates((Path(folder) / "ca.pem").read_bytes())
        if ca_der not in {c.public_bytes(serialization.Encoding.DER) for c in saved}:
            raise TunnelRefused("ca")
    from cryptography.x509.oid import ExtendedKeyUsageOID

    leaf = x509.load_pem_x509_certificate(str(reply["chain"][0]).encode("ascii"))
    if not (
        issued_by(leaf, ca)
        and _current(leaf)
        and _end_entity(leaf)
        and _usage(leaf, ExtendedKeyUsageOID.SERVER_AUTH)
        and _host_matches(leaf, host)
    ):
        raise TunnelRefused("hub")
    transcript = _digest(b"hub", hello.encode(), hub_nonce, hub_eph)
    if not _verify(leaf.public_key(), signature, transcript):
        raise TunnelRefused("hub")
    shared = ephemeral.exchange(X25519PublicKey.from_public_bytes(hub_eph))
    outbound, inbound = _keys(shared, transcript)
    channel = SecureChannel(
        ws,
        outbound,
        inbound,
        b"site",
        reply.get("frag") == 1,
        reply.get("bin") == 1,
    )
    if mode == "site":
        folder = Path(folder)
        # A TPM takes a moment to sign: never hold the event loop for it.
        proof = await asyncio.to_thread(
            _sign,
            _load_key(folder / "key.pem"),
            _digest(b"site", transcript, signature),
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
        from cryptography.x509.oid import ExtendedKeyUsageOID

        if not (
            issued_by(cert, self.ca)
            and _current(cert)
            and _end_entity(cert)
            and _usage(cert, ExtendedKeyUsageOID.CLIENT_AUTH)
        ):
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
    frag = request.get("frag") == 1
    reply: dict = {
        "nonce": _b64(hub_nonce),
        "eph": _b64(hub_eph),
        "chain": [identity.leaf_pem],
        "ca": identity.ca_pem,
        "sig": _b64(signature),
    }
    if frag:
        reply["frag"] = 1
        reply["bin"] = 1
    await ws.send(json.dumps(reply))
    shared = ephemeral.exchange(X25519PublicKey.from_public_bytes(site_eph))
    inbound, outbound = _keys(shared, transcript)
    channel = SecureChannel(
        ws, outbound, inbound, b"hub", frag, request.get("bin") == 1
    )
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


# The answer to a signed fetch is signed too. install.sh from a rebuild runs as
# root, and through a tunnel only the proxy's public certificate protects the
# download, so the hub signs each file for the request that asked for it: the
# path, the site's own timestamp and the SHA-256 of the body. The site checks the
# hub certificate against the CA it pinned when it paired, exactly as for the link.


def file_proof(identity: HubIdentity, path: str, stamp: str, body: bytes) -> dict:
    signature = _sign(
        identity.key,
        _digest(b"file", path.encode(), stamp.encode(), hashlib.sha256(body).digest()),
    )
    return {
        "X-Stratum-Hub": _b64(identity.leaf_pem.encode("ascii")),
        "X-Stratum-Proof": _b64(signature),
    }


def check_file(folder, host: str, path: str, stamp: str, body: bytes, headers):
    """Raise TunnelRefused unless the paired hub signed exactly this file for this request."""
    from cryptography import x509
    from cryptography.x509.oid import ExtendedKeyUsageOID

    try:
        pem = _unb64(headers.get("X-Stratum-Hub") or "", limit=PROOF_LIMIT)
        signature = _unb64(headers.get("X-Stratum-Proof") or "", limit=2048)
        leaf = x509.load_pem_x509_certificate(pem)
        saved = x509.load_pem_x509_certificates((Path(folder) / "ca.pem").read_bytes())
    except (ValueError, OSError):
        raise TunnelRefused("hub") from None
    if not (
        any(issued_by(leaf, ca) for ca in saved)
        and _current(leaf)
        and _end_entity(leaf)
        and _usage(leaf, ExtendedKeyUsageOID.SERVER_AUTH)
        and _host_matches(leaf, host)
        and _verify(
            leaf.public_key(),
            signature,
            _digest(
                b"file", path.encode(), stamp.encode(), hashlib.sha256(body).digest()
            ),
        )
    ):
        raise TunnelRefused("hub")


# ---------------------------------------------------------------------------
# Rotating site identity. The pairing writes cert.pem, key.pem and ca.pem to the
# install folder (CONNECTOR_TLS), which is read-only to the running service on
# Docker and Windows. Every rotation writes a new key and certificate to the
# launcher's state folder instead:
#
#   <state>/identity/<sha256 prefix>/{cert,key,ca}.pem
#   <state>/identity/current.json  {"current", "previous", "confirmed", "origin"}
#
# origin is the fingerprint of the install folder's certificate when the first
# rotation happened. Pairing again (a new certificate in the install folder)
# changes it, and the rotated identity is then ignored. A new identity is used
# from the next connection; if the hub refuses it before it was confirmed, the
# previous one comes back.

IDENTITY = "identity"
POINTER = "current.json"


def fingerprint_file(path) -> str | None:
    """SHA-256 of a PEM certificate's DER, as the hub stores it."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    try:
        cert = x509.load_pem_x509_certificate(Path(path).read_bytes())
    except (OSError, ValueError):
        return None
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def _pointer(state) -> dict:
    try:
        value = json.loads((Path(state) / IDENTITY / POINTER).read_text("utf-8"))
    except (OSError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def _durable(path, data: bytes):
    """Write a file so that it survives a power cut: a rotated key that was only
    in memory when the host lost power would lock the site out."""
    with open(path, "wb") as handle:
        handle.write(data)
        handle.flush()
        with contextlib.suppress(OSError):
            os.fsync(handle.fileno())


def _sync_folder(folder):
    if os.name == "nt":
        return  # Windows has no folder handle to flush
    with contextlib.suppress(OSError):
        handle = os.open(folder, os.O_RDONLY)
        try:
            os.fsync(handle)
        finally:
            os.close(handle)


def _write_pointer(state, value: dict):
    folder = Path(state) / IDENTITY
    temporary = folder / f".{POINTER}.tmp"
    _durable(temporary, json.dumps(value).encode("utf-8"))
    os.replace(temporary, folder / POINTER)
    _sync_folder(folder)


def _discard(folder):
    """Remove one stored identity, and its key from the TPM or Windows store."""
    import shutil

    folder = Path(folder)
    if connector_keys is not None:
        with contextlib.suppress(OSError, ValueError, TypeError):
            connector_keys.load(folder / "key.pem").destroy()
    shutil.rmtree(folder, ignore_errors=True)


def _usable(folder: Path, live=False) -> bool:
    """cert.pem and key.pem belong together, ca.pem issued cert.pem, and it is current.

    live also asks a TPM or Windows key storage to sign once with the key."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    try:
        cert = x509.load_pem_x509_certificate((folder / "cert.pem").read_bytes())
        cas = x509.load_pem_x509_certificates((folder / "ca.pem").read_bytes())
        key = _load_key(folder / "key.pem")
    except (OSError, ValueError, TypeError):
        return False
    raw = serialization.PublicFormat.SubjectPublicKeyInfo
    if not (
        key.public_key().public_bytes(serialization.Encoding.DER, raw)
        == cert.public_key().public_bytes(serialization.Encoding.DER, raw)
        and any(issued_by(cert, ca) for ca in cas)
        and _current(cert)
    ):
        return False
    if live and getattr(key, "protected", False):
        # The file only names the key. It counts when the store still signs with it.
        try:
            connector_keys.check(key)
        except OSError:
            return False
    return True


def active_identity(install, state) -> Path:
    """The folder holding the certificate this connector should present now."""
    install = Path(install)
    if state is None:
        return install
    pointer = _pointer(state)
    current = pointer.get("current")
    if not isinstance(current, str) or not re.fullmatch(r"[0-9a-f]{16}", current):
        return install
    if pointer.get("origin") != fingerprint_file(install / "cert.pem"):
        return install  # paired again since: the install folder wins
    folder = Path(state) / IDENTITY / current
    return folder if _usable(folder) else install


def drop_unusable(state) -> bool:
    """Go back from a new identity whose key store does not sign, before it is used.

    Only an identity the hub never confirmed is dropped: the previous one is
    still the valid one there. A confirmed identity is kept even when its TPM
    does not answer right now; the link then fails and is tried again, instead
    of presenting the long-retired pairing certificate."""
    if state is None:
        return False
    pointer = _pointer(state)
    current = pointer.get("current")
    if pointer.get("confirmed") or not isinstance(current, str):
        return False
    if not re.fullmatch(r"[0-9a-f]{16}", current):
        return False
    if _usable(Path(state) / IDENTITY / current, live=True):
        return False
    return revert_identity(state)


def rotation_request():
    """A new P-256 key and a certificate request for it. The key never leaves the site.

    The key is made in the best store this host has (connector_keys): the TPM,
    Windows key storage with export refused, or a file when there is neither."""
    if connector_keys is not None:
        key = connector_keys.generate()
        try:
            return key, connector_keys.request(key)
        except BaseException:
            key.destroy()
            raise
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    request = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "stratum-site")])
        )
        .sign(key, hashes.SHA256())
    )
    pem = request.public_bytes(serialization.Encoding.PEM).decode("ascii")
    return key, pem


def store_identity(install, state, key, cert_pem: str, ca_pem: str) -> str:
    """Check a rotated certificate and make it the one used from the next connection.

    Returns its fingerprint. Raises TunnelRefused when the certificate is not for
    this key, not issued by the CA this site already trusts, or not current."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.x509.oid import ExtendedKeyUsageOID

    if not isinstance(cert_pem, str) or len(cert_pem) > PROOF_LIMIT:
        raise TunnelRefused()
    if not isinstance(ca_pem, str) or len(ca_pem) > PROOF_LIMIT:
        raise TunnelRefused()
    install = Path(install)
    cert = x509.load_pem_x509_certificate(cert_pem.encode("ascii"))
    offered = x509.load_pem_x509_certificates(ca_pem.encode("ascii"))
    trusted = x509.load_pem_x509_certificates(
        (active_identity(install, state) / "ca.pem").read_bytes()
    )
    trusted_der = {c.public_bytes(serialization.Encoding.DER) for c in trusted}
    raw = serialization.PublicFormat.SubjectPublicKeyInfo
    if (
        cert.public_key().public_bytes(serialization.Encoding.DER, raw)
        != key.public_key().public_bytes(serialization.Encoding.DER, raw)
        or not any(issued_by(cert, ca) for ca in trusted)
        or not _current(cert)
        or not _end_entity(cert)
        or not _usage(cert, ExtendedKeyUsageOID.CLIENT_AUTH)
    ):
        raise TunnelRefused()
    # A CA the hub adds is trusted only next to the ones already trusted, and only
    # because it arrived inside the authenticated channel.
    bundle = list(trusted) + [
        c
        for c in offered
        if c.public_bytes(serialization.Encoding.DER) not in trusted_der
    ]
    der = cert.public_bytes(serialization.Encoding.DER)
    full = hashlib.sha256(der).hexdigest()
    name = full[:16]
    root = Path(state) / IDENTITY
    root.mkdir(parents=True, exist_ok=True)
    temporary = root / f".{name}.tmp"
    import shutil

    shutil.rmtree(temporary, ignore_errors=True)
    old = os.umask(0o077)
    try:
        temporary.mkdir()
        # A file key as PEM; a protected key as a reference to its store.
        _durable(
            temporary / "key.pem",
            key.pem()
            if hasattr(key, "store")
            else key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
        )
        with contextlib.suppress(OSError):
            (temporary / "key.pem").chmod(0o600)
        _durable(temporary / "cert.pem", cert_pem.encode("ascii"))
        _durable(
            temporary / "ca.pem",
            b"".join(c.public_bytes(serialization.Encoding.PEM) for c in bundle),
        )
    finally:
        os.umask(old)
    target = root / name
    shutil.rmtree(target, ignore_errors=True)
    os.replace(temporary, target)
    _sync_folder(root)
    pointer = _pointer(state)
    origin = fingerprint_file(install / "cert.pem")
    previous = pointer.get("current") if pointer.get("origin") == origin else None
    _write_pointer(
        state,
        {
            "current": name,
            "previous": previous,
            "confirmed": False,
            "origin": origin,
        },
    )
    return full


def confirm_identity(state):
    """The hub accepted the current identity: forget the one before it."""
    if state is None:
        return
    pointer = _pointer(state)
    if not pointer.get("current") or pointer.get("confirmed"):
        return
    previous = pointer.get("previous")
    pointer.update(confirmed=True, previous=None)
    _write_pointer(state, pointer)
    root = Path(state) / IDENTITY
    keep = {pointer["current"], POINTER}
    for entry in root.iterdir():
        if entry.name not in keep and (entry.name == previous or entry.is_dir()):
            _discard(entry)


def revert_identity(state) -> bool:
    """The hub refused an identity it never confirmed: go back to the previous one."""
    if state is None:
        return False
    pointer = _pointer(state)
    if not pointer.get("current") or pointer.get("confirmed"):
        return False
    previous = pointer.get("previous")
    refused = pointer.get("current")
    _write_pointer(
        state,
        {
            "current": previous,
            "previous": None,
            "confirmed": True,
            "origin": pointer.get("origin"),
        },
    )
    if isinstance(refused, str) and re.fullmatch(r"[0-9a-f]{16}", refused):
        _discard(Path(state) / IDENTITY / refused)
    return True


def forget_identity(state):
    """Remove every rotated key (uninstall)."""
    if state is None:
        return
    import shutil

    root = Path(state) / IDENTITY
    with contextlib.suppress(OSError):
        for entry in root.iterdir():
            if entry.is_dir():
                _discard(entry)
    shutil.rmtree(root, ignore_errors=True)


def identity_expires(folder) -> int | None:
    from cryptography import x509

    try:
        cert = x509.load_pem_x509_certificate((Path(folder) / "cert.pem").read_bytes())
    except (OSError, ValueError):
        return None
    return int(cert.not_valid_after_utc.timestamp())


# ---------------------------------------------------------------------------
# The relay. Device passwords stay on the server: the server signs in to the
# devices itself and the connector only passes the traffic along. Beside the
# exchange the connector keeps one more authenticated WebSocket open to the hub
# (hello "relay"). Over it the server asks for connections to addresses inside
# the site's management networks, and both sides pass blocks of bytes. HTTPS and
# SSH end on the server, so the connector sees ciphertext only.
#
# Every message is a binary frame: a type, a stream number and a payload. A
# sender may have WINDOW bytes on their way per TCP stream; the other side
# returns the room (GRANT) as it passes the bytes on, so a slow device never
# fills either computer's memory and never holds up another stream.

RELAY = "relay"
FRAME = struct.Struct(">BI")
(
    OPEN,  # server: {"kind": "tcp" or "udp", "address", "port"}
    OPENED,  # connector: the stream is ready
    FAILED,  # connector: a word from REASONS
    DATA,
    END,  # the device sent its last byte
    CLOSE,
    GRANT,  # four bytes: how many more the other side may send
    PING,
    PONG,
    TRUST,  # connector: {"ca", "hosts"}, the trust files an older install kept
    HOLD,  # connector: stream 1, start nothing new (it will restart); 0, go on
    IDLE,  # server: nothing is under way any more
    HEARD,  # connector: a datagram for the server to read, sender first
    ANSWER,  # server: what to send back for that datagram
) = range(14)
WINDOW = 512 * 1024
BLOCK = 32 * 1024
STREAMS = 512
DIAL_SECONDS = 10
REASONS = ("outside", "refused", "timeout", "unreachable", "busy")
TRUST_LIMIT = 512 * 1024


async def read_frame(link):
    """(type, stream, payload) of the next frame. ValueError for anything else."""
    read = getattr(link, "recv_bytes", None) or link.recv
    data = await read()
    if not isinstance(data, bytes | bytearray) or len(data) < FRAME.size:
        raise ValueError("not a relay frame")
    kind, stream = FRAME.unpack_from(data)
    return kind, stream, bytes(data[FRAME.size :])


class Wire:
    """Frames over one link, written one at a time."""

    def __init__(self, link):
        self.link = link
        self.lock = asyncio.Lock()
        self.streams: dict[int, Pump | Datagrams] = {}

    async def send(self, kind, stream=0, payload=b""):
        async with self.lock:
            await self.link.send(FRAME.pack(kind, stream) + bytes(payload))

    def close(self):
        for stream in list(self.streams.values()):
            stream.stop()
        self.streams.clear()


class Pump:
    """Passes one TCP stream between a local socket and the wire.

    whole: the end of the local side ends the stream. The server's drivers close a
    connection as a whole; a device may stop sending and still read.
    first: awaited before anything passes. What arrives meanwhile waits here."""

    def __init__(self, wire, number, reader, writer, whole, first):
        self.wire, self.number, self.whole = wire, number, whole
        self.reader, self.writer = reader, writer
        self.room = WINDOW
        self.first = first
        self.more = asyncio.Event()
        self.queue: asyncio.Queue = asyncio.Queue()
        self.held = 0
        wire.streams[number] = self
        self.task = asyncio.create_task(self.run())

    def stop(self):
        self.task.cancel()

    def granted(self, payload):
        self.room += int.from_bytes(payload[:4], "big")
        self.more.set()

    def received(self, payload):
        """Bytes, or None for the other side's end."""
        self.held += len(payload or b"")
        if self.held > WINDOW:
            self.stop()  # the other side ignores the limit
            return
        self.queue.put_nowait(payload)

    async def out(self):
        while True:
            while self.room <= 0:
                self.more.clear()
                await self.more.wait()
            data = await self.reader.read(min(BLOCK, self.room))
            if not data:
                break
            self.room -= len(data)
            await self.wire.send(DATA, self.number, data)
        if not self.whole:
            await self.wire.send(END, self.number)
            await asyncio.Event().wait()  # until the server closes the stream

    async def into(self):
        while True:
            data = await self.queue.get()
            if data is None:
                if self.writer.can_write_eof():
                    self.writer.write_eof()
                await asyncio.Event().wait()
            self.writer.write(data)
            await self.writer.drain()
            self.held -= len(data)
            await self.wire.send(GRANT, self.number, len(data).to_bytes(4, "big"))

    async def run(self):
        tasks = []
        try:
            try:
                await self.first
            except Exception:  # noqa: BLE001 - whoever opened the stream reports it
                return
            tasks = [asyncio.create_task(self.out()), asyncio.create_task(self.into())]
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for task in tasks:
                task.cancel()
            self.writer.close()
            await asyncio.gather(*tasks, return_exceptions=True)
            if self.wire.streams.pop(self.number, None) is self:
                with contextlib.suppress(Exception):
                    await self.wire.send(CLOSE, self.number)


class Datagrams(asyncio.DatagramProtocol):
    """One UDP conversation with a device (SNMP), at the connector."""

    def __init__(self, wire, number):
        self.wire, self.number = wire, number
        self.transport = None
        self.sends: set = set()

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        if len(self.sends) < 256:
            self.later(DATA, data)

    def error_received(self, exc):
        self.later(FAILED, b"refused")

    def later(self, kind, payload=b""):
        task = asyncio.ensure_future(self.wire.send(kind, self.number, payload))
        self.sends.add(task)
        task.add_done_callback(self.sent)

    def sent(self, task):
        self.sends.discard(task)
        if not task.cancelled():
            task.exception()  # retrieved: a link that went away is not news

    def granted(self, payload):
        pass

    def received(self, payload):
        if payload is not None and self.transport is not None:
            self.transport.sendto(payload)

    def stop(self):
        if self.transport is not None:
            self.transport.close()


class Edge:
    """The connector's end of the relay. It opens connections to addresses that
    permitted() allows and passes bytes. It is never told a password."""

    def __init__(self, permitted, trust=None):
        self.permitted = permitted
        self.trust = trust  # () -> {"ca", "hosts"} or None
        self.wire = None
        self.ready = asyncio.Event()  # set once the hub took this connector
        self.holding = False
        self.drained = False
        self.tasks: set = set()
        self.dials: dict[int, asyncio.Task] = {}
        self.answers: dict = {}
        self.heard = 0
        self.known: dict = {}  # (address, port) that answered here: why not now

    def told(self, address, port, trouble=None):
        """Say it in this connector's log when a device that answered no longer does,
        and when it does again. An address that never answered is not news."""
        key = (address, port)
        if key not in self.known:
            if trouble or len(self.known) >= 4096:
                return
            self.known[key] = None
        before, self.known[key] = self.known[key], trouble
        log = logging.getLogger("connector.devices")
        if trouble and not before:
            log.warning("%s port %d no longer answers (%s).", address, port, trouble)
        elif before and not trouble:
            log.info("%s port %d answers again.", address, port)

    def hold(self, on):
        """Whether to ask the server to finish what is under way and start nothing
        new. True once nothing is, or when there is no server to wait for."""
        if on != self.holding:
            self.holding = on
            self.drained = False
            if self.wire is not None:
                self.soon(self.wire.send(HOLD, int(on)))
        return self.wire is None or self.drained

    def soon(self, work):
        async def quiet():
            with contextlib.suppress(Exception):
                await work

        task = asyncio.ensure_future(quiet())
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)
        return task

    def hear(self, source, data, answer):
        """Hand a datagram to the server. answer(bytes) is called if it replies.
        False when there is no server to ask: the sender then tries again."""
        if self.wire is None or len(self.tasks) > 4096:
            return False
        self.heard = (self.heard + 1) % 2**32
        self.answers[self.heard] = answer
        while len(self.answers) > 4096:
            self.answers.pop(next(iter(self.answers)))
        self.soon(
            self.wire.send(HEARD, self.heard, source.encode("ascii") + b" " + data)
        )
        return True

    async def serve(self, link):
        wire = self.wire = Wire(link)
        self.drained = False
        try:
            held = self.trust() if self.trust else None
            if held:
                await wire.send(TRUST, 0, json.dumps(held).encode())
            if self.holding:
                await wire.send(HOLD, 1)
            while True:
                kind, number, payload = await read_frame(link)
                stream = wire.streams.get(number)
                if kind == OPEN:
                    task = self.soon(self.dial(wire, number, payload))
                    self.dials[number] = task
                    task.add_done_callback(lambda _, n=number: self.dials.pop(n, None))
                elif kind == PING:
                    await wire.send(PONG, number)
                elif kind == IDLE:
                    self.drained = self.holding
                elif kind == ANSWER:
                    answer = self.answers.pop(number, None)
                    if answer is not None and payload:
                        answer(payload)
                elif stream is None:
                    # Closed here while the frame was on its way, or given up on by
                    # the server before the device answered.
                    if kind == CLOSE and number in self.dials:
                        self.dials[number].cancel()
                elif kind == DATA:
                    stream.received(payload)
                elif kind == GRANT:
                    stream.granted(payload)
                elif kind == CLOSE:
                    wire.streams.pop(number, None)
                    stream.stop()
        finally:
            if self.wire is wire:
                self.wire = None
            self.answers.clear()
            for task in list(self.dials.values()):
                task.cancel()
            wire.close()

    async def dial(self, wire, number, payload):
        reason = await self._dial(wire, number, payload)
        if reason:
            await wire.send(FAILED, number, reason.encode())

    async def _dial(self, wire, number, payload):
        try:
            asked = json.loads(payload)
            address, port = str(asked["address"]), int(asked["port"])
            if not 0 < port < 65536 or not self.permitted(address):
                return "outside"
        except (ValueError, KeyError, TypeError):
            return "outside"
        if number in wire.streams or len(wire.streams) >= STREAMS:
            return "busy"
        try:
            async with asyncio.timeout(DIAL_SECONDS):
                if asked.get("kind") == "udp":
                    loop = asyncio.get_running_loop()
                    _, stream = await loop.create_datagram_endpoint(
                        lambda: Datagrams(wire, number), remote_addr=(address, port)
                    )
                    wire.streams[number] = stream
                else:
                    reader, writer = await asyncio.open_connection(address, port)
                    self.told(address, port)
                    if self.wire is not wire:
                        writer.close()  # the link went away meanwhile
                        return None
                    opened = wire.send(OPENED, number)
                    Pump(wire, number, reader, writer, False, opened)
                    return None
        except TimeoutError:
            self.told(address, port, "timeout")
            return "timeout"
        except ConnectionRefusedError:
            self.told(address, port, "refused")
            return "refused"
        except OSError:
            self.told(address, port, "unreachable")
            return "unreachable"
        await wire.send(OPENED, number)
        return None
