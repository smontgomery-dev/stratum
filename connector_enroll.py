"""Pair this site with the hub using an install token. Runs once on the site host.

The token is "<pairing code>.<CA SHA-256>". The site connects over TLS, asks for
the hub's CA, checks its fingerprint against the token and that the hub's own
certificate was issued by it, and only then sends the pairing code with a
certificate request for a key generated here. The private key never leaves
this host. Writes cert.pem, key.pem, ca.pem and networks to CONNECTOR_TLS.

Environment: CONNECTOR_HOST, STRATUM_TOKEN, CONNECTOR_TLS (default /site-tls).

"fetch OUT NAME..." downloads the hub's current install files over mutual TLS
once paired, so a site can be rebuilt without a new pairing code.
"""

import asyncio
import hashlib
import json
import os
import socket
import ssl
import sys
import urllib.request
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import NameOID
from websockets.asyncio.client import connect

from connector_link import PATH, WIRE_LOG, tls

PORT = 443


class Failed(Exception):
    """A message that is safe to print."""


def parse(token):
    code, _, pin = (token or "").strip().rpartition(".")
    if not code or len(pin) != 64 or any(ch not in "0123456789abcdef" for ch in pin):
        raise Failed("The install token is incomplete. Copy the whole command again.")
    return code, pin


def issued_by(leaf, ca):
    """True when ca signed leaf. Only the pinned CA is trusted, nothing else."""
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


async def exchange(host, port, code, pin, request_pem):
    # Certificate checks happen below against the pinned CA, before any secret is sent.
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    sock = await asyncio.to_thread(socket.create_connection, (host, port), 10)
    try:
        sock.setblocking(False)
        async with connect(
            f"wss://{host}:{port}{PATH}",
            sock=sock,
            server_hostname=host,
            ssl=context,
            proxy=None,
            compression=None,
            logger=WIRE_LOG,
            open_timeout=10,
            close_timeout=3,
            max_size=65536,
        ) as ws:
            leaf_der = ws.transport.get_extra_info("ssl_object").getpeercert(
                binary_form=True
            )
            await ws.send("ca")
            ca_pem = await asyncio.wait_for(ws.recv(), 10)
            ca = x509.load_pem_x509_certificate(ca_pem.encode("ascii"))
            der = ca.public_bytes(serialization.Encoding.DER)
            if hashlib.sha256(der).hexdigest() != pin:
                raise Failed(
                    "The hub's certificate authority does not match the install token. "
                    "Nothing was sent. Check the address, or create a new command."
                )
            if not leaf_der or not issued_by(
                x509.load_der_x509_certificate(leaf_der), ca
            ):
                raise Failed(
                    "The hub's certificate was not issued by its authority. Nothing was sent."
                )
            await ws.send(json.dumps({"code": code, "csr": request_pem}))
            reply = json.loads(await asyncio.wait_for(ws.recv(), 20))
            return ca_pem, reply
    finally:
        sock.close()


def enroll(host, token, folder, port=PORT):
    folder = Path(folder)
    if (folder / "cert.pem").is_file() and (folder / "key.pem").is_file():
        return "already paired"
    code, pin = parse(token)
    key = ec.generate_private_key(ec.SECP256R1())
    request = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "stratum-site")])
        )
        .sign(key, hashes.SHA256())
    )
    try:
        ca_pem, reply = asyncio.run(
            exchange(
                host,
                port,
                code,
                pin,
                request.public_bytes(serialization.Encoding.PEM).decode("ascii"),
            )
        )
    except Failed:
        raise
    except Exception as exc:  # noqa: BLE001 - print the kind, never the exchange
        raise Failed(
            f"Pairing failed ({type(exc).__name__}). Check that {host} is reachable on "
            "TCP 443 and that the command was used within an hour, only once."
        ) from None
    cert = reply.get("cert") if isinstance(reply, dict) else None
    if not isinstance(cert, str) or not cert.startswith("-----BEGIN CERTIFICATE-----"):
        raise Failed("The hub did not accept the pairing code.")
    issued = x509.load_pem_x509_certificate(cert.encode("ascii"))
    if issued.public_key().public_numbers() != key.public_key().public_numbers():
        raise Failed("The hub returned a certificate for another key.")
    folder.mkdir(parents=True, exist_ok=True)
    old = os.umask(0o077)
    try:
        (folder / "key.pem").write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
    finally:
        os.umask(old)
    (folder / "cert.pem").write_text(cert, encoding="ascii")
    (folder / "ca.pem").write_text(ca_pem, encoding="ascii")
    (folder / "networks").write_text(
        str(reply.get("networks") or "") + "\n", encoding="ascii"
    )
    return f"paired as {reply.get('name') or 'connector'}"


FILES = ("install.sh", "install.ps1", "bundle.tar.gz")


def fetch(host, folder, out, names, port=PORT):
    """Download install files as the paired connector, verifying the hub as usual."""
    context = tls(folder, server=False)
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=context),
        urllib.request.ProxyHandler({}),
    )
    for name in names:
        if name not in FILES:
            raise Failed(f"Unknown file {name}")
        url = f"https://{host}:{port}/stratum/site/{name}"
        try:
            with opener.open(url, timeout=60) as response:
                data = response.read(64 * 1024 * 1024)
        except OSError as exc:
            raise Failed(f"Could not download {name} ({type(exc).__name__})") from None
        (Path(out) / name).write_bytes(data)


if __name__ == "__main__":
    if sys.argv[1:2] == ["fetch"] and len(sys.argv) >= 4:
        try:
            fetch(
                os.getenv("CONNECTOR_HOST", ""),
                os.getenv("CONNECTOR_TLS", "/site-tls"),
                sys.argv[2],
                sys.argv[3:],
            )
        except Failed as exc:
            sys.exit(str(exc))
        sys.exit(0)
    try:
        outcome = enroll(
            os.getenv("CONNECTOR_HOST", ""),
            os.getenv("STRATUM_TOKEN", ""),
            os.getenv("CONNECTOR_TLS", "/site-tls"),
        )
    except Failed as exc:
        sys.exit(str(exc))
    print(f"Stratum site connector {outcome}.")
