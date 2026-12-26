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
import urllib.error
import urllib.request
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from websockets.asyncio.client import connect

from connector_link import (
    PATH,
    WIRE_LOG,
    TunnelRefused,
    access_headers,
    active_identity,
    channel_mode,
    check_file,
    fetch_headers,
    harden,
    hub_context,
    is_hub,
    public_context,
    tls,
    tunnel_client,
    tunnel_mode,
)

PORT = 443


class Failed(Exception):
    """A message that is safe to print."""


USED = (
    "Stratum did not accept the setup code. A code works once, for one hour. "
    "Create a new one in Sites > Stratum Sensors and paste it again."
)


def problem(error, host):
    """Why the hub could not be reached, in words someone at the site can act on.

    Only the kind of failure decides the text: an exception's own message can
    carry addresses or parts of the exchange, so it is never shown."""
    from websockets.exceptions import ConnectionClosed, InvalidStatus

    if isinstance(error, Failed):
        return str(error)
    if isinstance(error, socket.gaierror):
        return (
            f"This computer could not find {host}. Check the address in the setup "
            "code and that this computer can resolve public names (DNS)."
        )
    if isinstance(error, ssl.SSLCertVerificationError):
        return (
            f"The secure connection to {host} could not be verified. Check this "
            "computer's date and time, and that no web filter is inspecting "
            f"HTTPS traffic to {host}."
        )
    if isinstance(error, TunnelRefused):
        return (
            f"{host} answered, but it is not the Stratum server this setup code "
            "belongs to. Check the address, or create a new setup code."
        )
    if isinstance(error, ssl.SSLError):
        return (
            f"{host} answered on TCP 443 but not with a secure connection Stratum "
            "accepts. A proxy or web filter may be in the way."
        )
    if isinstance(error, InvalidStatus):
        import connector

        return connector.refusal(error)[1]
    if isinstance(error, ConnectionClosed):
        return USED
    if isinstance(error, ConnectionRefusedError):
        return (
            f"{host} refused the connection on TCP 443. Check that the Stratum "
            "server is running and that 443 is published to it."
        )
    if isinstance(error, TimeoutError):
        return (
            f"{host} did not answer on TCP 443. Allow outbound HTTPS (TCP 443) "
            "from this computer to it, then try again."
        )
    if isinstance(error, PermissionError):
        return (
            "Stratum did not accept this Stratum Sensor. It may have been removed in "
            "Sites > Stratum Sensors. Create a new setup code and pair again."
        )
    if isinstance(error, OSError):
        return (
            f"This computer could not reach {host} on TCP 443. Check its network "
            "connection and that outbound HTTPS is allowed."
        )
    return (
        f"The connection to {host} stopped unexpectedly "
        f"({type(error).__name__}). Try again in a minute."
    )


def parse(token):
    code, _, pin = (token or "").strip().rpartition(".")
    if not code or len(pin) != 64 or any(ch not in "0123456789abcdef" for ch in pin):
        raise Failed("The install token is incomplete. Copy the whole command again.")
    return code, pin


async def exchange(host, port, code, pin, request_pem):
    # Certificate checks happen below against the pinned CA, before any secret is sent.
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    harden(context)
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
            if not leaf_der or not is_hub(
                x509.load_der_x509_certificate(leaf_der), ca, host
            ):
                raise Failed(
                    "The hub's certificate was not issued by its authority. Nothing was sent."
                )
            await ws.send(json.dumps({"code": code, "csr": request_pem}))
            reply = json.loads(await asyncio.wait_for(ws.recv(), 20))
            return ca_pem, reply
    finally:
        sock.close()


async def tunnel_exchange(host, port, code, pin, request_pem):
    """Pair through Cloudflare Tunnel: public TLS to the proxy, then the hub proves
    its key against the pinned CA inside the channel before the code is sent."""
    context = public_context()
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
            additional_headers=access_headers(),
        ) as ws:
            try:
                channel, ca_pem = await tunnel_client(ws, host, "enroll", pin=pin)
            except TunnelRefused as refused:
                if str(refused) == "ca":
                    raise Failed(
                        "The hub's certificate authority does not match the install token. "
                        "Nothing was sent. Check the address, or create a new command."
                    ) from None
                raise Failed(
                    "The hub could not prove its identity for this address. Nothing was sent."
                ) from None
            await channel.send(json.dumps({"code": code, "csr": request_pem}))
            reply = json.loads(await asyncio.wait_for(channel.recv(), 20))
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
            (tunnel_exchange if tunnel_mode() else exchange)(
                host,
                port,
                code,
                pin,
                request.public_bytes(serialization.Encoding.PEM).decode("ascii"),
            )
        )
    except Failed:
        raise
    except Exception as exc:  # noqa: BLE001 - say the kind, never the exchange
        raise Failed(problem(exc, host)) from None
    cert = reply.get("cert") if isinstance(reply, dict) else None
    if not isinstance(cert, str) or not cert.startswith("-----BEGIN CERTIFICATE-----"):
        raise Failed(USED)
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
    return f"paired as {reply.get('name') or 'Stratum Sensor'}"


FILES = ("install.sh", "install.ps1", "bundle.tar.gz")


AGENT = "StratumConnector"


def refused(error) -> str:
    """Who refused a download and what to do, from the status and the headers.
    Nothing from the answer's body is repeated."""
    headers = error.headers or {}
    edge = bool(headers.get("cf-ray")) or str(headers.get("server", "")).lower() == (
        "cloudflare"
    )
    if error.code == 403 and (edge or headers.get("cf-mitigated")):
        return (
            "Cloudflare refused it before it reached Stratum (HTTP 403). Check the "
            "security rules and Access policy for this hostname"
        )
    if error.code == 403:
        return (
            "Stratum refused it (HTTP 403). This Stratum Sensor may have been removed in "
            "Sites > Stratum Sensors, or this computer's clock is wrong"
        )
    return f"the server answered HTTP {int(error.code)}"


def fetch(host, folder, out, names, port=PORT):
    """Download install files as the paired connector, verifying the hub as usual.

    Direct: mutual TLS against the hub CA. Tunnel: the proxy's public certificate,
    with each request signed by this site's key (the files are checked by SHA-256
    in install.sh either way). When CONNECTOR_STATE names the launcher's state
    folder, the key the connector rotated to is used; otherwise the pairing one."""
    state = os.getenv("CONNECTOR_STATE")
    folder = active_identity(folder, Path(state) if state else None)
    # A key in a TPM or Windows key storage signs each request, as in tunnel mode.
    signing = channel_mode(folder)
    context = (
        public_context()
        if tunnel_mode()
        else hub_context(folder)
        if signing
        else tls(folder, server=False)
    )
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=context),
        urllib.request.ProxyHandler({}),
    )
    for name in names:
        if name not in FILES:
            raise Failed(f"Unknown file {name}")
        path = f"/stratum/site/{name}"
        request = urllib.request.Request(f"https://{host}:{port}{path}")
        signed = fetch_headers(folder, path) if signing else {}
        access = access_headers() if tunnel_mode() else {}
        # The name the connector's own link uses. Python's default one is refused
        # by Cloudflare's browser check, so an update through a tunnel got a 403.
        request.add_header("User-Agent", AGENT)
        for key, value in {**signed, **access}.items():
            request.add_header(key, value)
        try:
            with opener.open(request, timeout=60) as response:
                data = response.read(64 * 1024 * 1024)
                answer = response.headers
        except urllib.error.HTTPError as exc:
            raise Failed(f"Could not download {name}: {refused(exc)}") from None
        except OSError as exc:
            raise Failed(f"Could not download {name} ({type(exc).__name__})") from None
        if signed:
            # Only the proxy's certificate protected this download, and install.sh
            # runs as root: the hub this site paired with must have signed the file.
            try:
                check_file(folder, host, path, signed["X-Stratum-Time"], data, answer)
            except TunnelRefused:
                raise Failed(
                    f"{name} was not signed by the Stratum server this site is paired "
                    "with. Nothing was changed. Update the Stratum server, or check "
                    f"for a proxy changing downloads from {host}."
                ) from None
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
    print(f"Stratum Sensor {outcome}.")
