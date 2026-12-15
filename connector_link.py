"""Wire constants and trust settings shared by the hub and the site service."""

import logging
import ssl
from pathlib import Path

PATH = "/stratum/connector/v1"
MAX_RESULT = 16 * 1024 * 1024
# Even debug logging must never include handshake contents or job payloads.
WIRE_LOG = logging.getLogger("connector.wire")
WIRE_LOG.disabled = True


def tls(directory, *, server):
    folder = Path(directory)
    if server:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_verify_locations(cafile=folder / "ca.pem")
    else:
        context = ssl.create_default_context(cafile=folder / "ca.pem")
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(
        folder / "cert.pem", folder / "key.pem", password=lambda: b""
    )
    return context
