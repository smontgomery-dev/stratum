"""How a Windows site proves itself to the hub the first time.

The guided setup only talks to this module, so the way a site pairs can change
without touching the wizard. Today there is one method, the install code from
Sites > Connectors ("[https://]HOST <pairing code>.<CA SHA-256>"). With https://
the hub is published through Cloudflare Tunnel: pairing and the service use
the tunnel transport, and the hub proves its key inside the channel.

No win32 imports here, so it runs anywhere and in tests.
"""

import contextlib
import os
import re
from dataclasses import dataclass
from pathlib import Path

import connector_enroll

HOST = r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?"
TOKEN = r"[A-Za-z0-9_-]{43}\.[0-9a-f]{64}"


@dataclass
class Paired:
    """What setup needs after pairing. Files are in the folder pair() was given."""

    name: str
    networks: str


@dataclass
class Code:
    host: str | None
    secret: str
    # "tunnel" when the setup code names the hub as https://HOST: Stratum is
    # published through Cloudflare Tunnel and the hub proves itself inside the
    # channel. None when the code alone was pasted.
    transport: str | None = None


def read_code(text):
    """Accept the code alone, "[https://]HOST CODE", or a pasted install command."""
    text = (text or "").strip()
    match = re.search(rf"(?:^|\s)(https://)?({HOST})/?\s+({TOKEN})(?:\s|$)", text)
    if match:
        transport = "tunnel" if match.group(1) else "tls"
        return Code(match.group(2).lower(), match.group(3), transport)
    match = re.fullmatch(TOKEN, text)
    if match:
        return Code(None, text)
    if re.fullmatch(r"[A-Za-z0-9_-]{43}", text):
        raise ValueError(
            "This is only the one-time code. In Stratum choose Copy setup code on the "
            "Windows app tab and paste the whole line, which starts with the hub's name."
        )
    raise ValueError("Paste the whole setup code from Sites > Stratum Sensors.")


@contextlib.contextmanager
def transport_env(transport):
    """connector_link reads CONNECTOR_TRANSPORT; set it for one pairing or probe."""
    before = os.environ.get("CONNECTOR_TRANSPORT")
    os.environ["CONNECTOR_TRANSPORT"] = "tunnel" if transport == "tunnel" else "tls"
    try:
        yield
    finally:
        if before is None:
            os.environ.pop("CONNECTOR_TRANSPORT", None)
        else:
            os.environ["CONNECTOR_TRANSPORT"] = before


class InstallCode:
    """One-time code plus the hub CA fingerprint. The site makes its own key."""

    id = "install-code"
    title = "Setup code"
    hint = "Paste the setup code from Sites > Stratum Sensors in Stratum. It works once, for one hour."

    def pair(self, host, secret, folder, port=connector_enroll.PORT, transport="tls"):
        folder = Path(folder)
        with transport_env(transport):
            outcome = connector_enroll.enroll(host, secret, folder, port)
        if outcome == "already paired":
            raise ValueError("This folder is already paired")
        networks = (folder / "networks").read_text(encoding="ascii").strip()
        return Paired(outcome.removeprefix("paired as "), networks)


METHODS = {InstallCode.id: InstallCode()}
DEFAULT = InstallCode.id
Failed = connector_enroll.Failed
problem = connector_enroll.problem
