"""How a Windows site proves itself to the hub the first time.

The guided setup only talks to this module, so the way a site pairs can change
without touching the wizard. Today there is one method, the install code from
Sites > Connectors ("<pairing code>.<CA SHA-256>"). A token-based method for a
hub behind a tunnel can be added to METHODS with the same pair() signature.

No win32 imports here, so it runs anywhere and in tests.
"""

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


def read_code(text):
    """Accept the code alone, "HOST CODE", or a whole pasted install command."""
    text = (text or "").strip()
    match = re.search(rf"(?:^|\s)({HOST})\s+({TOKEN})(?:\s|$)", text)
    if match:
        return Code(match.group(1).lower(), match.group(2))
    match = re.fullmatch(TOKEN, text)
    if match:
        return Code(None, text)
    if re.fullmatch(r"[A-Za-z0-9_-]{43}", text):
        raise ValueError(
            "This is an older pairing code. Copy the setup code from Sites > Connectors "
            "on a hub with built-in certificates, or use your own certificates."
        )
    raise ValueError("Paste the whole setup code from Sites > Connectors.")


class InstallCode:
    """One-time code plus the hub CA fingerprint. The site makes its own key."""

    id = "install-code"
    title = "Setup code"
    hint = "Paste the setup code from Sites > Connectors in Stratum. It works once, for one hour."

    def pair(self, host, secret, folder, port=connector_enroll.PORT):
        folder = Path(folder)
        outcome = connector_enroll.enroll(host, secret, folder, port)
        if outcome == "already paired":
            raise ValueError("This folder is already paired")
        networks = (folder / "networks").read_text(encoding="ascii").strip()
        return Paired(outcome.removeprefix("paired as "), networks)


METHODS = {InstallCode.id: InstallCode()}
DEFAULT = InstallCode.id
Failed = connector_enroll.Failed
