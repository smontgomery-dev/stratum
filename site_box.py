"""What a site connector tells Stratum about the computer it runs on.

Two things travel in the connector's normal check-in, inside its encrypted link:

- Credentials found at the site. None may be kept there. The connector uses none,
  and says so when an earlier setup left one: it names the kind, never the value.
- The report of the box guard (box_guard.py), where this computer was set up as a
  managed box (docs/connector-box.md). The guard runs as root on the host and writes
  box.json into the updater's folder, which the connector can read and not write.

The recovery key of the box's disk is in the same folder, sealed to the Stratum
server (sealed.py). Nothing at the site can open it. It is sent when the server asks.

Standard library only.
"""

import base64
import hashlib
import json
import os
import re
import time
from pathlib import Path

LOOK_EVERY = 15  # seconds between looks at the files
SAY_EVERY = 300  # an unchanged report is repeated this often
REPORT_BYTES = 64 * 1024
SEALED_BYTES = 4096
REPORT, RECOVERY = "box.json", "recovery.sealed"
SERIAL = re.compile(r"ST-[0-9A-Z]{4}-[0-9A-Z]{4}")


def folder():
    """The updater's folder: written by root on the host, read-only here."""
    status = os.getenv("OUTER_STATUS", "").strip()
    return Path(status).parent if status else Path("/updater")


def held(identity):
    """The kinds of credentials an earlier setup left at this site."""
    found = []
    if (Path(identity) / "guard-grants.json").exists():
        found.append("switch-account")
    if os.getenv("CF_ACCESS_CLIENT_SECRET", "").strip():
        found.append("access-token")
    if "@" in os.getenv("CONNECTOR_PROXY", ""):
        found.append("proxy-password")
    return found


def _read(name, limit):
    try:
        with (folder() / name).open("rb") as source:
            data = source.read(limit + 1)
    except OSError:
        return None
    return data if 0 < len(data) <= limit else None


class Box:
    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.looked = self.said = None
        self.current: dict = {}
        self.delivered = None
        self.wanted = False
        self.serial = None

    def message(self, identity):
        """The report when it changed or is due again, else None."""
        t = self.clock()
        if self.looked is None or t - self.looked >= LOOK_EVERY:
            self.looked = t
            self.current = {"held": held(identity)}
            raw = _read(REPORT, REPORT_BYTES)
            if raw:
                try:
                    report = json.loads(raw)
                except ValueError:
                    report = None
                if isinstance(report, dict):
                    self.current["report"] = report
            sealed = _read(RECOVERY, SEALED_BYTES)
            if sealed:
                self.current["recovery"] = hashlib.sha256(sealed).hexdigest()
        digest = hashlib.sha256(
            json.dumps(self.current, sort_keys=True).encode()
        ).hexdigest()
        due = self.said is None or t - self.said >= SAY_EVERY
        if digest == self.delivered and not due and not self.wanted:
            return None
        message = dict(self.current)
        if self.wanted and (sealed := _read(RECOVERY, SEALED_BYTES)):
            message["sealed"] = base64.b64encode(sealed).decode("ascii")
        return message

    def note_serial(self, reply):
        """Keep the serial number Stratum gave this sensor where the box's own screen
        finds it: the file "serial" in the connector's state. It is a label, not a
        secret, and nothing reads it back."""
        serial = reply.get("serial") if isinstance(reply, dict) else None
        if not isinstance(serial, str) or not SERIAL.fullmatch(serial):
            return
        if serial == self.serial:
            return
        place = Path(os.getenv("CONNECTOR_STATE", "connector-state")) / "serial"
        try:
            place.write_text(serial + "\n", encoding="ascii")
        except OSError:
            return
        self.serial = serial

    def answered(self, sent, reply):
        """The server has what was sent. Its reply may ask for the sealed key."""
        if not sent:
            return
        self.said = self.clock()
        plain = {k: v for k, v in sent.items() if k != "sealed"}
        self.delivered = hashlib.sha256(
            json.dumps(plain, sort_keys=True).encode()
        ).hexdigest()
        self.note_serial(reply)
        self.wanted = (
            isinstance(reply, dict)
            and reply.get("send") == "recovery"
            and "sealed" not in sent
        )
