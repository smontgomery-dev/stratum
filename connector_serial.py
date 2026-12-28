"""The serial number of a Stratum Sensor.

Every entry in site_connectors gets one when it is made, whatever it runs on: a
mini PC, a virtual machine, Windows or Docker. It stays with that entry for good,
also after the sensor is revoked or uninstalled, and is never given out twice. A
sensor that is installed again is a new entry with a new number.

It looks like ST-7K3F-9Q2M: eight characters after "ST-". The first seven come from
the entry's id, the eighth is a check character, so a number that was typed or read
wrongly is noticed before anything is looked up. The alphabet has no 0, 1, I, O or
U. The number is not a secret and opens nothing.

Kept in site_connectors.serial (166.sql), unique. Standard library only.
"""

import hashlib
import re

ALPHABET = "23456789ABCDEFGHJKLMNPQRSTVWXYZ"  # 31, a prime: see _check
SERIAL = re.compile(f"^ST-[{ALPHABET}]{{4}}-[{ALPHABET}]{{4}}$")


def _check(body):
    """The check character. The alphabet has a prime number of characters and every
    position weighs differently, so one wrong character is always noticed, and so
    are two characters that changed places."""
    total = sum((i + 1) * ALPHABET.index(ch) for i, ch in enumerate(body))
    return ALPHABET[total % len(ALPHABET)]


def make(uid, attempt=0):
    """The serial number for the entry with this id. attempt: after a collision."""
    number = int.from_bytes(
        hashlib.sha256(f"stratum serial {attempt} {uid}".encode()).digest()[:8], "big"
    )
    body = ""
    for _ in range(7):
        number, digit = divmod(number, len(ALPHABET))
        body += ALPHABET[digit]
    body += _check(body)
    return f"ST-{body[:4]}-{body[4:]}"


def read(text):
    """A typed serial number as it is stored, or None when it cannot be one."""
    plain = re.sub(r"[\s-]", "", str(text)).upper()
    plain = plain.removeprefix("ST")
    if len(plain) != 8 or any(ch not in ALPHABET for ch in plain):
        return None
    if _check(plain[:7]) != plain[7]:
        return None
    return f"ST-{plain[:4]}-{plain[4:]}"


def new(c, run, uid):
    """A serial number for a new entry that no other entry has."""
    for attempt in range(100):
        serial = make(uid, attempt)
        if not run(
            c, "SELECT 1 FROM site_connectors WHERE serial=:s", s=serial
        ).first():
            return serial
    raise RuntimeError("No free serial number")


def fill(c, run):
    """Give every entry from before 166.sql its serial number. Returns how many."""
    rows = run(
        c, "SELECT id FROM site_connectors WHERE serial IS NULL ORDER BY id"
    ).all()
    for row in rows:
        run(
            c,
            "UPDATE site_connectors SET serial=:s WHERE id=:i AND serial IS NULL",
            s=new(c, run, row.id),
            i=row.id,
        )
    return len(rows)
