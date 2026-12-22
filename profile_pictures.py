"""Profile pictures: each person sets their own, shown next to their name.

The browser crops and re-encodes the chosen file to a small square, which also
drops camera metadata. The server accepts only a small PNG or JPEG, checked from
its own bytes, and hands it back as a data URL that never opens as a page.
"""

import base64
import binascii
import hashlib
import struct

from fastapi import HTTPException
from pydantic import BaseModel, Field

from db import now, run
from tenancy import delegation, list_members, log

MAX_BYTES = 200_000
MAX_SIDE = 512
PNG = b"\x89PNG\r\n\x1a\n"


class Picture(BaseModel, extra="forbid"):
    image: str = Field(min_length=1, max_length=(MAX_BYTES + 2) // 3 * 4)


def _jpeg_size(data: bytes) -> tuple[int, int] | None:
    """Width and height from the first frame header."""
    at = 2
    while at + 9 <= len(data) and data[at] == 0xFF:
        marker = data[at + 1]
        if marker == 0xFF:  # Fill byte before a marker.
            at += 1
            continue
        length = struct.unpack(">H", data[at + 2 : at + 4])[0]
        if 0xC0 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC):
            height, width = struct.unpack(">HH", data[at + 5 : at + 9])
            return width, height
        if length < 2 or marker == 0xDA:
            return None
        at += 2 + length
    return None


def inspect(data: bytes) -> tuple[str, tuple[int, int]] | None:
    """The type and size of a PNG or JPEG, or None for anything else."""
    if data.startswith(PNG) and data[12:16] == b"IHDR" and len(data) >= 33:
        return "image/png", struct.unpack(">II", data[16:24])
    if data.startswith(b"\xff\xd8\xff") and (size := _jpeg_size(data)):
        return "image/jpeg", size
    return None


def revision(c, name: str) -> str:
    """Changes with the picture; empty without one."""
    return (
        run(c, "SELECT revision FROM user_pictures WHERE username=:n", n=name).scalar()
        or ""
    )


def revisions(c) -> dict[str, str]:
    return dict(run(c, "SELECT username,revision FROM user_pictures").all())


def save(c, name: str, picture: Picture) -> dict:
    try:
        data = base64.b64decode(picture.image, validate=True)
    except (binascii.Error, ValueError):
        raise HTTPException(422, "The picture could not be read.") from None
    found = inspect(data) if len(data) <= MAX_BYTES else None
    if not found:
        raise HTTPException(422, "Use a PNG or JPEG picture.")
    mime, (width, height) = found
    if width != height or not 1 <= width <= MAX_SIDE:
        raise HTTPException(
            422, f"The picture must be square, at most {MAX_SIDE} pixels wide."
        )
    values = {
        "n": name,
        "m": mime,
        "i": base64.b64encode(data).decode(),
        "r": hashlib.sha256(data).hexdigest()[:16],
        "t": now(),
    }
    run(
        c,
        """INSERT INTO user_pictures(username,mime,image,revision,updated)
        VALUES(:n,:m,:i,:r,:t) ON CONFLICT(username) DO UPDATE SET
        mime=excluded.mime,image=excluded.image,revision=excluded.revision,
        updated=excluded.updated""",
        **values,
    )
    log(c, name, "set profile picture", name)
    return {"picture": values["r"]}


def remove(c, name: str) -> dict:
    if run(c, "DELETE FROM user_pictures WHERE username=:n", n=name).rowcount:
        log(c, name, "remove profile picture", name)
    return {"picture": ""}


def read(c, user, name: str) -> dict:
    """Your own picture, or one of a person listed on your Administrators page.
    Anyone else reads as no picture, so the answer never confirms an account."""
    if name != user["name"] and not user["platform_admin"]:
        delegation(user)
        if name not in {p["username"] for p in list_members(c, user)}:
            raise HTTPException(404, "No picture")
    row = run(
        c, "SELECT mime,image,revision FROM user_pictures WHERE username=:n", n=name
    ).first()
    if row is None:
        raise HTTPException(404, "No picture")
    return {"picture": row.revision, "image": f"data:{row.mime};base64,{row.image}"}
