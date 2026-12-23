"""Notes people write about a site, device, switch port, access point, VLAN or client.

Administrators of the site write, change and remove them; everyone who may see client
details there reads them. Notes on clients are keyed by the full MAC address, so only
administrators see those, like nicknames. Operations › Notes lists and searches them all.

A lookup is a POST, which keeps MAC addresses and search words out of URLs and logs.
Nothing here is read from or sent to a device. See docs/notes.md.
"""

from __future__ import annotations

import json
import re
import secrets
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, Field, field_validator

import db
from client_identity import mac_text
from db import now, run
from tenancy import audit, changes, require_admin, require_clients, scope

LONGEST = 4000  # characters in one note
MOST = 200  # notes on one thing
LISTED = 300  # notes in one answer of the Notes page
ON_DEVICE = ("device", "port", "ap")
Kind = Literal["site", "device", "port", "ap", "vlan", "client"]

# Where a note belongs now: a device can have moved since it was written.
FROM = """FROM notes n LEFT JOIN devices d ON d.id=n.device
WHERE n.tenant=:tenant AND (:scope='' OR COALESCE(d.site,n.site)=:scope)"""
COLUMNS = """n.id,n.kind,COALESCE(d.site,n.site) AS site,n.device,d.name AS device_name,
n.ref,n.text,n.author,n.created,n.editor,n.updated,n.version,n.pinned"""


class About(BaseModel):
    """What a note is about: a site, a device, or a port, access point, VLAN or client by ref."""

    kind: Kind
    site: str = Field(default="", max_length=80)
    device: str = Field(default="", max_length=64)
    ref: str = Field(default="", max_length=200)

    @field_validator("ref")
    @classmethod
    def _ref(cls, value):
        if not value.isprintable():
            raise ValueError("The name has characters that cannot be shown")
        return value.strip()


def _written(value):
    value = "\n".join(line.rstrip() for line in value.splitlines()).strip()
    if not value:
        raise ValueError("Write something first")
    if any(not ch.isprintable() and ch not in "\n\t" for ch in value):
        raise ValueError("The note has characters that cannot be shown")
    return value


class Note(About):
    text: str = Field(min_length=1, max_length=LONGEST)

    @field_validator("text")
    @classmethod
    def _text(cls, value):
        return _written(value)


class Change(BaseModel):
    text: str = Field(min_length=1, max_length=LONGEST)
    version: int = Field(ge=1)
    pinned: bool = False

    @field_validator("text")
    @classmethod
    def _text(cls, value):
        return _written(value)


class Search(BaseModel):
    q: str = Field(default="", max_length=120)
    site: str = Field(default="", max_length=80)
    kind: Kind | Literal[""] = ""


def _target(c, user, about: About) -> dict:
    """The checked subject, with the site it is at now. 404 outside the user's scope."""
    who = scope(user)
    out = {"kind": about.kind, "site": None, "device": None, "ref": "", "name": ""}
    if about.kind in ON_DEVICE:
        d = run(
            c,
            """SELECT id,name,site FROM devices WHERE id=:i AND tenant=:tenant
            AND (:scope='' OR site=:scope)""",
            i=about.device,
            **who,
        ).first()
        if not d:
            raise HTTPException(404, "Device unavailable")
        if about.kind != "device" and not about.ref:
            raise HTTPException(422, "Name the port or access point")
        ref = "" if about.kind == "device" else about.ref
        return {**out, "device": d.id, "ref": ref, "name": d.name, "at": d.site}
    if about.kind == "client":
        require_admin(user)
        out["ref"] = mac_text(about.ref) or ""
        if not out["ref"]:
            raise HTTPException(422, "Give the client's full MAC address")
    if about.kind == "vlan":
        if not re.fullmatch(r"[1-9]\d{0,3}", about.ref) or int(about.ref) > 4094:
            raise HTTPException(422, "Give a VLAN number from 1 to 4094")
        out["ref"] = about.ref
    if (
        who["scope"] not in ("", about.site)
        or not run(
            c,
            "SELECT 1 FROM sites WHERE tenant=:t AND name=:s",
            t=who["tenant"],
            s=about.site,
        ).first()
    ):
        raise HTTPException(404, "Site unavailable")
    return {**out, "site": about.site, "name": about.site, "at": about.site}


def _on(c, user, target):
    """The notes on one thing, newest first."""
    return [
        dict(r)
        for r in run(
            c,
            f"""SELECT {COLUMNS} {FROM} AND n.kind=:kind AND n.ref=:ref
            AND {"n.device=:device" if target["device"] else "n.site=:site"}
            ORDER BY n.pinned DESC,n.created DESC,n.id""",
            kind=target["kind"],
            ref=target["ref"],
            **{k: target[k] for k in ("device", "site") if target[k]},
            **scope(user),
        ).mappings()
    ]


def about(user, data: About) -> dict:
    require_clients(user)
    with db.engine.connect() as c:
        return {"notes": _on(c, user, _target(c, user, data))}


def _subject(kind, name, ref):
    """What the audit log calls it. A client by its shortened MAC, as with nicknames."""
    if kind == "client":
        return f"client {ref[:8]}:••:••:•• at {name}"
    if kind == "vlan":
        return f"VLAN {ref} at {name}"
    if kind in ("port", "ap"):
        return f"{'port' if kind == 'port' else 'access point'} {ref} on {name}"
    return f"{kind} {name}"


def add(user, data: Note) -> dict:
    require_admin(user)
    with db.engine.begin() as c:
        target = _target(c, user, data)
        if len(_on(c, user, target)) >= MOST:
            raise HTTPException(
                409, f"This already has {MOST} notes. Remove some first."
            )
        t = now()
        run(
            c,
            """INSERT INTO notes(id,tenant,kind,site,device,ref,text,author,created,updated)
            VALUES(:i,:t,:k,:s,:d,:r,:x,:a,:n,:n)""",
            i=secrets.token_hex(12),
            t=user["tenant"],
            k=target["kind"],
            s=target["site"],
            d=target["device"],
            r=target["ref"],
            x=data.text,
            a=user["name"],
            n=t,
        )
        audit(
            c,
            user,
            "add note",
            _subject(target["kind"], target["name"], target["ref"]),
            target["at"],
            changes(None, {"text": data.text}),
        )
        return {"notes": _on(c, user, target)}


def _held(c, user, uid):
    require_admin(user)
    row = (
        run(c, f"SELECT {COLUMNS} {FROM} AND n.id=:i", i=uid, **scope(user))
        .mappings()
        .first()
    )
    if not row:
        raise HTTPException(404, "This note was removed")
    return dict(row)


def _after(c, user, old, action, detail):
    name = old["device_name"] or old["site"]
    subject = _subject(old["kind"], name, old["ref"])
    audit(c, user, action, subject, old["site"], detail)
    return {"notes": _on(c, user, old | ({"site": None} if old["device"] else {}))}


def change(user, uid, data: Change) -> dict:
    with db.engine.begin() as c:
        old = _held(c, user, uid)
        edited = data.text != old["text"]  # only pinning it is not an edit
        if not run(
            c,
            """UPDATE notes SET text=:x,pinned=:p,editor=:a,updated=:n,version=version+1
            WHERE id=:i AND version=:v""",
            x=data.text,
            p=int(data.pinned),
            a=user["name"] if edited else old["editor"],
            n=now() if edited else old["updated"],
            i=uid,
            v=data.version,
        ).rowcount:
            raise HTTPException(
                409, "Someone else changed this note. Copy your text and open it again."
            )
        detail = changes(
            {"text": old["text"], "pinned": bool(old["pinned"])},
            {"text": data.text, "pinned": data.pinned},
        )
        action = "edit" if edited else "pin" if data.pinned else "unpin"
        return _after(c, user, old, f"{action} note", detail)


def remove(user, uid) -> dict:
    with db.engine.begin() as c:
        old = _held(c, user, uid)
        run(c, "DELETE FROM notes WHERE id=:i", i=uid)
        # The audit log keeps what it said.
        detail = {"before": {"text": old["text"]}, "after": {"text": None}}
        return _after(c, user, old, "remove note", detail)


def marks(user) -> list:
    """[kind, device or site, ref, how many] for the markers in the console's lists."""
    require_clients(user)
    clients = "" if user["role"] == "admin" else " AND n.kind<>'client'"
    with db.engine.connect() as c:
        return [
            list(r)
            for r in run(
                c,
                f"""SELECT n.kind,COALESCE(n.device,n.site),n.ref,COUNT(*) {FROM}{clients}
                GROUP BY n.kind,COALESCE(n.device,n.site),n.ref ORDER BY 1,2,3""",
                **scope(user),
            )
        ]


def search(user, data: Search) -> dict:
    """Operations › Notes: every note the person may read, last changed first."""
    require_clients(user)
    who = scope(user)
    clients = "" if user["role"] == "admin" else " AND n.kind<>'client'"
    with db.engine.connect() as c:
        rows = [
            dict(r)
            for r in run(
                c,
                f"SELECT {COLUMNS} {FROM}{clients} ORDER BY n.updated DESC,n.id",
                **who,
            ).mappings()
        ]
        points, names = {}, {}
        for uid in {r["device"] for r in rows if r["kind"] == "ap"}:
            latest = run(c, "SELECT latest FROM devices WHERE id=:i", i=uid).scalar()
            for p in json.loads(latest or "{}").get("access_points") or []:
                points[uid, p.get("id")] = p.get("name")
        if any(r["kind"] == "client" for r in rows):
            # The name a client was last seen with, what DHCP knows, then its nickname.
            for source in (
                "name,last_seen AS seen FROM client_places",
                "hostname AS name,last_seen AS seen FROM client_identities",
                "name,updated AS seen FROM client_aliases",
            ):
                for r in run(
                    c,
                    f"""SELECT site,mac,{source} WHERE tenant=:t AND mac IN
                    (SELECT ref FROM notes WHERE tenant=:t AND kind='client') ORDER BY seen""",
                    t=who["tenant"],
                ):
                    if r.name:
                        names[r.site, r.mac] = r.name
    q = data.q.strip().lower()
    mac = mac_text(data.q)
    found = []
    for r in rows:
        r["name"] = (
            points.get((r["device"], r["ref"]))
            if r["kind"] == "ap"
            else f"VLAN {r['ref']}"
            if r["kind"] == "vlan"
            else names.get((r["site"], r["ref"]))
        )
        if data.site and r["site"] != data.site:
            continue
        if data.kind and r["kind"] != data.kind:
            continue
        keys = ("text", "author", "editor", "site", "device_name", "ref", "name")
        if (
            q
            and not (mac and r["ref"] == mac)
            and not any(q in (r[k] or "").lower() for k in keys)
        ):
            continue
        found.append(r)
    return {"notes": found[:LISTED], "total": len(found), "all": len(rows)}
