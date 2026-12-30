"""The page a Stratum Relay serves to its own site on TCP 447: Stratum's half.

The relay's half is feed_serve.Page. There are two ways to sign in at that page, and this
module is behind both:

- With a Stratum sign-in. The relay's page sends the browser here. An administrator of the
  relay's site, signed in as always, says yes (approve). Stratum tells the relay so over the
  relay's own link, and sends the browser back to the relay with a code for one use. The
  relay never sees a Stratum password.
- With the relay's own sign-in: the user "relay" and a password that changes every 12
  hours. Stratum makes the passwords from a seed that never leaves this server, shows the
  current one to an administrator who asks (reveal, in the audit log) and sends the relay
  only fingerprints of the passwords of the next 30 days. So the page also opens while the
  relay cannot reach Stratum, and nothing at the site says what a password is.

The browser is only ever sent to the address the relay reported itself.
"""

import hashlib
import hmac
import ipaddress
import json
import re
import secrets
from functools import lru_cache
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, Field

import connector_log
import db
import security
import tenancy
from db import now, run
from feed_serve import (
    ALPHABET,
    GRACE,
    PAGE_PORT,
    PAGE_USER,
    ROTATE,
    WINDOWS,
    page_fingerprint,
    page_window,
)

GRANT = 120  # seconds a yes counts
GRANTS = 10  # of one relay at once
FRESH = 180  # seconds a relay's word about its page counts as now

# ------------------------------------------------------------------- the passwords


def _row(c, uid):
    row = run(c, "SELECT * FROM connector_web WHERE connector=:i", i=uid).first()
    if row is None:
        seed = db.vault().encrypt(secrets.token_bytes(32)).decode()
        run(
            c,
            """INSERT INTO connector_web(connector,seed) VALUES(:i,:s)
            ON CONFLICT(connector) DO NOTHING""",
            i=uid,
            s=seed,
        )
        row = run(c, "SELECT * FROM connector_web WHERE connector=:i", i=uid).one()
    return row


def password(seed: bytes, generation: int, window: int) -> str:
    """The relay's password in one window of 12 hours: 100 random bits, in four groups
    that can be read out and typed."""
    made = hmac.new(seed, f"relay page {generation} {window}".encode(), hashlib.sha256)
    number = int.from_bytes(made.digest()[:13], "big") >> 4
    letters = "".join(ALPHABET[(number >> (5 * i)) & 31] for i in range(20))
    return "-".join(letters[i : i + 5] for i in range(0, 20, 5))


@lru_cache(maxsize=512)
def _prints(uid, sealed, generation, first):
    seed = db.vault().decrypt(sealed.encode())
    return {
        str(w): page_fingerprint(uid, w, password(seed, generation, w))
        for w in range(first, first + WINDOWS)
    }


def config(c, remote):
    """The part "web" of a relay's settings (connector_hub.site_config)."""
    known = run(c, "SELECT serial FROM site_connectors WHERE id=:i", i=remote["id"]).first()  # fmt: skip
    if known is None:
        return {"on": False}  # deleted a moment ago: nothing can belong to it
    row = _row(c, remote["id"])
    if not row.enabled:
        return {"on": False}
    url = security.public_url()
    return {
        "on": True,
        "id": remote["id"],
        "name": (remote.get("name") or "")[:80],
        "site": (remote.get("site") or "")[:80],
        "serial": known.serial or "",
        # Where the page sends a browser for a Stratum sign-in. Only over HTTPS.
        "url": url
        if re.fullmatch(r"https://[A-Za-z0-9.-]{1,253}(:\d{1,5})?(/[\w./~-]*)?", url)
        else "",
        "org": remote["tenant"]
        if re.fullmatch(r"[\w.-]{1,80}", remote["tenant"], re.ASCII)
        else "",
        "keys": _prints(remote["id"], row.seed, row.generation, page_window(now()) - 1),
    }


# ------------------------------------------------------------------- from the relay


class Event(BaseModel):
    n: int = Field(ge=1, lt=1 << 53)
    at: int = Field(ge=0, lt=1 << 40)
    kind: Literal[
        "signed-in",
        "signed-out",
        "wrong",
        "locked",
        "settings",
        "restart-software",
        "restart-computer",
        "network",
    ]
    address: str = Field(default="", max_length=45)
    user: str = Field(default="", max_length=100)
    how: Literal["", "own", "stratum"] = ""


class Said(BaseModel):
    now: int = Field(ge=0, lt=1 << 40)
    port: int = Field(ge=1, le=65535)
    listening: bool
    print: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    trouble: str | None = Field(default=None, max_length=300)
    sessions: int = Field(ge=0, le=1000)
    events: list[Event] = Field(default_factory=list, max_length=20)


WORDS = {
    "signed-in": ("signed in at the relay's page", "sign in at relay page", ""),
    "settings": (
        "changed settings on the relay's page",
        "change relay page settings",
        "",
    ),
    "restart-software": (
        "restarted the relay software from its page",
        "restart relay software at its page",
        "",
    ),
    "restart-computer": (
        "restarted the whole relay from its page",
        "restart whole relay at its page",
        "",
    ),
    "network": (
        "asked for a new network address of the relay on its page",
        "change relay network address at its page",
        "",
    ),
    "locked": ("", "", "bad"),
}


def _address(text):
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return "an unknown address"


def accept_from_site(c, remote, raw):
    """What a relay says about its page. The reply: which events are here, and every
    yes that still waits for it."""
    if raw is None:
        return None
    said = Said.model_validate(raw)
    uid, t = remote["id"], now()
    row = _row(c, uid)
    have = row.have
    for event in sorted(said.events, key=lambda e: e.n):
        if event.n <= have:
            continue
        have = event.n
        named = "".join(ch for ch in event.user if ch.isprintable())[:100]
        who = (
            "Somebody with the relay's own sign-in" if event.how == "own" else named
        ) or "Somebody"
        where = _address(event.address)
        if event.kind == "locked":
            connector_log.note(
                c,
                uid,
                "page",
                f"Too many wrong passwords at its page from {where}. That address has to wait 10 minutes",
                tone="bad",
            )
            continue
        if event.kind not in WORDS:
            continue  # a wrong password alone, or a sign-out
        words, action, _ = WORDS[event.kind]
        connector_log.note(c, uid, "page", f"{who} {words}, from {where}")
        tenancy.log(
            c,
            named if event.how == "stratum" and named else "relay sign-in",
            action,
            remote.get("name") or uid,
            remote["tenant"],
            remote["site"],
            {
                "from": where,
                "with": "Stratum sign-in"
                if event.how == "stratum"
                else "the relay's own sign-in",
            },
        )
    report = said.model_dump(exclude={"events", "now"})
    text = json.dumps(report, sort_keys=True)
    if text != row.report or have != row.have or t - (row.reported or 0) > 30:
        run(
            c,
            "UPDATE connector_web SET report=:r,reported=:t,have=:h WHERE connector=:i",
            r=text,
            t=t,
            h=have,
            i=uid,
        )
    run(
        c,
        "DELETE FROM connector_web_grants WHERE connector=:i AND created<:cut",
        i=uid,
        cut=t - GRANT,
    )
    grants = [
        {"request": g.request, "code": g.code, "user": g.username}
        for g in run(
            c,
            "SELECT request,code,username FROM connector_web_grants WHERE connector=:i",
            i=uid,
        )
    ]
    return {"have": have, **({"grants": grants} if grants else {})}


# ----------------------------------------------------------------- for administrators


def _connector(c, user, uid, *, organization=True):
    """A relay this administrator may open the page of. An administrator of the relay's
    site is enough to sign in there; the rest needs the whole organization."""
    row = run(
        c,
        """SELECT id,name,site,tenant,lan_address,last_seen,session_id,certificate,expires
        FROM site_connectors WHERE id=:i AND tenant=:t AND revoked IS NULL
        AND certificate IS NOT NULL""",
        i=uid,
        t=user["tenant"],
    ).first()
    allowed = user["role"] == "admin" and (
        not user["scope"] or (not organization and row and user["scope"] == row.site)
    )
    if not allowed:
        tenancy.denied(user, "relay page")
        raise HTTPException(403, "Insufficient administrative access")
    if not row:
        raise HTTPException(404, "Stratum Relay unavailable.")
    return row


def _online(row):
    import connectors

    return connectors.connection_state(row, now()) == "connected"


def _reported(held, t):
    try:
        report = json.loads(held.report or "null")
    except ValueError:
        report = None
    fresh = bool(report) and t - (held.reported or 0) < FRESH
    return report if isinstance(report, dict) else None, fresh


def _address_of(lan, report):
    """https://address:port of the page, from what the relay itself reported, or None."""
    try:
        address = ipaddress.IPv4Address(lan or "")
    except ValueError:
        return None
    if not address.is_private or address.is_loopback:
        return None
    port = (report or {}).get("port") or PAGE_PORT
    return f"https://{address}" + ("" if port == 443 else f":{port}")


def summary(c, row, online):
    """For the page of one relay in Stratum (connector_health.view)."""
    held = run(c, "SELECT * FROM connector_web WHERE connector=:i", i=row["id"]).first()
    t = now()
    report, fresh = _reported(held, t) if held else (None, False)
    window = page_window(t)
    return {
        "on": bool(held.enabled) if held else True,
        # A relay whose software is from before the page says nothing about it.
        "supported": report is not None,
        "listening": bool(report and report.get("listening") and online and fresh),
        "address": _address_of(row["lan_address"], report),
        "print": (report or {}).get("print"),
        "trouble": (report or {}).get("trouble"),
        "sessions": (report or {}).get("sessions", 0) if online and fresh else 0,
        "user": PAGE_USER,
        "changes": (window + 1) * ROTATE,
        "stratum": security.public_url().startswith("https://"),
        "revealed": {"at": held.revealed, "by": held.revealed_by}
        if held and held.revealed
        else None,
    }


def reveal(user, uid):
    """The relay's own sign-in of now, for an administrator of the organization."""
    with db.engine.begin() as c:
        row = _connector(c, user, uid)
        held, t = _row(c, uid), now()
        if not held.enabled:
            raise HTTPException(409, "The page of this Stratum Relay is turned off.")
        window = page_window(t)
        seed = db.vault().decrypt(held.seed.encode())
        run(
            c,
            "UPDATE connector_web SET revealed=:t,revealed_by=:a WHERE connector=:i",
            t=t,
            a=user["name"],
            i=uid,
        )
        tenancy.audit(c, user, "show relay page sign-in", row.name, row.site)
        connector_log.note(
            c, uid, "page", f"{user['name']} looked up the sign-in of its page"
        )
        return {
            "user": PAGE_USER,
            "password": password(seed, held.generation, window),
            "until": (window + 1) * ROTATE,
            # The relay still takes it this long after the change.
            "grace": GRACE,
            "address": _address_of(row.lan_address, _reported(held, t)[0]),
        }


def renew(user, uid):
    """Make every password of the relay's own sign-in new, now. A relay that is away
    keeps the old ones until it is back."""
    with db.engine.begin() as c:
        row = _connector(c, user, uid)
        _row(c, uid)
        run(
            c,
            """UPDATE connector_web SET generation=generation+1,revealed=NULL,
            revealed_by=NULL WHERE connector=:i""",
            i=uid,
        )
        tenancy.audit(c, user, "renew relay page sign-in", row.name, row.site)
        connector_log.note(
            c, uid, "page", f"{user['name']} made the sign-in of its page new"
        )
        return {"online": _online(row)}


class Switch(BaseModel):
    on: bool


def switch(user, uid, data):
    with db.engine.begin() as c:
        row = _connector(c, user, uid)
        _row(c, uid)
        run(
            c,
            "UPDATE connector_web SET enabled=:e WHERE connector=:i",
            e=int(data.on),
            i=uid,
        )
        if not data.on:
            run(c, "DELETE FROM connector_web_grants WHERE connector=:i", i=uid)
        tenancy.audit(
            c,
            user,
            "turn on relay page" if data.on else "turn off relay page",
            row.name,
            row.site,
        )
        connector_log.note(
            c,
            uid,
            "page",
            f"{user['name']} turned its page {'on' if data.on else 'off'}",
        )
        return {"online": _online(row)}


# ------------------------------------------------- saying yes to a sign-in at a relay


class Yes(BaseModel):
    request: str = Field(pattern=r"^[0-9a-f]{64}$")


def asked(user, uid):
    """Which relay a sign-in is for, to show before somebody says yes."""
    with db.engine.connect() as c:
        row = _connector(c, user, uid, organization=False)
        held = run(c, "SELECT * FROM connector_web WHERE connector=:i", i=uid).first()
        report = _reported(held, now())[0] if held else None
        return {
            "name": row.name,
            "site": row.site,
            "address": _address_of(row.lan_address, report),
            "online": _online(row),
            "on": bool(held.enabled) if held else True,
        }


def approve(user, uid, data):
    """An administrator of the relay's site says yes. The answer is where the browser
    goes next: the relay's own address, with a code for one use."""
    with db.engine.begin() as c:
        row = _connector(c, user, uid, organization=False)
        held, t = _row(c, uid), now()
        if not held.enabled:
            raise HTTPException(409, "The page of this Stratum Relay is turned off.")
        if not _online(row):
            raise HTTPException(
                409,
                "This Stratum Relay is not connected to Stratum right now, so it "
                "cannot hear your answer. Use the relay's own sign-in.",
            )
        report, _ = _reported(held, t)
        back = _address_of(row.lan_address, report)
        if not back or not (report or {}).get("listening"):
            raise HTTPException(
                409, "Stratum does not know the address of this relay's page yet."
            )
        run(
            c,
            "DELETE FROM connector_web_grants WHERE connector=:i AND created<:cut",
            i=uid,
            cut=t - GRANT,
        )
        waiting = run(
            c,
            "SELECT COUNT(*) FROM connector_web_grants WHERE connector=:i",
            i=uid,
        ).scalar()
        if waiting >= GRANTS:
            raise HTTPException(
                429, "Too many sign-ins at once. Try again in a minute."
            )
        code = secrets.token_urlsafe(32)
        made = run(
            c,
            """INSERT INTO connector_web_grants(request,connector,code,username,created)
            VALUES(:r,:i,:h,:u,:t) ON CONFLICT(request) DO NOTHING""",
            r=data.request,
            i=uid,
            h=hashlib.sha256(code.encode()).hexdigest(),
            u=user["name"],
            t=t,
        ).rowcount
        if not made:
            raise HTTPException(
                409, "This sign-in was answered already. Start it again at the relay."
            )
        tenancy.audit(c, user, "approve relay page sign-in", row.name, row.site)
        return {"url": f"{back}/signed-in?request={data.request}&code={code}"}
