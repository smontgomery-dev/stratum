"""The log each site connector keeps about itself, and starting one again.

The connector's half is site_box.py. Lines arrive with the normal check-in and are
answered with the number of the last one that is stored, so nothing is lost between an
outage and the next connection, and nothing is stored twice. They are the connector's
own word: checked for shape, cleaned of anything like a secret once more, and only shown.

An order to start again is offered for two minutes and has a number the connector takes
once. A connector that was away for longer never finds an old order waiting for it. What
the order came to is told here and in the connector's history.
"""

import json
import secrets
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import text as sql

import connector_log
import db
import tenancy
from db import now, run
from site_box import BATCH, LEVELS, scrub

DAYS = 30
KEEP = 20_000  # lines of one connector
PAGE = 200
OFFER = 120  # seconds an order waits for the connector
WAIT = 900  # and after it was taken, until the connector is back
CLOCK = 120
WORDS = {
    "software": "The relay software",
    "computer": "Its computer",
}


# ------------------------------------------------------------------ from the connector


class Line(BaseModel):
    n: int = Field(ge=1, lt=1 << 53)
    t: int = Field(ge=0, lt=1 << 40)
    l: Literal["info", "warning", "error", "critical"]
    s: str = Field(max_length=40)
    m: str = Field(max_length=500)
    e: str = Field(default="", max_length=60)
    f: dict[str, bool | int | float | str] = Field(default_factory=dict, max_length=10)


class Log(BaseModel):
    id: str = Field(pattern=r"^[0-9a-f]{16}$")
    lines: list[Line] = Field(max_length=BATCH)


class Answer(BaseModel):
    id: str = Field(pattern=r"^[0-9a-f]{32}$")
    state: Literal["taken", "refused"]
    why: str = Field(default="", max_length=300)


class Said(BaseModel):
    run: str = Field(pattern=r"^[0-9a-f]{16}$")
    began: int = Field(ge=0, lt=1 << 40)
    reboot: bool = False
    up: int | None = Field(default=None, ge=0, lt=1 << 40)
    last: str = Field(default="", max_length=32)
    answer: Answer | None = None
    log: Log | None = None


def accept(c, remote, raw):
    """What a connector says about itself. The reply: which lines are here, and an order."""
    if raw is None:
        return None
    said = Said.model_validate(raw)
    uid = remote["id"]
    row = run(c, "SELECT * FROM connector_self WHERE connector=:i", i=uid).first()
    if row is None:
        run(
            c,
            """INSERT INTO connector_self(connector,run,began,reboot)
            VALUES(:i,:r,:b,:o) ON CONFLICT(connector) DO NOTHING""",
            i=uid,
            r=said.run,
            b=said.began,
            o=int(said.reboot),
        )
        row = run(c, "SELECT * FROM connector_self WHERE connector=:i", i=uid).one()
    elif (row.run, row.began, row.reboot) != (said.run, said.began, int(said.reboot)):
        run(
            c,
            "UPDATE connector_self SET run=:r,began=:b,reboot=:o WHERE connector=:i",
            i=uid,
            r=said.run,
            b=said.began,
            o=int(said.reboot),
        )
    reply: dict = {"have": _store(c, uid, row, said.log) if said.log else 0}
    order = _order(c, uid, row, said)
    # One that is leaving, or was told to, is not started again.
    if order and not remote.get("uninstall_requested"):
        reply["order"] = order
    return reply


def _store(c, uid, row, log):
    have, t = row.have if row.journal == log.id else 0, now()
    fresh = [line for line in log.lines if line.n > have]
    if fresh:
        c.execute(
            sql(
                """INSERT INTO connector_lines(connector,journal,n,stamp,level,source,event,
                text,fields,stored) VALUES(:i,:j,:n,:s,:l,:src,:e,:m,:f,:t)
                ON CONFLICT(connector,journal,n) DO NOTHING"""
            ),
            [
                {
                    "i": uid,
                    "j": log.id,
                    "n": line.n,
                    # A clock that runs ahead must not put a line above all others.
                    "s": min(line.t, t + CLOCK),
                    "l": LEVELS.index(line.l),
                    "src": scrub(line.s, 40),
                    "e": scrub(line.e, 60),
                    "m": scrub(line.m),
                    "f": json.dumps(
                        {
                            scrub(k, 40): scrub(v, 300) if isinstance(v, str) else v
                            for k, v in line.f.items()
                        }
                    ),
                    "t": t,
                }
                for line in fresh
            ],
        )
        last = max(line.n for line in fresh)
        if last // 500 != have // 500:
            _trim(c, uid)
        have = max(have, last)
        run(
            c,
            "UPDATE connector_self SET journal=:j,have=:h WHERE connector=:i",
            j=log.id,
            h=have,
            i=uid,
        )
    return have


def _trim(c, uid):
    edge = run(
        c,
        """SELECT stamp FROM connector_lines WHERE connector=:i
        ORDER BY stamp DESC,n DESC LIMIT 1 OFFSET :k""",
        i=uid,
        k=KEEP,
    ).scalar()
    if edge is not None:
        run(c, "DELETE FROM connector_lines WHERE connector=:i AND stamp<=:s", i=uid, s=edge)  # fmt: skip


def prune(c):
    run(c, "DELETE FROM connector_lines WHERE stamp<:cut", cut=now() - DAYS * 86400)


# --------------------------------------------------------------------------- orders


def _set(c, uid, state, why=None):
    run(
        c,
        """UPDATE connector_self SET order_state=:s,order_why=:w,order_changed=:t
        WHERE connector=:i""",
        s=state,
        w=why,
        t=now(),
        i=uid,
    )


def _order(c, uid, row, said):
    """Move the open order on. Returns it while the connector still has to hear it."""
    if row.order_state not in ("asked", "taken"):
        return None
    t, name = now(), WORDS[row.order_what]
    answer = said.answer if said.answer and said.answer.id == row.order_id else None
    if answer and answer.state == "refused":
        why = scrub(answer.why, 200) or "The relay refused."
        _set(c, uid, "refused", why)
        connector_log.note(c, uid, "order", f"Did not restart: {why}", tone="warn")
        return None
    if answer or said.last == row.order_id:
        back = said.run != row.order_run
        if row.order_what == "computer":
            # Only a computer that started after the order did what was asked.
            back = back and said.up is not None and said.up < t - row.order_at + 30
        if back:
            _set(c, uid, "done")
            connector_log.note(c, uid, "order", f"{name} restarted, as {row.order_by} asked", tone="good")  # fmt: skip
        elif row.order_state == "asked":
            _set(c, uid, "taken")
        elif t - row.order_changed > WAIT:
            why = "It took the order but did not restart."
            _set(c, uid, "failed", why)
            connector_log.note(c, uid, "order", why, tone="bad")
        return None
    if t - row.order_at > OFFER:
        if row.order_state == "asked":
            _set(c, uid, "expired", "It did not take the order in time. Nothing was restarted.")  # fmt: skip
        return None
    return {"id": row.order_id, "what": row.order_what}


class Restart(BaseModel):
    what: Literal["software", "computer"]


def ask(user, uid, data):
    """Start one connector again, or the computer it runs on."""
    import connectors

    tenancy.require_admin(user, organization=True)
    with db.engine.begin() as c:
        t = now()
        row = run(
            c,
            """UPDATE site_connectors SET name=name WHERE id=:i AND tenant=:t
            AND revoked IS NULL AND certificate IS NOT NULL RETURNING *""",
            i=uid,
            t=user["tenant"],
        ).first()
        if not row:
            raise HTTPException(404, "Stratum Relay unavailable.")
        if row.uninstall_requested:
            raise HTTPException(409, "This Stratum Relay is being removed.")
        if connectors.connection_state(row, t) != "connected":
            raise HTTPException(
                409,
                "This Stratum Relay is offline, so it cannot be reached. Restart it at the site.",
            )
        held = run(c, "SELECT * FROM connector_self WHERE connector=:i", i=uid).first()
        if held is None:
            raise HTTPException(
                409, "This Stratum Relay needs its next update before it can restart."
            )
        if data.what == "computer" and not held.reboot:
            raise HTTPException(409, NOT_HERE)
        if _open(held, t):
            raise HTTPException(409, "A restart is under way already.")
        run(
            c,
            """UPDATE connector_self SET order_id=:o,order_what=:w,order_at=:t,order_by=:a,
            order_state='asked',order_changed=:t,order_why=NULL,order_run=run
            WHERE connector=:i""",
            o=secrets.token_hex(16),
            w=data.what,
            t=t,
            a=user["name"],
            i=uid,
        )
        tenancy.audit(
            c,
            user,
            "restart connector computer"
            if data.what == "computer"
            else "restart connector",
            row.name,
            row.site,
        )
    return True


NOT_HERE = (
    "Stratum cannot restart the computer of this install. It can on a Stratum Relay or "
    "Stratum VRelay installed from Stratum's own image, with its current install."
)


def _open(row, t):
    if row.order_state == "asked":
        return t - row.order_at <= OFFER + 10
    return row.order_state == "taken" and t - row.order_changed <= WAIT


def restarts(c, uid, online):
    """For the page of one connector: what can be restarted, and the last order."""
    row = run(c, "SELECT * FROM connector_self WHERE connector=:i", i=uid).first()
    if row is None:
        return {"software": False, "computer": False, "began": None, "order": None}
    t, order = now(), None
    if row.order_id:
        state, why = row.order_state, row.order_why
        if state == "asked" and not _open(row, t):
            state, why = "expired", "It did not take the order in time. Nothing was restarted."  # fmt: skip
        if state == "taken" and not _open(row, t):
            state, why = "failed", "It took the order and has not come back since. Look at it at the site."  # fmt: skip
        order = {
            "what": row.order_what,
            "at": row.order_at,
            "by": row.order_by,
            "state": state,
            "changed": row.order_changed,
            "why": why,
            "open": _open(row, t),
        }
    return {
        "software": online,
        "computer": online and bool(row.reboot),
        "began": row.began,
        "order": order,
    }


# -------------------------------------------------------------------------- the log


def _connector(c, user, uid):
    row = run(
        c,
        """SELECT id,name,site,last_seen,session_id,certificate,expires FROM site_connectors
        WHERE id=:i AND tenant=:t AND revoked IS NULL AND certificate IS NOT NULL""",
        i=uid,
        t=user["tenant"],
    ).first()
    if not row:
        raise HTTPException(404, "Stratum Relay unavailable.")
    return row


def _read(c, uid, level, search, before, limit):
    stamp, n = before or (1 << 53, 1 << 53)
    like = "%" + "".join("!" + ch if ch in "!%_" else ch for ch in search.lower()) + "%"  # fmt: skip
    return [
        {
            "at": r.stamp,
            "n": r.n,
            "level": LEVELS[r.level],
            "source": r.source,
            "event": r.event,
            "text": r.text,
            "fields": json.loads(r.fields),
            "late": r.stored - r.stamp > 180,
        }
        for r in run(
            c,
            """SELECT * FROM connector_lines WHERE connector=:i AND level>=:l
            AND (stamp<:s OR (stamp=:s AND n<:n)) AND (:all=1 OR LOWER(text) LIKE :w ESCAPE '!'
            OR LOWER(fields) LIKE :w ESCAPE '!' OR LOWER(source) LIKE :w ESCAPE '!'
            OR LOWER(event) LIKE :w ESCAPE '!')
            ORDER BY stamp DESC,n DESC LIMIT :k""",
            i=uid,
            l=level,
            s=stamp,
            n=n,
            w=like,
            all=int(not search),
            k=limit,
        )
    ]


def view(user, uid, level="info", search="", before=""):
    """The newest lines, or those before a point: "time" or "time.number"."""
    tenancy.require_admin(user, organization=True)
    if level not in LEVELS:
        raise HTTPException(422, "Unknown level.")
    point = None
    if before:
        stamp, _, n = before.partition(".")
        if not (stamp.isdigit() and (n or "0").isdigit()) or len(before) > 34:
            raise HTTPException(422, "Unknown point in time.")
        point = (min(int(stamp), 1 << 53), min(int(n), 1 << 53) if n else 1 << 53)
    with db.engine.connect() as c:
        row = _connector(c, user, uid)
        lines = _read(c, uid, LEVELS.index(level), search[:100], point, PAGE + 1)
        more, lines = len(lines) > PAGE, lines[:PAGE]
        started = run(c, "SELECT 1 FROM connector_self WHERE connector=:i", i=uid).first()  # fmt: skip
        away = connector_log.reachable(c, uid, _online(row), row.last_seen, DAYS)
    first = lines[-1]["at"] if more and lines else 0
    last = point[0] if point else 1 << 53
    return {
        "lines": lines,
        "more": more,
        "supported": bool(started),
        "days": DAYS,
        # Shown between the lines, so that what came just before an outage is easy to find.
        "away": [
            gap for gap in (away["gaps"] if away else []) if first <= gap[1] and gap[0] <= last
        ],
    }  # fmt: skip


def _online(row):
    import connectors

    return connectors.connection_state(row, now()) == "connected"


def text(user, uid):
    """The whole log as a text file, the oldest line first."""
    import time

    tenancy.require_admin(user, organization=True)
    with db.engine.connect() as c:
        row = _connector(c, user, uid)
        lines = _read(c, uid, 0, "", None, KEEP)
    out = [f"{row.name}, {row.site}. Times are UTC.", ""]
    for line in reversed(lines):
        at = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(line["at"]))
        more = " ".join(f"{k}={v}" for k, v in line["fields"].items())
        said = f"{line['text']} {more}".strip()
        out.append(f"{at} {line['level'].upper():<8} {line['source']:<18} {said}")
    return row.name, "\n".join(out) + "\n"
