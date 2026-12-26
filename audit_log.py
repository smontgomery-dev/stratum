"""Administration › Audit log: search and export who did what, from where and when.

Rows are written by ``tenancy.log`` in the same transaction as the change they
describe, so a change that was rolled back leaves none, and nothing in Stratum edits
or deletes one except the retention time in Settings › History. ``detail`` holds what
a setting was before and after. Secrets are never stored: ``tenancy.changes`` leaves them out.

Who sees what: platform administrators see everything in the active organization, and
installation-wide rows (sign-ins, settings) in the default organization. Organization
administrators see their organization, plus the sign-ins of accounts that belong to it.
Site administrators see their site. See docs/audit-log.md.
"""

from __future__ import annotations

import csv
import io
import json
import re
from datetime import UTC, datetime

from fastapi import HTTPException

import db
from db import run
from tenancy import audit, require_admin, scope

PAGE = 200
EXPORT_ROWS = 50_000
SEARCH_CHARS = 120

# What an action is about, by its words. The first match wins, so sign-ins come before
# accounts ("access sign-in failed") and views before the thing that was viewed.
CATEGORIES: tuple[tuple[str, str, re.Pattern], ...] = tuple(
    (key, label, re.compile(pattern, re.IGNORECASE))
    for key, label, pattern in (
        (
            "signin",
            "Sign-ins",
            (
                r"^log(in|out)\b|sign-in failed$|^password check failed|^recovery code used"
                r"|^access permission denied"
            ),
        ),
        (
            "viewed",
            "Sensitive data viewed",
            r"viewed$|^read |^audit log exported",
        ),
        ("console", "Switch console", r"^console |^trust ssh"),
        (
            "connectors",
            "Stratum Sensors",
            r"connector|dhcp/dns agent|^restore polling worker",
        ),
        (
            "people",
            "People and access",
            (
                r"account|administrator|two-step|^change password|sessions?$|\baccess\b"
                r"|^change own|profile picture|group sync|^api token"
            ),
        ),
        (
            "organizations",
            "Organizations and sites",
            (
                r"organization|\bsite$|^onboarding|management networks|^site time zone"
                r"|network diagram"
            ),
        ),
        (
            "devices",
            "Devices",
            (
                r"^enroll|^adopt|device|^port |^vlan |^vpc |^changeguard|^unifi |^restart"
                r"|^scheduled restart|^software |^save to startup|backup|^config version"
                r"|^request poll|^approval|^change (approv|reject)|^trust |^test connection|discovery scan|firewall$|^firmware"
                r"|^rotate site snmp| note$|^switch (password|snmp user)"
            ),
        ),
        ("automations", "Automations", r"^automation"),
        ("settings", "Settings", r""),
    )
)
LABELS = {key: label for key, label, _ in CATEGORIES}
# A sign-in belongs to no organization. These are shown to the organizations the
# account belongs to; everything else without an organization is installation-wide.
SIGN_INS = (
    "login",
    "login (setup required)",
    "login (cloudflare access)",
    "login failed",
    "login blocked",
    "logout",
    "sso sign-in failed",
)
REFUSED = re.compile(r"\b(failed|blocked|denied|refused?)\b", re.IGNORECASE)


def category(action: str) -> str:
    return next(key for key, _, pattern in CATEGORIES if pattern.search(action))


# --------------------------------------------------------------------- search


def _visible(user) -> tuple[str, dict]:
    """SQL for the rows this administrator may see."""
    clauses = ["(a.tenant=:tenant AND (:scope='' OR a.site=:scope))"]
    params: dict = dict(scope(user))
    if user["platform_admin"] and user["tenant"] == "default":
        clauses.append("a.tenant IS NULL")
    elif not user["scope"]:
        marks = ",".join(f":in{i}" for i in range(len(SIGN_INS)))
        params |= {f"in{i}": v for i, v in enumerate(SIGN_INS)}
        clauses.append(
            f"""(a.tenant IS NULL AND a.action IN ({marks}) AND EXISTS(
                SELECT 1 FROM memberships m JOIN users u ON u.name=m.username
                WHERE m.username=a.actor AND m.tenant=:tenant AND u.role<>'admin'))"""
        )
    return "(" + " OR ".join(clauses) + ")", params


def _like(text: str) -> str:
    escaped = text.replace("!", "!!").replace("%", "!%").replace("_", "!_")
    return f"%{escaped}%"


def _filters(c, user, *, q="", actor="", kind="", site="", since=0, until=0):
    for value in (since, until):
        # A stamp past 64 bits would fail in the database driver, not here.
        if not 0 <= value < 2**62:
            raise HTTPException(422, "Invalid time")
    if kind and kind not in LABELS and kind != "refused":
        raise HTTPException(422, "Unknown category")
    where, params = _visible(user)
    clauses = [where]
    if since:
        clauses.append("a.stamp>=:since")
        params["since"] = since
    if until:
        clauses.append("a.stamp<:until")
        params["until"] = until
    if actor:
        clauses.append("a.actor=:actor")
        params["actor"] = actor
    if site:
        clauses.append("a.site=:at")
        params["at"] = site
    if kind:
        # Older rows carry no category, so it is worked out from the actions in use.
        known = run(
            c, f"SELECT DISTINCT a.action FROM audit a WHERE {where}", **params
        ).scalars()
        wanted = [
            a
            for a in known
            if (REFUSED.search(a) if kind == "refused" else category(a) == kind)
        ]
        if not wanted:
            clauses.append("1=0")
        else:
            clauses.append(
                f"a.action IN ({','.join(f':k{i}' for i in range(len(wanted)))})"
            )
            params |= {f"k{i}": v for i, v in enumerate(wanted)}
    # Every word must appear somewhere in the row.
    for i, word in enumerate(q.strip().lower()[:SEARCH_CHARS].split()[:6]):
        params[f"q{i}"] = _like(word)
        fields = " OR ".join(
            f"LOWER(COALESCE({column},'')) LIKE :q{i} ESCAPE '!'"
            for column in (
                "a.actor",
                "a.action",
                "a.subject",
                "a.site",
                "a.ip",
                "a.request_id",
                "a.detail",
            )
        )
        # Many rows name a device by its id: a search for its name finds those too.
        named = run(
            c,
            """SELECT id FROM devices WHERE tenant=:tenant
            AND LOWER(name) LIKE :word ESCAPE '!' ORDER BY id LIMIT 1000""",
            tenant=user["tenant"],
            word=params[f"q{i}"],
        ).scalars()
        ids = {f"d{i}_{n}": v for n, v in enumerate(named)}
        params |= ids
        for size in {len(v) for v in ids.values()}:
            marks = ",".join(f":{k}" for k, v in ids.items() if len(v) == size)
            fields += f" OR substr(a.subject,1,{size}) IN ({marks})"
        clauses.append(f"({fields})")
    return " AND ".join(clauses), params


COLUMNS = """a.stamp,a.actor,a.action,a.subject,a.site,a.ip,a.request_id,a.detail"""
# Rows have no number of their own; this keeps the order within one second steady.
ORDER = "a.stamp DESC,a.actor,a.action,a.subject"


def _rows(c, user, where, params, limit):
    names = {
        r.id: r.name
        for r in run(c, "SELECT id,name FROM devices WHERE tenant=:t", t=user["tenant"])
    }
    for r in run(
        c,
        f"SELECT {COLUMNS} FROM audit a WHERE {where} ORDER BY {ORDER} LIMIT :rows",
        rows=limit,
        **params,
    ).mappings():
        item = dict(r)
        try:
            item["detail"] = json.loads(item["detail"]) if item["detail"] else None
        except ValueError:  # cut off at the length limit
            item["detail"] = None
        item["category"] = category(item["action"])
        item["refused"] = bool(REFUSED.search(item["action"]))
        item["device"] = names.get(item["subject"].split(" ")[0])
        yield item


def search(user, *, before=0, limit=PAGE, **filters):
    """One page, newest first. ``next`` is the ``before`` of the following page."""
    require_admin(user)
    if not 1 <= limit <= 1000:
        raise HTTPException(422, "Limit 1 to 1000")
    if not 0 <= before < 2**62:
        raise HTTPException(422, "Invalid before")
    with db.engine.connect() as c:
        where, params = _filters(c, user, **filters)
        total = run(c, f"SELECT COUNT(*) FROM audit a WHERE {where}", **params).scalar()
        paged = where
        if before:
            paged += " AND a.stamp<:before"
            params["before"] = before
        rows = list(_rows(c, user, paged, params, limit + 1))
        more = len(rows) > limit
        if more:
            # A page ends on a whole second, so the next one neither skips nor repeats.
            last = rows[limit - 1]["stamp"]
            rows = [r for r in rows[:limit] if r["stamp"] != last]
            rows += _rows(
                c, user, where + " AND a.stamp=:last", params | {"last": last}, 5000
            )
            more = bool(
                run(
                    c,
                    f"SELECT 1 FROM audit a WHERE {where} AND a.stamp<:last LIMIT 1",
                    **params,
                    last=last,
                ).first()
            )
        return {
            "entries": rows,
            "total": total,
            "next": rows[-1]["stamp"] if more else None,
        }


def options(user):
    """What the filters offer: people and sites with rows, and the categories."""
    require_admin(user)
    with db.engine.connect() as c:
        where, params = _visible(user)

        def distinct(column):
            return [
                v
                for v in run(
                    c,
                    f"SELECT DISTINCT a.{column} FROM audit a WHERE {where} "
                    f"ORDER BY a.{column} LIMIT 2000",
                    **params,
                ).scalars()
                if v
            ]

        return {
            "actors": distinct("actor"),
            "sites": distinct("site"),
            "categories": [{"id": k, "label": v} for k, v in LABELS.items()],
        }


# --------------------------------------------------------------------- export


def _cell(value) -> str:
    """Text a spreadsheet shows as it is: a leading = + - @ would start a formula."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def export(user, **filters) -> str:
    """The matching rows as CSV. Exporting is itself recorded."""
    require_admin(user)
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\r\n")
    writer.writerow(
        [
            "Time (UTC)",
            "Account",
            "Category",
            "Action",
            "Subject",
            "Device",
            "Site",
            "Address",
            "Request",
            "Before",
            "After",
        ]
    )
    count = 0
    with db.engine.begin() as c:
        where, params = _filters(c, user, **filters)
        for r in _rows(c, user, where, params, EXPORT_ROWS):
            detail = r["detail"] or {}
            if not {"before", "after"} & set(detail):
                detail = {"after": detail or None}
            stamp = datetime.fromtimestamp(r["stamp"], UTC)
            writer.writerow(
                [stamp.strftime("%Y-%m-%d %H:%M:%S")]
                + [
                    _cell(v)
                    for v in (
                        r["actor"],
                        LABELS[r["category"]],
                        r["action"],
                        r["subject"],
                        r["device"],
                        r["site"],
                        r["ip"],
                        r["request_id"],
                        *(
                            json.dumps(detail[k], sort_keys=True)
                            if detail.get(k) is not None
                            else ""
                            for k in ("before", "after")
                        ),
                    )
                ]
            )
            count += 1
        if count == EXPORT_ROWS:
            writer.writerow(
                [f"Stopped at {EXPORT_ROWS} rows. Choose a shorter time for the rest."]
            )
        used = {
            k: datetime.fromtimestamp(v, UTC).isoformat()
            if isinstance(v, int)
            else v
            for k, v in filters.items()
            if v
        }
        audit(
            c,
            user,
            "Audit log exported",
            f"{count} rows",
            user["scope"] or None,
            detail={"filters": used} if used else None,
        )
    return out.getvalue()
