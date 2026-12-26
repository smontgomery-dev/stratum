"""Paged, filtered device summaries for large inventories.

The listing applies the same tenant and site scope as /inventory and returns a
compact summary per device: counts in place of port, access point and client
arrays. Pages use a keyset cursor (stable while devices are polled) or an offset.
"""

import base64
import binascii
import json

from fastapi import HTTPException

import offline
from db import now, run

# Sort key -> ordered columns. Each ends in id so the order is total.
SORTS = {
    "name": ("name", "id"),
    "site": ("site", "name", "id"),
    "platform": ("platform", "name", "id"),
    "address": ("address", "id"),
}
STATUSES = ("online", "partial", "error", "stale", "pending", "ignored")
# The same states the console shows (app.js labels and status()).
LABELS = {"online", "partial", "stale", "error", "pending", "ignored"}
MAX_LIMIT = 500
MAX_QUERY = 160
# Far past any inventory; keeps the value inside a 64-bit database integer.
MAX_OFFSET = 10_000_000
# Three short keys encode well under this; larger input is never decoded.
MAX_CURSOR = 2048


def status_of(latest, due, t):
    """Mirror app.js status(): marked offline, pending, stale or the reported state."""
    if latest.get("status") == offline.STATUS:
        return offline.STATUS
    if not latest.get("stamp"):
        return "pending"
    if due and t > due + 60:
        return "stale"
    value = latest.get("status")
    return value if isinstance(value, str) and value in LABELS else "pending"


def encode_cursor(values):
    raw = json.dumps(list(values), separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def decode_cursor(cursor, width):
    if len(cursor) > MAX_CURSOR:
        raise HTTPException(422, "Invalid cursor")
    try:
        raw = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4))
        values = json.loads(raw)
    except (ValueError, binascii.Error) as exc:
        raise HTTPException(422, "Invalid cursor") from exc
    if (
        not isinstance(values, list)
        or len(values) != width
        or not all(isinstance(v, str) for v in values)
    ):
        raise HTTPException(422, "Invalid cursor")
    return values


def _status_clause(status):
    # j_status and j_stamp come from one parse of the snapshot (see _source).
    has_stamp = "(j_stamp IS NOT NULL AND j_stamp NOT IN ('0',''))"
    stale = "(due>0 AND due+60<:now)"
    if status == offline.STATUS:
        return "offline_at IS NOT NULL"
    return "offline_at IS NULL AND " + _reported(status, has_stamp, stale)


def _reported(status, has_stamp, stale):
    if status == "stale":
        return f"{has_stamp} AND {stale}"
    known = "('" + "','".join(sorted(LABELS - {"pending"})) + "')"
    if status == "pending":
        return f"(NOT {has_stamp} OR (NOT {stale} AND (j_status IS NULL OR j_status NOT IN {known})))"
    return f"{has_stamp} AND NOT {stale} AND j_status=:status"


def _source(dialect, parse):
    """The devices table, with the reported status and stamp when filtering on them."""
    if not parse:
        return "devices"
    if dialect == "postgresql":
        # json_to_record parses each snapshot once for both fields.
        return """(SELECT devices.*, j.status AS j_status, j.stamp AS j_stamp FROM devices,
            json_to_record(CAST(COALESCE(latest,'{}') AS json)) AS j(status text, stamp text)
            WHERE devices.tenant=:tenant) AS devices"""
    return """(SELECT devices.*, json_extract(latest,'$.status') AS j_status,
        CAST(json_extract(latest,'$.stamp') AS TEXT) AS j_stamp FROM devices
        WHERE devices.tenant=:tenant) AS devices"""


def summary(row, t):
    try:
        latest = json.loads(row["latest"] or "{}")
    except ValueError:
        latest = {}
    if not isinstance(latest, dict):
        latest = {}
    ports = latest.get("ports") or []
    aps = latest.get("access_points") or []
    return {
        "id": row["id"],
        "name": row["name"],
        "address": row["address"],
        "site": row["site"],
        "platform": row["platform"],
        "parent": row["parent"],
        "due": row["due"],
        "status": status_of(latest, row["due"], t),
        "stamp": latest.get("stamp"),
        "reported_status": latest.get("status"),
        "reason": latest.get("reason"),
        "model": latest.get("model"),
        "release": latest.get("release"),
        "serial": latest.get("serial"),
        "port_count": len(ports),
        "ports_connected": sum(
            1
            for p in ports
            if isinstance(p, dict)
            and str(p.get("state")).lower() in ("connected", "up")
        ),
        "access_point_count": len(aps),
    }


def listing(
    c,
    user,
    *,
    limit=100,
    offset=0,
    cursor="",
    q="",
    site="",
    platform="",
    status="",
    sort="name",
):
    if sort not in SORTS:
        raise HTTPException(422, "Choose name, site, platform or address")
    if status and status not in STATUSES:
        raise HTTPException(422, "Unknown status")
    if not 1 <= limit <= MAX_LIMIT:
        raise HTTPException(422, f"Limit 1 to {MAX_LIMIT}")
    if not 0 <= offset <= MAX_OFFSET or (cursor and offset):
        raise HTTPException(422, "Use either a cursor or an offset")
    if len(q) > MAX_QUERY:
        raise HTTPException(422, "Search too long")
    dialect = c.dialect.name
    t = now()
    # Identical to /inventory: the active organization, narrowed to the site scope.
    where = ["tenant=:tenant", "(:scope='' OR site=:scope)"]
    params: dict = {"tenant": user["tenant"], "scope": user["scope"], "now": t}
    if site:
        where.append("site=:site")
        params["site"] = site
    if platform:
        where.append("platform=:platform")
        params["platform"] = platform
    if q.strip():
        term = q.strip().lower()
        params["term"] = (
            "%"
            + term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            + "%"
        )
        where.append(
            "(LOWER(name) LIKE :term ESCAPE '\\' OR LOWER(address) LIKE :term ESCAPE '\\'"
            " OR LOWER(site) LIKE :term ESCAPE '\\')"
        )
    if status:
        where.append(_status_clause(status))
        params["status"] = status
    source = _source(dialect, bool(status))
    columns = SORTS[sort]
    keyset = "TRUE"
    if cursor:
        after = decode_cursor(cursor, len(columns))
        keys = ",".join(f":k{i}" for i in range(len(columns)))
        keyset = f"({','.join(columns)}) > ({keys})"
        params.update({f"k{i}": v for i, v in enumerate(after)})
    # One pass: the window counts every match before the cursor narrows the page.
    rows = (
        run(
            c,
            f"""SELECT * FROM (SELECT id,name,address,site,platform,parent,due,latest,
            COUNT(*) OVER() AS total FROM {source} WHERE {" AND ".join(where)}) AS matched
            WHERE {keyset} ORDER BY {",".join(columns)} LIMIT :limit OFFSET :offset""",
            limit=limit + 1,
            offset=offset,
            **params,
        )
        .mappings()
        .all()
    )
    if rows:
        total = rows[0]["total"]
    else:
        total = run(
            c,
            f"SELECT COUNT(*) FROM {source} WHERE {' AND '.join(where)}",
            **params,
        ).scalar()
    more = len(rows) > limit
    rows = rows[:limit]
    return {
        "devices": [summary(r, t) for r in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
        "sort": sort,
        "next_cursor": encode_cursor(str(rows[-1][k]) for k in columns)
        if more
        else None,
    }
