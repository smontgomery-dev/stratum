"""Stratum Flare's address database: every address the firewalls of all clients reported,
and how much of a threat it is.

``flare_reports`` is the list of now. ``flare_known`` remembers: one row for each address
and site, ``KEEP`` after the site last saw it. The threat level is at how many sites, of
all clients together, it was seen in the last ``COUNTED``:

    low     one site
    medium  two sites
    high    three or more

A site counts when its firewall reported the address by the rules of flare.py. For an
address that is reported somewhere, a site also counts when it only blocked a try at a
service that nobody uses by mistake, such as remote desktop (kind ``seen``). What a site
blocked on web and mail ports does not count: that may be Flare's own rule at work, and one
wrong entry would then raise itself.

The database is one for all clients. How it is used belongs to each site (``flare_sites``):
from which level its firewall blocks, and for how many days after an address was last seen.
Without a choice that is every level and 30 days. Sites with the same choice read the same
file. What one site chooses changes nothing at another.

Clients see the address, the level and why, and which of their own sites saw it. At how many
other sites, and whose, only platform administrators see. A site without the plugin is not
in the database, and an address taken off as a false positive leaves it.
"""

import re
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

import db
import flare
import plugins
from db import run

DAY = flare.DAY
KEEP = 90 * DAY
COUNTED = 30 * DAY
PAGE = 50
LEVELS = {"low": 1, "medium": 2, "high": 3}
DEFAULT = ("low", flare.STAY)
ALSO = "Tried a service here too"
STRONGER = {"attack": 0, "scan": 1, "seen": 2}


def level(sites):
    return "high" if sites >= 3 else "medium" if sites == 2 else "low"


def choices(c, tenant=None):
    """{(organization, site): (lowest level blocked, days on the list)} with the plugin."""
    places = (
        flare.places(c)
        if tenant is None
        else {tenant: plugins.sites(c, tenant, flare.PLUGIN)}
    )
    said = {
        (r.tenant, r.site): (r.level, int(r.days))
        for r in run(c, "SELECT tenant,site,level,days FROM flare_sites")
    }
    return {
        (t, s): said.get((t, s), DEFAULT) for t, sites in places.items() for s in sites
    }


def choice(c, tenant, site):
    """(lowest level blocked, days on the list) of one site."""
    r = run(
        c,
        "SELECT level,days FROM flare_sites WHERE tenant=:t AND site=:s",
        t=tenant,
        s=site,
    ).first()
    return (r.level, int(r.days)) if r else DEFAULT


def longest(c):
    """The shared list keeps an address for the site that wants it longest. Each site takes
    from it what its own choice says."""
    return max((days for _, days in choices(c).values()), default=DEFAULT[1])


def note(c, found, also, places, now, again=None):
    """Write down who saw what in this round. Returns {address: at how many sites}."""
    rows: dict[tuple, dict] = {}

    def add(address, tenant, site, kind, reasons, first, last):
        x = rows.setdefault(
            (address, tenant, site),
            {"kind": kind, "why": set(), "first": first, "last": last},
        )
        x["kind"] = min(x["kind"], kind, key=STRONGER.get)
        x["why"] |= set(reasons)
        x["first"], x["last"] = min(x["first"], first), max(x["last"], last)

    for (tenant, address, kind), x in found.items():
        for site in x["sites"]:
            add(address, tenant, site, kind, x["why"], x["first"], x["last"])
    for (tenant, address, site), (first, last) in also.items():
        if (address, tenant, site) not in rows:
            add(address, tenant, site, "seen", [ALSO], first, last)
    old = {
        (r.address, r.tenant, r.site): r for r in run(c, "SELECT * FROM flare_known")
    }
    # A blocked connection keeps a site that saw the address in, and never adds one.
    for (tenant, address, site), last in (again or {}).items():
        key = address, tenant, site
        if key in rows:
            rows[key]["last"] = max(rows[key]["last"], last)
        elif was := old.get(key):
            rows[key] = {
                "kind": was.kind,
                "why": set(was.reasons.split("\n")),
                "first": was.first_seen,
                "last": last,
            }
    new = []
    for key, x in rows.items():
        was = old.get(key)
        if was:
            x["first"] = min(x["first"], was.first_seen)
            x["last"] = max(x["last"], was.last_seen)
            if STRONGER[was.kind] < STRONGER[x["kind"]]:  # it once did worse here
                x["kind"], x["why"] = was.kind, set(was.reasons.split("\n"))
        why = "\n".join(sorted(x["why"]))
        if not was or (was.kind, was.reasons, was.first_seen, was.last_seen) != (x["kind"], why, x["first"], x["last"]):  # fmt: skip
            a, t, s = key
            new.append({"a": a, "t": t, "s": s, "k": x["kind"], "r": why, "f": x["first"], "l": x["last"]})  # fmt: skip
    if new:
        c.execute(
            db.text(
                """INSERT INTO flare_known(address,tenant,site,kind,reasons,first_seen,last_seen)
                SELECT :a,:t,:s,:k,:r,:f,:l
                WHERE EXISTS (SELECT 1 FROM sites WHERE tenant=:t AND name=:s)
                ON CONFLICT(address,tenant,site) DO UPDATE SET kind=excluded.kind,
                reasons=excluded.reasons,first_seen=excluded.first_seen,
                last_seen=excluded.last_seen"""
            ),
            new,
        )
    run(c, "DELETE FROM flare_known WHERE last_seen<:t", t=now - KEEP)
    # A site that no longer takes part.
    for t, s in {(t, s) for _, t, s in old if s not in places.get(t, ())}:
        run(c, "DELETE FROM flare_known WHERE tenant=:t AND site=:s", t=t, s=s)
    return {
        r.address: int(r.n)
        for r in run(
            c,
            """SELECT address,COUNT(*) AS n FROM flare_known WHERE last_seen>=:t
            GROUP BY address""",
            t=now - COUNTED,
        )
    }


class Choice(BaseModel):
    model_config = ConfigDict(extra="forbid")
    site: str = Field(min_length=1, max_length=80)
    level: Literal["low", "medium", "high"] | None = None
    # Days on this site's list after an address was last seen.
    days: int | None = Field(default=None, ge=1, le=90)
    # Somebody looked at a site that got the plugin with "every site", and it stays on.
    keep: bool = False


def save(user, data: Choice):
    """How one site uses the list. Nothing of any other site changes."""
    import flare_meraki
    from tenancy import audit, require_admin

    require_admin(user)
    if user["scope"] and data.site != user["scope"]:
        raise HTTPException(403, "Site unavailable")
    where = {"t": user["tenant"], "s": data.site}
    with db.engine.begin() as c:
        plugins.require(c, user, flare.PLUGIN, data.site)
        level_, days = before = choice(c, *where.values())
        after = data.level or level_, data.days or days
        known(c, user["tenant"], [data.site])
        run(
            c,
            f"""UPDATE flare_sites SET level=:l,days=:d{",unchosen=0" if data.keep else ""}
            WHERE tenant=:t AND site=:s""",
            l=after[0],
            d=after[1],
            **where,
        )
        if after != before:
            flare_meraki.soon(c, **where)
            words = [f"{x} and up, {n} days" for x, n in (before, after)]
            audit(
                c,
                user,
                "Stratum Flare blocks differently at a site",
                words[1],
                data.site,
                {"changes": {"before": words[0], "after": words[1]}},
            )
    return {"site": data.site, "level": after[0], "days": after[1]}


def known(c, tenant, sites):
    """These sites have, or had, the plugin."""
    had = set(
        run(c, "SELECT site FROM flare_sites WHERE tenant=:t", t=tenant).scalars()
    )
    for s in set(sites) - had:
        run(
            c,
            """INSERT INTO flare_sites(tenant,site) VALUES(:t,:s)
            ON CONFLICT(tenant,site) DO NOTHING""",
            t=tenant,
            s=s,
        )


def listing(user, q="", grade="", show="listed", page=0, site=""):
    """One page of the database."""
    from tenancy import require_admin

    require_admin(user)
    platform = bool(user.get("platform_admin"))
    tenant, scope, now = user["tenant"], user["scope"] or "", db.now()
    words = re.sub(r"[^0-9a-f:.]", "", q.lower())[:45]
    where, having = ["1=1"], ""
    params: dict = {"w": now - COUNTED}
    if q.strip():
        where.append("k.address LIKE :like")
        params["like"] = f"%{words}%" if words else "-"
    if show == "listed":
        where.append("k.address IN (SELECT address FROM flare_reports)")
    elif show == "mine":
        where.append("k.address IN (SELECT address FROM flare_known WHERE tenant=:t AND (:s='' OR site=:s))")  # fmt: skip
        params |= {"t": tenant, "s": scope or site}
    seen = "SUM(CASE WHEN k.last_seen>=:w THEN 1 ELSE 0 END)"
    if grade:
        having = f"HAVING {seen}" + {"low": "<=1", "medium": "=2", "high": ">=3"}[grade]
    body = f"FROM flare_known k WHERE {' AND '.join(where)} GROUP BY k.address {having}"
    with db.engine.connect() as c:
        plugins.require(c, user, flare.PLUGIN, scope or site)
        total = run(c, f"SELECT COUNT(*) FROM (SELECT k.address {body}) x", **params).scalar()  # fmt: skip
        rows = run(
            c,
            f"""SELECT k.address,{seen} AS seen,MIN(k.first_seen) AS first,
            MAX(k.last_seen) AS last {body} ORDER BY MAX(k.last_seen) DESC,k.address
            LIMIT {PAGE} OFFSET :o"""
            if grade
            # Without a filter the worst come first.
            else f"""SELECT * FROM (SELECT k.address,{seen} AS seen,
            MIN(k.first_seen) AS first,MAX(k.last_seen) AS last {body}) x
            ORDER BY CASE WHEN seen>=3 THEN 0 WHEN seen=2 THEN 1 ELSE 2 END,last DESC,
            address LIMIT {PAGE} OFFSET :o""",
            o=page * PAGE,
            **params,
        ).all()
        marks = {f"a{n}": r.address for n, r in enumerate(rows)}
        inside = ",".join(":" + k for k in marks) or "''"
        names = {r.id: r.name for r in run(c, "SELECT id,name FROM organizations")}
        who: dict[str, list] = {}
        for r in run(c, f"SELECT * FROM flare_known WHERE address IN ({inside}) ORDER BY tenant,site", **marks):  # fmt: skip
            who.setdefault(r.address, []).append(r)
        kinds = {
            r.address: r.kind
            for r in run(
                c,
                f"SELECT address,MIN(kind) AS kind FROM flare_reports WHERE address IN ({inside}) GROUP BY address",
                **marks,
            )
        }
        ours = flare._ours(c)
        at = scope or site
        here = [v for (_, s), v in choices(c, tenant).items() if at in ("", s)]
        latest = {
            r.address: r.last
            for r in run(
                c,
                f"""SELECT address,MAX(last_seen) AS last FROM flare_reports
                WHERE address IN ({inside}) GROUP BY address""",
                **marks,
            )
        }
    out = []
    for r in rows:
        spared = flare._spared(r.address, ours)
        if spared and not platform:  # whose address it is is nobody else's business
            continue
        grade_ = level(int(r.seen))
        saw = who[r.address]
        blocks = sum(
            LEVELS[grade_] >= LEVELS[least]
            and latest.get(r.address, 0) >= now - days * DAY
            for least, days in here
        )
        mine = [x.site for x in saw if x.tenant == tenant and scope in ("", x.site)]
        out.append(
            {
                "address": r.address,
                "level": grade_,
                "kind": kinds.get(r.address)
                or min((x.kind for x in saw), key=STRONGER.get),
                "why": sorted({w for x in saw for w in x.reasons.split("\n")} - {ALSO})
                or [ALSO],
                "first": r.first,
                "last": r.last,
                "state": "spared"
                if spared
                else "quiet"
                if r.address not in kinds
                else "blocked"
                if blocks == len(here)
                else "some"
                if blocks
                else "below",
                "blocks": blocks,
                "mine": mine,
                **(
                    {
                        "seen": int(r.seen),
                        "by": [
                            f"{names.get(x.tenant, x.tenant)} › {x.site}" for x in saw
                        ],
                    }
                    if platform
                    else {}
                ),
            }
        )
    return {"total": total, "page": page, "size": PAGE, "rows": out}
