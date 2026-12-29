"""Stratum Flare's address database: every address the firewalls of all clients reported,
and how much of a threat it is.

``flare_reports`` is the list of now. ``flare_known`` remembers: one row for each address
and site, ``KEEP`` after the site last saw it. The threat level (``flare_grades``) is a
number of points, from the last ``COUNTED``:

    a site that saw it, of all clients together     1 each
    it attacked or guessed passwords somewhere      1 more: worse than a scan
    another threat list of Stratum names it         1 more, however many lists do

    low 1, medium 2, high 3 or more

Lists that only add context, such as Tor exits, do not count (``lists``).

A site counts when its firewall reported the address by the rules of flare.py. For an
address that is reported somewhere, a site also counts when it only blocked a try at a
service that nobody uses by mistake, such as remote desktop (kind ``seen``). What a site
blocked on web and mail ports does not count: that may be Flare's own rule at work, and one
wrong entry would then raise itself.

The database is one for all clients. How it is used belongs to each site (``flare_sites``):
from which level its firewall blocks, and for how many days after an address was last seen.
Without a choice that is every level and 30 days. A site can begin with a trial: until it
ends the site blocks nothing (level ``none``, so its firewall reads an empty list), and
``would`` adds up what its firewall let through that the list would have stopped. Sites with the same choice read the same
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
FLOOR = LEVELS | {"none": 4}  # from which grade a site blocks
TRIAL = 30  # days at most
DEFAULT = ("low", flare.STAY)
ALSO = "Tried a service here too"
STRONGER = {"attack": 0, "scan": 1, "seen": 2}


def level(points):
    return "high" if points >= 3 else "medium" if points == 2 else "low"


def lists(c, addresses):
    """{address: the other threat lists that call it an attacker, or worse}"""
    import threat_feeds
    from threat_sources import ATTACKER, FEEDS, SCANNER

    def counts(f):
        x = FEEDS.get(f)
        return x and (x.severity != "low" or x.category in (ATTACKER, SCANNER))

    return {
        a: names
        for a, hits in threat_feeds.match_ips(c, addresses, vt=False).items()
        if (names := sorted({FEEDS[f].name for f, _ in hits if counts(f)}))
    }


def grade(c, now):
    """Work out the level of every address. After ``note``."""
    points: dict[str, int] = {}
    for r in run(
        c,
        """SELECT address,SUM(CASE WHEN last_seen>=:w THEN 1 ELSE 0 END) AS sites,
        MAX(CASE WHEN last_seen>=:w AND kind='attack' THEN 1 ELSE 0 END) AS worse
        FROM flare_known GROUP BY address""",
        w=now - COUNTED,
    ):
        points[r.address] = int(r.sites) + int(r.worse)
    named = lists(c, points)
    new = {
        a: (min(3, max(1, n + (a in named))), "\n".join(named.get(a, ())))
        for a, n in points.items()
    }
    old = {r.address: (r.grade, r.lists) for r in run(c, "SELECT * FROM flare_grades")}
    if gone := [{"a": a} for a in old if a not in new]:
        c.execute(db.text("DELETE FROM flare_grades WHERE address=:a"), gone)
    if put := [{"a": a, "g": g, "l": x} for a, (g, x) in new.items() if old.get(a) != (g, x)]:  # fmt: skip
        c.execute(
            db.text(
                """INSERT INTO flare_grades(address,grade,lists) VALUES(:a,:g,:l)
                ON CONFLICT(address) DO UPDATE SET grade=excluded.grade,
                lists=excluded.lists"""
            ),
            put,
        )


def settings(c, tenant=None):
    """{(organization, site): (level, days, trial until or 0)}, as somebody set them."""
    places = (
        flare.places(c)
        if tenant is None
        else {tenant: plugins.sites(c, tenant, flare.PLUGIN)}
    )
    said = {
        (r.tenant, r.site): (r.level, int(r.days), int(r.trial))
        for r in run(c, "SELECT tenant,site,level,days,trial FROM flare_sites")
    }
    return {
        (t, s): said.get((t, s), (*DEFAULT, 0))
        for t, sites in places.items()
        for s in sites
    }


def setting(c, tenant, site):
    """(level, days, trial until or 0) of one site, as somebody set it."""
    r = run(
        c,
        "SELECT level,days,trial FROM flare_sites WHERE tenant=:t AND site=:s",
        t=tenant,
        s=site,
    ).first()
    return (r.level, int(r.days), int(r.trial)) if r else (*DEFAULT, 0)


def _now(level, days, trial):
    return ("none" if trial > db.now() else level), days


def choices(c, tenant=None):
    """{(organization, site): (lowest level blocked, days on the list)} with the plugin, as
    it counts now: a site in its trial blocks nothing."""
    return {k: _now(*v) for k, v in settings(c, tenant).items()}


def choice(c, tenant, site):
    """(lowest level blocked, days on the list) of one site, as it counts now."""
    return _now(*setting(c, tenant, site))


def would(c, tenant, site, since):
    """What a site's firewall let through that the list would have stopped, for its trial."""
    rows = run(
        c,
        """SELECT address,way,SUM(passed) AS n,MAX(devices) AS devices,MAX(last_hit) AS last
        FROM flare_hits WHERE tenant=:t AND site=:s AND day>=:d AND passed>0
        GROUP BY address,way ORDER BY SUM(passed) DESC,address""",
        t=tenant,
        s=site,
        d=since // DAY * DAY,
    ).all()
    return {
        "addresses": len({r.address for r in rows}),
        "in": sum(int(r.n) for r in rows if r.way == "in"),
        "out": sum(int(r.n) for r in rows if r.way == "out"),
        # Outbound first: that is where somebody inside would notice.
        "rows": [
            {"address": r.address, "way": r.way, "hits": int(r.n), "devices": r.devices, "last": r.last}
            for r in sorted(rows, key=lambda r: (r.way != "out", -r.n, r.address))[:10]
        ],
    }  # fmt: skip


def trial_state(c, tenant, site, said, now):
    """For the page: a trial that goes on, or that ended in the last two weeks."""
    until = said[tenant, site][2]
    if until < now - 14 * DAY or not until:
        return None
    return {"until": until, "on": until > now, **would(c, tenant, site, min(now, until) - 7 * DAY)}  # fmt: skip


def trial(c, tenant, sites, days):
    """These sites begin with a trial (plugins.save)."""
    known(c, tenant, sites)
    for s in sites:
        run(
            c,
            "UPDATE flare_sites SET trial=:u WHERE tenant=:t AND site=:s",
            u=db.now() + days * DAY,
            t=tenant,
            s=s,
        )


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
    # Days of trial from now on. 0 ends it, and the firewall blocks.
    trial: int | None = Field(default=None, ge=0, le=TRIAL)
    # Somebody looked at a site that got the plugin with "every site", and it stays on.
    keep: bool = False


def save(user, data: Choice):
    """How one site uses the list. Nothing of any other site changes."""
    import flare_meraki
    import flare_unifi
    from tenancy import audit, require_admin

    require_admin(user)
    if user["scope"] and data.site != user["scope"]:
        raise HTTPException(403, "Site unavailable")
    where = {"t": user["tenant"], "s": data.site}
    with db.engine.begin() as c:
        plugins.require(c, user, flare.PLUGIN, data.site)
        level_, days, until = before = setting(c, *where.values())
        if data.trial is not None:
            until = db.now() + data.trial * DAY if data.trial else 0
        after = data.level or level_, data.days or days, until
        known(c, user["tenant"], [data.site])
        run(
            c,
            f"""UPDATE flare_sites SET level=:l,days=:d,trial=:u{",unchosen=0" if data.keep else ""}
            WHERE tenant=:t AND site=:s""",
            l=after[0],
            d=after[1],
            u=after[2],
            **where,
        )
        if after != before:
            flare_meraki.soon(c, **where)
            flare_unifi.soon(c, user["tenant"], data.site)
            words = [f"{x} and up, {n} days" + (", trial" if u > db.now() else "") for x, n, u in (before, after)]  # fmt: skip
            audit(
                c,
                user,
                "Stratum Flare blocks differently at a site",
                words[1],
                data.site,
                {"changes": {"before": words[0], "after": words[1]}},
            )
    return {"site": data.site, "level": after[0], "days": after[1], "trial": after[2]}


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
    points = "COALESCE(MAX(g.grade),1)"
    if grade:
        having = f"HAVING {points}={LEVELS[grade]}"
    body = f"""FROM flare_known k LEFT JOIN flare_grades g ON g.address=k.address
        WHERE {" AND ".join(where)} GROUP BY k.address {having}"""
    with db.engine.connect() as c:
        plugins.require(c, user, flare.PLUGIN, scope or site)
        total = run(c, f"SELECT COUNT(*) FROM (SELECT k.address {body}) x", **params).scalar()  # fmt: skip
        rows = run(
            c,
            f"""SELECT k.address,{seen} AS seen,{points} AS grade,MIN(k.first_seen) AS first,
            MAX(k.last_seen) AS last {body} ORDER BY MAX(k.last_seen) DESC,k.address
            LIMIT {PAGE} OFFSET :o"""
            if grade
            # Without a filter the worst come first.
            else f"""SELECT * FROM (SELECT k.address,{seen} AS seen,{points} AS grade,
            MIN(k.first_seen) AS first,MAX(k.last_seen) AS last {body}) x
            ORDER BY grade DESC,last DESC,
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
        other = {
            r.address: r.lists.split("\n")
            for r in run(
                c,
                f"SELECT address,lists FROM flare_grades WHERE lists<>'' AND address IN ({inside})",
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
        grade_ = level(int(r.grade))
        saw = who[r.address]
        blocks = sum(
            LEVELS[grade_] >= FLOOR[least]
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
                "lists": other.get(r.address, []),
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
