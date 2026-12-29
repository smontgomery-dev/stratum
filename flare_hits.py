"""Stratum Flare's hit rate, and what somebody took off the list as a mistake.

A hit is a connection from or to an address while it is on the list, as the firewall of a
site with the plugin logs it: blocked, or let through where the firewall does not use the
list. ``count`` adds them up from ``firewall_flows`` in each round of flare.py, one row for
each address, site, direction and day, kept ``KEEP``. It counts today and yesterday again
each time, so logs that arrive late are in it too.

``remove`` takes an address off as a false positive, and it stays off until ``restore``:

- a platform administrator, for everybody. It leaves the firewalls' file with its next
  update, whoever reports it;
- an administrator of an organization, for what their own firewalls report. When another
  organization's firewall reports it too, it stays on the list.

The allowlist of Threat intelligence does the same for all public lists as well.

An administrator sees the hits of the own organization, a platform administrator all.
"""

import uuid

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

import db
import flare
import plugins
import threat_sources
from db import run

DAY = flare.DAY
KEEP = 65 * DAY  # the monthly report needs the whole month before (flare_report.py)
SHOWN = 100
DOUBT = 3  # so many devices inside want to reach it: perhaps a service they use
PEERS = 20

# ------------------------------------------------------------------ counting


def count(c, places, now):
    """Add up the hits of today and yesterday, and drop what is too old."""
    import flare_known

    today = now // DAY * DAY
    found = {}
    for tenant, sites in places.items():
        for site in sorted(sites):
            # During a trial what the site is set to block, though it does not yet.
            level, days, _ = flare_known.setting(c, tenant, site)
            for way, ours, theirs in (("in", "dst", "src"), ("out", "src", "dst")):
                for day in (today - DAY, today):
                    for r in run(
                        c,
                        f"""SELECT e.{theirs} AS ip,COUNT(DISTINCT e.{ours}) AS devices,
                        SUM(CASE WHEN e.action='block' THEN e.hits ELSE 0 END) AS blocked,
                        SUM(CASE WHEN e.action='block' THEN 0 ELSE e.hits END) AS passed,
                        MAX(e.bucket) AS last FROM firewall_flows e JOIN
                        (SELECT x.address,MIN(x.listed) AS listed FROM flare_reports x
                        LEFT JOIN flare_grades g ON g.address=x.address GROUP BY x.address
                        HAVING COALESCE(MAX(g.grade),1)>=:g AND MAX(x.last_seen)>=:u) r ON r.address=e.{theirs}
                        WHERE e.tenant=:t AND e.site=:s AND e.bucket>=:a AND e.bucket<:b
                        AND e.bucket>=r.listed GROUP BY e.{theirs}""",
                        t=tenant,
                        s=site,
                        a=day,
                        b=day + DAY,
                        g=flare_known.LEVELS[level],
                        u=now - days * DAY,
                    ):
                        if r.blocked or r.passed:
                            found[tenant, site, r.ip, way, day] = (
                                int(r.blocked),
                                int(r.passed),
                                r.devices,
                                r.last,
                            )
    old = {
        (r.tenant, r.site, r.address, r.way, r.day): (
            r.blocked,
            r.passed,
            r.devices,
            r.last_hit,
        )
        for r in run(c, "SELECT * FROM flare_hits WHERE day>=:d", d=today - DAY)
    }
    # An address that left the list and came back counts from then on, and the logs may
    # already be gone: what was counted once stays.
    new = {}
    for key, x in found.items():
        most = tuple(map(max, x, old.get(key, x)))
        if most != old.get(key):
            new[key] = most
    if new:
        c.execute(
            db.text(
                """INSERT INTO flare_hits(tenant,site,address,way,day,blocked,passed,
                devices,last_hit) SELECT :t,:s,:a,:w,:d,:b,:p,:n,:l
                WHERE EXISTS (SELECT 1 FROM sites WHERE tenant=:t AND name=:s)
                ON CONFLICT(tenant,site,address,way,day) DO UPDATE SET
                blocked=excluded.blocked,passed=excluded.passed,
                devices=excluded.devices,last_hit=excluded.last_hit"""
            ),
            [dict(zip("tsawdbpnl", (*key, *x), strict=True)) for key, x in new.items()],
        )
    run(c, "DELETE FROM flare_hits WHERE day<:d", d=today - KEEP)


# ------------------------------------------------------------------ mistakes


def false(c):
    """({address off for everybody}, {(organization, address) off for its reports})"""
    everybody, own = set(), set()
    for r in run(c, "SELECT address,tenant FROM flare_false"):
        if r.tenant:
            own.add((r.tenant, r.address))
        else:
            everybody.add(r.address)
    return everybody, own


class Mistake(BaseModel):
    model_config = ConfigDict(extra="forbid")
    address: str = Field(min_length=3, max_length=45)
    note: str = Field(default="", max_length=200)
    # Take it back: it may be listed again.
    undo: bool = False


def _address(text):
    if ip := threat_sources.public_ip(text.strip()):
        return ip
    raise HTTPException(422, "Enter one public internet address, such as 203.0.114.7.")


def _allowed(user, write=False):
    from tenancy import require_admin

    require_admin(user, organization=write)
    return bool(user.get("platform_admin"))


def save(user, data: Mistake):
    """Take an address off the list, or let it on again."""
    import flare_meraki
    import flare_unifi
    from tenancy import audit

    platform = _allowed(user, write=True)
    ip, whose = _address(data.address), None if platform else user["tenant"]
    with db.engine.begin() as c:
        plugins.require(c, user, flare.PLUGIN, "")
        mine = "address=:a AND " + ("tenant IS NULL" if platform else "tenant=:t")
        who = {"a": ip} | ({} if platform else {"t": whose})
        gone = run(c, f"DELETE FROM flare_false WHERE {mine}", **who).rowcount
        if data.undo:
            if not gone:
                raise HTTPException(404, "This address was not taken off the list.")
            audit(c, user, "Stratum Flare may list an address again", ip)
        else:
            run(
                c,
                """INSERT INTO flare_false(id,address,tenant,note,created,actor)
                VALUES(:i,:a,:t,:n,:at,:w)""",
                i=str(uuid.uuid4()),
                a=ip,
                t=whose,
                n=data.note.strip(),
                at=db.now(),
                w=user["name"],
            )
            where = "" if platform else " AND tenant=:t"
            run(c, f"DELETE FROM flare_reports WHERE address=:a{where}", **who)
            run(c, f"DELETE FROM flare_known WHERE address=:a{where}", **who)
            flare.stamp(c)
            flare_meraki.soon(c)
            flare_unifi.soon(c)
            audit(
                c,
                user,
                "Stratum Flare address taken off as a false positive",
                ip,
                detail={"changes": {"before": "", "after": data.note.strip()}},
            )
        left = run(c, "SELECT 1 FROM flare_reports WHERE address=:a", a=ip).first()
    return {"address": ip, "listed": left is not None}


# ------------------------------------------------------------------ the page


def _scope(user, site):
    """What of flare_hits this person sees."""
    if user.get("platform_admin") and not site:
        return "1=1", {}
    where, params = "tenant=:t", {"t": user["tenant"]}
    if site:
        where, params = where + " AND site=:s", params | {"s": site}
    return where, params


def removed(c, user):
    platform = bool(user.get("platform_admin"))
    return [
        {
            "address": r.address,
            # The platform's own note may name another client.
            "note": r.note if r.tenant or platform else "",
            "at": r.created,
            "by": r.actor if r.tenant or platform else "",
            "everybody": r.tenant is None,
            "undo": not user["scope"] and (r.tenant is None) == platform,
        }
        for r in run(
            c,
            """SELECT * FROM flare_false WHERE tenant=:t OR tenant IS NULL
            ORDER BY created DESC,address""",
            t=user["tenant"],
        )
    ]


def summary(c, user, site, days, good, held, now):
    """The hits of the last ``days`` days (UTC, with today) for the page. ``good`` has the
    rows of the list now, ``held`` the addresses that these sites' firewalls block."""
    since = now // DAY * DAY - (days - 1) * DAY
    where, params = _scope(user, site)
    kinds = {r.address: r.kind for r in good}
    names = {r.id: r.name for r in run(c, "SELECT id,name FROM organizations")}
    several = "t" not in params
    by: dict[str, dict] = {}
    daily = {since + n * DAY: [0, 0, 0] for n in range(days)}
    for r in run(
        c, f"SELECT * FROM flare_hits WHERE {where} AND day>=:d", d=since, **params
    ):
        x = by.setdefault(
            r.address, {"in": 0, "out": 0, "passed": 0, "devices": 0, "last": 0, "sites": set()}
        )  # fmt: skip
        x[r.way] += r.blocked
        x["passed"] += r.passed
        x["last"] = max(x["last"], r.last_hit)
        x["sites"].add(f"{names.get(r.tenant, r.tenant)} › {r.site}" if several else r.site)  # fmt: skip
        if r.way == "out":
            x["devices"] = max(x["devices"], r.devices)
        if r.day in daily:
            daily[r.day][0 if r.way == "in" else 1] += r.blocked
            daily[r.day][2] += r.passed
    rows = sorted(
        by.items(), key=lambda kv: (-kv[1]["in"] - kv[1]["out"] - kv[1]["passed"], kv[0])
    )  # fmt: skip
    return {
        "days": days,
        "addresses": len(by),
        "of_list": sum(ip in held for ip in by),
        "blocked_in": sum(x["in"] for x in by.values()),
        "blocked_out": sum(x["out"] for x in by.values()),
        "passed": sum(x["passed"] for x in by.values()),
        "daily": [
            {"day": d, "in": a, "out": b, "passed": p}
            for d, (a, b, p) in sorted(daily.items())
        ],
        "rows": [
            {
                **x,
                "address": ip,
                "kind": kinds.get(ip),
                "sites": sorted(x["sites"]),
                "doubt": x["devices"] >= DOUBT,
            }
            for ip, x in rows[:SHOWN]
        ],
    }


def detail(user, address, site=""):
    """One address: whether it is listed and why, its hits by day, and who it met."""
    import flare_known
    import flare_tries

    platform = _allowed(user)
    ip = _address(address)
    site = user["scope"] or site
    now = db.now()
    with db.engine.connect() as c:
        plugins.require(c, user, flare.PLUGIN, site)
        reports = run(c, "SELECT * FROM flare_reports WHERE address=:a", a=ip).all()
        spared = flare._spared(ip, flare._ours(c))
        names = {r.id: r.name for r in run(c, "SELECT id,name FROM organizations")}
        where, params = _scope(user, site)
        hits = run(
            c,
            f"""SELECT * FROM flare_hits WHERE {where} AND address=:a
            ORDER BY day DESC,tenant,site,way""",
            a=ip,
            **params,
        ).all()
        # Whom it met, from the logs that are still there.
        peers = [
            {
                "way": way,
                "site": r.site if "t" in params else f"{names.get(r.tenant, r.tenant)} › {r.site}",
                "other": r.other,
                "port": f"{r.proto}/{r.dport}" if r.dport else r.proto,
                "blocked": r.action == "block",
                "hits": int(r.hits),
                "last": r.last,
            }
            for way, other, theirs in (("in", "dst", "src"), ("out", "src", "dst"))
            for r in run(
                c,
                f"""SELECT tenant,site,{other} AS other,proto,dport,action,
                SUM(hits) AS hits,MAX(bucket) AS last FROM firewall_flows
                WHERE {where} AND {theirs}=:a AND bucket>=:n
                GROUP BY tenant,site,{other},proto,dport,action
                ORDER BY SUM(hits) DESC,{other},dport LIMIT {PEERS}""",
                a=ip,
                n=now - 7 * DAY,
                **params,
            )
        ]  # fmt: skip
        tried = flare_tries.read(
            c,
            ip,
            where,
            params,
            lambda r: (
                r.site
                if "t" in params
                else f"{names.get(r.tenant, r.tenant)} › {r.site}"
            ),
            now,
        )
        people = sorted(
            r.username
            for r in run(
                c,
                f"""SELECT DISTINCT username FROM vpn_sessions WHERE {where}
                AND public_ip=:a AND seen>=:n AND username<>''""",
                a=ip,
                n=now - KEEP,
                **params,
            )
        )
        off = [r for r in removed(c, user) if r["address"] == ip]
        graded = run(c, "SELECT * FROM flare_grades WHERE address=:a", a=ip).first()
        level = flare_known.level(graded.grade if graded else 1)
        choices = {
            s: v
            for (_, s), v in flare_known.choices(c, user["tenant"]).items()
            if site in ("", s)
        }
    listed = bool(reports) and not spared
    return {
        "address": ip,
        "listed": listed,
        # Which addresses belong to other clients is nobody else's business.
        "spared": platform and spared and not off,
        "level": level if listed else None,
        # The sites, of those shown, whose firewalls block it by their own settings.
        "blocked": sorted(
            s
            for s, (least, days) in choices.items()
            if listed
            and flare_known.LEVELS[level] >= flare_known.FLOOR[least]
            and max(r.last_seen for r in reports) >= now - days * DAY
        ),
        "of": len(choices),
        "kind": min(r.kind for r in reports) if listed else None,
        "why": sorted({w for r in reports for w in r.reasons.split("\n")}) if listed else [],
        "lists": graded.lists.split("\n") if listed and graded and graded.lists else [],
        "since": min(r.listed for r in reports) if listed else None,
        "own": any(r.tenant == user["tenant"] for r in reports),
        "removed": off,
        "platform": platform,
        "may": not user["scope"],
        "people": people[:PEERS],
        "hits": [
            {
                "day": r.day,
                "way": r.way,
                "site": r.site if "t" in params else f"{names.get(r.tenant, r.tenant)} › {r.site}",
                "blocked": r.blocked,
                "passed": r.passed,
                "devices": r.devices,
            }
            for r in hits[:200]
        ],
        "tried": tried,
        "peers": peers,
    }  # fmt: skip
