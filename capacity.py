"""When capacity runs out: uplinks, power over Ethernet and DHCP ranges.

Every full day becomes one number per uplink, PoE budget and DHCP range: how full it was
in its busiest hour (``capacity_days``, migrations 125 and 145, and ``dhcp_usage`` of
ipam.py). Before the first full day the busiest hour so far is shown, without a trend.
A trend through those days says when each one reaches the level where it counts as full.

The trend is the seasonal Kendall method: only days of the same weekday are compared,
so a quiet weekend is not a decline, and the slope is the median of all comparisons, so
one odd day does not move it. Without a clear trend no date is given. A jump, such as a
link that took over another one's traffic, is not growth: the trend starts again after it.

Nothing here contacts a device. See docs/capacity.md.
"""

from __future__ import annotations

import asyncio
import logging
import statistics
from typing import NamedTuple

from fastapi import HTTPException
from sqlalchemy import text

import db
import history
import issues
from db import now, run

LOG = logging.getLogger(__name__)

HOUR, DAY = 3600, 86400
EVERY = 6 * HOUR  # between two rounds of work()
SOONER = HOUR // 2  # the same, while something waits for its first full day
OWN = "Uplink"  # the uplink of a device that says how much it carries, but not its port
WINDOW = 120  # days a trend looks back
KEEP = 400  # days of capacity_days
FULL_DAY = 12  # hours that must be measured before a day counts
LEAST = 21  # days a trend needs
AHEAD = 365  # the furthest date given, in days, and never more than
REACH = 3  # times the days the trend was measured over
SURE = 2.576  # normal quantile: a trend counts, and its range holds, at 99%
SOON, LATER = 30, 45  # days: an alert starts under the first and ends over the second

# How much of the size counts as full. The busy hour of an uplink is an average, so at
# 80% short bursts already fill it. A switch refuses a new powered device before the
# last watt is drawn. A DHCP range can hand out its last address.
FULL = {"uplink": 0.8, "poe": 0.9, "dhcp": 1.0}
TITLES = {"uplink": "Uplink", "poe": "PoE power", "dhcp": "DHCP range"}


# ------------------------------------------------------------------ the trend


class Trend(NamedTuple):
    state: str  # full, filling, growing, steady or learning
    level: float  # a busy day now
    per_day: float
    left: float | None = None  # days until full
    early: float | None = None
    late: float | None = None
    since: int = 0  # the first day the trend looks at
    changed: bool = False  # it starts after a jump


def _slopes(points):
    """Growth per day between every two days of the same weekday, and their variance."""
    groups: dict = {}
    for day, value in points:
        groups.setdefault(day % 7, []).append((day, value))
    slopes, variance = [], 0.0
    for rows in groups.values():
        n = len(rows)
        variance += n * (n - 1) * (2 * n + 5) / 18
        slopes += [
            (b - a) / (later - day)
            for i, (day, a) in enumerate(rows)
            for later, b in rows[i + 1 :]
        ]
    slopes.sort()
    return slopes, variance


def _quantile(values, share):
    values = sorted(values)
    return values[min(len(values) - 1, int(len(values) * share))]


def _misfit(values):
    middle = statistics.median(values)
    return sum(abs(v - middle) for v in values)


def _jump(points, slope):
    """Where the days split into a before and an after that a trend does not explain."""
    if len(points) < 14:
        return None
    flat = [v - slope * d for d, v in points]
    middle = statistics.median(flat)
    weekday = {
        w: statistics.median(
            f for f, (d, _) in zip(flat, points, strict=True) if d % 7 == w
        )
        - middle
        for w in {d % 7 for d, _ in points}
    }
    plain = [v - weekday[d % 7] for d, v in points]
    line = _misfit([v - slope * d for v, (d, _) in zip(plain, points, strict=True)])
    best, at = min(
        (_misfit(plain[:i]) + _misfit(plain[i:]), i) for i in range(5, len(plain) - 4)
    )
    before, after = statistics.median(plain[:at]), statistics.median(plain[at:])
    noise = best / len(plain)
    if best < 0.7 * line and abs(after - before) > 4 * noise:
        return at
    return None


def trend(points, size, share):
    """What the days say. points: [(day number, used)], oldest first."""
    full = size * share
    changed = False
    while True:
        slopes, variance = _slopes(points)
        slope = statistics.median(slopes) if slopes else 0.0
        at = _jump(points, slope)
        if at is None:
            break
        points, changed = points[at:], True
    first, last = points[0][0], points[-1][0]
    span = last - first + 1
    told = {"since": first, "changed": changed}
    if span < LEAST or len(points) < LEAST * 2 // 3 or not slopes:
        level = _quantile([v for _, v in points], 0.9)
        return Trend("full" if level >= full else "learning", level, 0.0, **told)
    width = SURE * variance**0.5
    n = len(slopes)
    low = slopes[max(0, int((n - width) / 2))]
    high = slopes[min(n - 1, int((n + width) / 2) + 1)]
    grows, falls = low > 0, high < 0
    if not grows and not falls:
        slope = 0.0
    # The height of a busy day on the last day measured.
    level = max(0.0, slope * last + _quantile([v - slope * d for d, v in points], 0.9))
    if level >= full:
        return Trend("full", level, slope, **told)
    if not grows:
        return Trend("steady", level, slope, **told)
    reach = min(AHEAD, REACH * span)
    left = (full - level) / slope
    if left > reach:
        return Trend("growing", level, slope, **told)
    late = (full - level) / low
    return Trend(
        "filling",
        level,
        slope,
        left,
        (full - level) / high,
        late if late <= AHEAD * 2 else None,
        **told,
    )


# ------------------------------------------------------------------ what is measured


def _uplinks(latest, known):
    """{port: what it leads to} of the links between network devices and to the internet.
    Only ports whose device says how much they carry."""
    neighbors = [n for n in latest.get("neighbors") or [] if isinstance(n, dict)]
    ends = {n.get("port"): n for n in neighbors}
    internet = {w.get("name") for w in latest.get("wan") or [] if isinstance(w, dict)}
    found = {}
    for p in latest.get("ports") or []:
        name = p.get("port") if isinstance(p, dict) else None
        if not isinstance(name, str):
            continue
        name = name[:80]
        measured = p.get("rx_bps") is not None or p.get("tx_bps") is not None
        if not measured and name not in known:
            continue
        end = ends.get(p["port"]) or {}
        if "access-point" in (end.get("capabilities") or []):
            continue
        if (
            p["port"] in internet
            or p.get("uplink")
            or issues.infrastructure(p["port"], neighbors)
        ):
            to = end.get("remote_name") or p.get("description")
            found[name] = {
                "size": _speed(p.get("speed")),
                "detail": str(to)[:120] if to else None,
            }
    member = latest.get("unifi_member")
    if isinstance(member, dict):
        _unifi_uplink(found, latest, member, known)
    return found


def _unifi_uplink(found, latest, member, known):
    """A UniFi device always says how much its uplink carries. Which port that is comes
    from a read that a console can refuse, or not answer in time."""
    ports = [p for p in latest.get("ports") or [] if isinstance(p, dict)]
    marked = [str(p["port"])[:80] for p in ports if p.get("uplink")]
    to = next(
        (
            n.get("remote_name")
            for n in latest.get("neighbors") or []
            if isinstance(n, dict) and n.get("port") == OWN
        ),
        None,
    )
    if not any(p.get("rx_bps") is not None for p in ports):
        # This poll came without it. What was an uplink still is.
        for p in ports:
            name = str(p.get("port"))[:80]
            if name in known:
                found[name] = {"size": _speed(p.get("speed")), "detail": to}
        marked = marked or list(found)
    reports = member.get("rx_bps") is not None or member.get("tx_bps") is not None
    if not found and (reports or OWN in known):
        found[OWN] = {"size": _speed(member.get("uplink_speed")), "detail": to}
        marked = [OWN]
    if len(marked) == 1 and marked[0] in found:
        # The hours before its port was known count too.
        found[marked[0]]["own"] = True


def _speed(value):
    from recommendations import speed_bps

    try:
        return speed_bps(value)
    except (TypeError, ValueError):
        return None


def _budgets(latest):
    """{unit: budget} of a switch that delivers power."""
    units = [u for u in latest.get("poe") or [] if isinstance(u, dict)]
    return {
        str(u["unit"]): {"size": u["budget"], "detail": None}
        for u in units
        if u.get("unit") and u.get("budget")
    }


def _ranges(latest):
    """{range: size} of the DHCP ranges a UniFi console reports for its gateway."""
    unifi = latest.get("unifi")
    rows = unifi.get("dhcp") if isinstance(unifi, dict) else None
    return {
        r["scope"]: {"size": float(r["size"]), "detail": r.get("name")}
        for r in rows or []
        if r.get("scope") and r.get("size")
    }


def _busiest(rows, uplinks, units, ranges=(), least=FULL_DAY):
    """{(kind, subject, day): [used, size]} from hourly history rows."""
    hours: dict = {}
    found: dict = {}
    for r in rows:
        if not r["online"] and not r["partial"]:
            continue
        day = r["bucket"] // DAY
        hours[day] = hours.get(day, 0) + 1
        ports = history._load(r["ports"]) if uplinks else {}
        figures = history._load(r["metrics"])
        for name, about in uplinks.items():
            n, rx, tx, _, _, _, speed = ports.get(name) or (0,) * 7
            if not n and about.get("own"):
                down, up = figures.get("device_rx"), figures.get("device_tx")
                if not (down or up):
                    continue
                n = (down or up)[0]
                rx, tx = (down or (0, 0))[1], (up or (0, 0))[1]
            # The average of the hour, in the busier direction. Down is nothing carried.
            held = found.setdefault(("uplink", name, day), [0.0, None])
            held[0] = max(held[0], max(rx, tx) / n if n else 0.0)
            held[1] = speed or held[1]
        for scope in ranges:
            value = figures.get("dhcp/" + scope)
            if value:
                held = found.setdefault(("dhcp", scope, day), [0.0, None])
                held[0] = max(held[0], value[2])
        for unit in units:
            value = figures.get("poe/" + unit)
            if value is None and len(units) == 1:
                value = figures.get("poe")
            if value:
                held = found.setdefault(("poe", unit, day), [0.0, None])
                held[0] = max(held[0], value[2])
    return {k: v for k, v in found.items() if hours[k[2]] >= least}


def _measure(c, device, latest, today):
    """Bring the days of one device up to date. Returns what to forecast, and for what
    has no full day yet the busiest hour so far."""
    held: dict = {}
    for r in run(
        c,
        """SELECT kind,subject,MAX(day) AS day FROM capacity_days
        WHERE device=:d GROUP BY kind,subject""",
        d=device,
    ):
        held[r.kind, r.subject] = r.day
    uplinks = _uplinks(latest, {s for k, s in held if k == "uplink"})
    units = _budgets(latest)
    ranges = _ranges(latest)
    wanted = {("uplink", s): v for s, v in uplinks.items()}
    wanted |= {("poe", s): v for s, v in units.items()}
    wanted |= {("dhcp", s): v for s, v in ranges.items()}
    if not wanted:
        return {}, {}
    # The last day again, because rows can arrive late. Something new reads it all.
    oldest = today - WINDOW
    start = max(oldest, min(held.get(k, oldest) for k in wanted))
    rows = (
        run(
            c,
            """SELECT bucket,online,partial,metrics,ports FROM history WHERE device=:d
            AND step=:s AND bucket>=:a AND bucket<:b ORDER BY bucket""",
            d=device,
            s=HOUR,
            a=start * DAY,
            b=(today + 2) * DAY,
        )
        .mappings()
        .all()
    )
    past = [r for r in rows if r["bucket"] < today * DAY]
    found = _busiest(past, uplinks, units, ranges)
    if found:
        c.execute(
            text(
                """INSERT INTO capacity_days(device,kind,subject,day,used,size)
                VALUES(:d,:k,:s,:day,:used,:size) ON CONFLICT(device,kind,subject,day)
                DO UPDATE SET used=excluded.used,size=excluded.size"""
            ),
            [
                {"d": device, "k": k, "s": s, "day": day, "used": used, "size": size}
                for (k, s, day), (used, size) in found.items()
            ],
        )
    new = wanted.keys() - held.keys() - {k[:2] for k in found}
    if not new:
        return wanted, {}
    first: dict = {}
    for (k, s, day), (used, size) in _busiest(rows, uplinks, units, ranges, 1).items():
        if (k, s) in new:
            before = first.get((k, s), (day, 0.0, None))
            first[k, s] = (day, max(used, before[1]), size or before[2])
    return wanted, first


def _days(c, device, today, kind="", subject=""):
    """{(kind, subject): [(day, used, size)]}, oldest first."""
    found: dict = {}
    for r in run(
        c,
        """SELECT kind,subject,day,used,size FROM capacity_days WHERE device=:d
        AND day>=:a AND (:k='' OR kind=:k) AND (:s='' OR subject=:s) ORDER BY day""",
        d=device,
        a=today - WINDOW,
        k=kind,
        s=subject,
    ):
        found.setdefault((r.kind, r.subject), []).append((r.day, r.used, r.size))
    return found


def _scope_days(c, server, today, scope="", least=FULL_DAY, more=0):
    """{scope: [(day, used, size)]}: the most addresses in use at once per day.
    more: how many days from today on to read as well."""
    found: dict = {}
    for r in run(
        c,
        f"""SELECT scope,bucket/{DAY} AS day,MAX(used) AS used,MAX(size) AS size
        FROM dhcp_usage WHERE server=:v AND (:s='' OR scope=:s) AND bucket>=:a AND bucket<:b
        GROUP BY scope,bucket/{DAY} HAVING COUNT(*)>=:n ORDER BY 2""",
        v=server,
        s=scope,
        a=(today - WINDOW) * DAY,
        b=(today + more) * DAY,
        n=least,
    ):
        found.setdefault(r.scope, []).append((r.day, float(r.used), float(r.size)))
    return found


# ------------------------------------------------------------------ the worker


def _keep(c, source, kind, subject, about, days, today, t, first=None):
    """Store one forecast. first: (day, used, size) so far, while there is no full day."""
    if not days and first:
        _store(c, source, kind, subject, about, [first], t, new=True)
        return
    if days and days[-1][0] >= today - 7:
        _store(c, source, kind, subject, about, days, t)


def _store(c, source, kind, subject, about, days, t, *, new=False):
    size = about["size"] or next((s for _, _, s in reversed(days) if s), None)
    if not size:
        return
    found = trend([(d, used) for d, used, _ in days], size, FULL[kind])
    end = days[-1][0] * DAY + DAY

    def at(left):
        return None if left is None else int(end + left * DAY)

    run(
        c,
        """INSERT INTO capacity_forecasts(source,kind,subject,detail,state,used,size,
        full_level,per_day,full_at,early,late,since,days,changed,updated)
        VALUES(:source,:kind,:subject,:detail,:state,:used,:size,:full,:per_day,:full_at,
        :early,:late,:since,:days,:changed,:t)
        ON CONFLICT(source,kind,subject) DO UPDATE SET detail=excluded.detail,
        state=excluded.state,used=excluded.used,size=excluded.size,
        full_level=excluded.full_level,per_day=excluded.per_day,full_at=excluded.full_at,
        early=excluded.early,late=excluded.late,since=excluded.since,days=excluded.days,
        changed=excluded.changed,updated=excluded.updated""",
        source=source,
        kind=kind,
        subject=subject,
        detail=about["detail"],
        # Part of a day is no reason to call something full.
        state="learning" if new else found.state,
        used=found.level,
        size=size,
        full=size * FULL[kind],
        per_day=found.per_day,
        full_at=at(found.left),
        early=at(found.early),
        late=at(found.late),
        since=found.since * DAY,
        days=0 if new else days[-1][0] - found.since + 1,
        changed=found.since * DAY if found.changed else None,
        t=t,
    )


def work(t=None):
    """One round over every organization. A device that fails keeps its last forecast.
    Returns whether something still waits for its first full day."""
    import dbfailover
    import unifi_members

    if dbfailover.mode() != "primary":
        return False
    t = t or now()
    # The last hour of a day is added up shortly after midnight.
    today = (t - HOUR) // DAY
    failed = []
    with db.engine.connect() as c:
        devices = [r[0] for r in run(c, "SELECT id FROM devices ORDER BY id")]
        servers = [r[0] for r in run(c, "SELECT id FROM dhcp_servers ORDER BY id")]
    for device in devices:
        try:
            with db.engine.begin() as c:
                row = run(
                    c, "SELECT address,latest FROM devices WHERE id=:d", d=device
                ).first()
                if row is None:
                    continue
                latest = history._load(row.latest)
                if isinstance(latest.get("unifi"), dict):
                    latest = unifi_members.measured(row.address, latest)
                wanted, first = _measure(c, device, latest, today)
                days = _days(c, device, today) if wanted else {}
                for (kind, subject), about in wanted.items():
                    key = (kind, subject)
                    rows = days.get(key, [])
                    _keep(
                        c, device, kind, subject, about, rows, today, t, first.get(key)
                    )
        except Exception:
            failed.append(device)
            LOG.exception("Capacity of a device could not be forecast.")
    for server in servers:
        try:
            with db.engine.begin() as c:
                days = _scope_days(c, server, today)
                parts = _scope_days(c, server, today, least=1, more=2)
                for r in run(
                    c,
                    """SELECT scope,name,prefix,used+free AS size FROM dhcp_scopes
                    WHERE server=:v AND active=1""",
                    v=server,
                ).all():
                    about = {"size": float(r.size), "detail": r.name or None}
                    rows = days.get(r.scope, [])
                    part = parts.get(r.scope)
                    first = part and (part[-1][0], max(p[1] for p in part), None)
                    _keep(c, server, "dhcp", r.scope, about, rows, today, t, first)
        except Exception:
            failed.append(server)
            LOG.exception("Capacity of a DHCP server could not be forecast.")
    with db.engine.begin() as c:
        # What was not renewed is gone, or is no longer an uplink or in use.
        for r in run(
            c, "SELECT DISTINCT source FROM capacity_forecasts WHERE updated<:t", t=t
        ).all():
            if r.source not in failed:
                run(
                    c,
                    "DELETE FROM capacity_forecasts WHERE source=:s AND updated<:t",
                    s=r.source,
                    t=t,
                )
        run(c, "DELETE FROM capacity_days WHERE day<:cut", cut=today - KEEP)
        return bool(
            run(c, "SELECT 1 FROM capacity_forecasts WHERE days=0 LIMIT 1").first()
        )


async def worker():
    await asyncio.sleep(120)  # polls come first after a start
    while True:
        waits = True
        try:
            waits = await asyncio.to_thread(work)
        except Exception:
            LOG.exception("Capacity forecasts failed.")
        await asyncio.sleep(SOONER if waits else EVERY)


# ------------------------------------------------------------------ reading


def listing(c, tenant, scope="", site="", *, clients=True):
    """Every forecast of an organization, the most urgent first."""
    params = {"tenant": tenant, "scope": scope or "", "site": site or ""}
    where = """o.tenant=:tenant AND (:scope='' OR o.site=:scope)
        AND (:site='' OR o.site=:site)"""
    found = [
        dict(r)
        for r in run(
            c,
            f"""SELECT f.*,o.name,o.site,o.platform FROM capacity_forecasts f
            JOIN devices o ON o.id=f.source WHERE (:dhcp=1 OR f.kind<>'dhcp')
            AND o.offline_at IS NULL AND {where}""",
            dhcp=int(clients),
            **params,
        ).mappings()
    ]
    if clients:
        found += [
            dict(r, platform=None)
            for r in run(
                c,
                f"""SELECT f.*,o.name,o.site FROM capacity_forecasts f
                JOIN dhcp_servers o ON o.id=f.source WHERE f.kind='dhcp' AND {where}""",
                **params,
            ).mappings()
        ]
    units: dict = {}
    for f in found:
        if f["kind"] == "poe":
            units[f["source"]] = units.get(f["source"], 0) + 1
    for f in found:
        f["several"] = units.get(f["source"], 0) > 1 if f["kind"] == "poe" else False
        f["label"] = label(f)
    order = ("full", "filling", "growing", "steady", "learning")
    found.sort(
        key=lambda f: (
            order.index(f["state"]),
            f["full_at"] or 0,
            -f["used"] / f["size"],
            f["label"],
        )
    )
    return found


def label(f):
    if f["kind"] == "uplink":
        return f"{f['name']} · {f['subject']}"
    if f["kind"] == "poe":
        return f["name"] + (f" · member {f['subject']}" if f["several"] else "")
    return f["detail"] or f["subject"]


def overview(user, site=""):
    with db.engine.connect() as c:
        if (
            site
            and not run(
                c,
                """SELECT 1 FROM sites WHERE tenant=:t AND name=:s
                AND (:scope='' OR name=:scope)""",
                t=user["tenant"],
                s=site,
                scope=user["scope"] or "",
            ).first()
        ):
            raise HTTPException(404, "Site unavailable")
        found = listing(
            c,
            user["tenant"],
            user["scope"],
            site,
            clients=not user.get("monitor_only"),
        )
        limited = _limited(c, user, site)
    return {
        "stamp": now(),
        "least": LEAST,
        "limited": limited,
        "full": {k: round(100 * v) for k, v in FULL.items()},
        "forecasts": found,
    }


def _limited(c, user, site):
    """UniFi consoles that refuse the read with port traffic, PoE power and DHCP."""
    rows = run(
        c,
        """SELECT name,latest FROM devices WHERE tenant=:t AND platform='unifi' AND offline_at IS NULL
        AND (:scope='' OR site=:scope) AND (:site='' OR site=:site) ORDER BY name""",
        t=user["tenant"],
        scope=user["scope"] or "",
        site=site or "",
    )
    return [
        r.name
        for r in rows
        if (history._load(r.latest).get("unifi") or {}).get("classic") == "refused"
    ]


def series(user, source, kind, subject):
    """The days behind one forecast."""
    if kind not in FULL:
        raise HTTPException(404, "Forecast unavailable")
    if kind == "dhcp":
        from tenancy import require_clients

        require_clients(user)
    today = (now() - HOUR) // DAY
    with db.engine.connect() as c:
        served = (
            kind == "dhcp"
            and run(c, "SELECT 1 FROM dhcp_servers WHERE id=:i", i=source).first()
        )
        table = "dhcp_servers" if served else "devices"
        if not run(
            c,
            f"""SELECT 1 FROM {table} WHERE id=:i AND tenant=:t
            AND (:scope='' OR site=:scope)""",
            i=source,
            t=user["tenant"],
            scope=user["scope"] or "",
        ).first():
            raise HTTPException(404, "Forecast unavailable")
        if served:
            rows = _scope_days(c, source, today, subject).get(subject, [])
        else:
            rows = _days(c, source, today, kind, subject).get((kind, subject), [])
    return {"points": [{"at": day * DAY, "used": used} for day, used, _ in rows]}


# ------------------------------------------------------------------ in words


def about(days):
    """A length of time as people say it: "3 days", "6 weeks", "4 months"."""
    if days < 1.5:
        return "1 day"
    if days < 14:
        return f"{round(days)} days"
    if days < 75:
        return f"{round(days / 7)} weeks"
    return f"{round(days / 30.4)} months"


def left(f, t):
    """Days until it is full: 0 when it is, None without a date."""
    if f["state"] == "full":
        return 0.0
    return None if f["full_at"] is None else max(0.0, (f["full_at"] - t) / DAY)


def alerts(c, tenant, site, previous):
    """key, label, down, words for each forecast of a site (alerts.py)."""
    t = now()
    for f in listing(c, tenant, "", site):
        key = f"{f['source']}/{f['kind']}/{f['subject']}"
        days = left(f, t)
        down = days is not None and days <= (LATER if previous.get(key) else SOON)
        when = f"will be full in about {about(days)}" if days else "is full"
        use = f"{100 * f['used'] / f['size']:.0f}% in use on a busy day"
        yield (
            key,
            f"{TITLES[f['kind']]} {f['label']}",
            down,
            (f" · {when}, {use}", " · no longer about to run out"),
        )
