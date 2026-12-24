"""How much traffic a client's site will put on its connector link.

Every full day of ``connector_days`` (hub_traffic.py, migration 135) becomes what the
line between the site and this server carried: upload, download and the headers around
them. A trend through those days gives the coming days, and those add up to months.

The trend is the one of capacity.py: only days of the same weekday are compared, the
growth is the median of all comparisons, and it starts again after a jump. When the days
do not show a clear growth, the site is projected to go on as it does now. The range is
where 90 of 100 such projections would end, and it widens with the distance.

A site with too few days gets what it has, marked as early. A site with none gets an
estimate from its number of devices and what a device causes at the sites that are
measured. Nothing here contacts a site. See docs/connector-traffic.md.
"""

from __future__ import annotations

import functools
import math
import statistics
from datetime import UTC, datetime
from typing import NamedTuple

from fastapi import HTTPException

import capacity
import db
from db import now, run
from hub_traffic import BUCKET, DAY

WINDOW = 180  # days a trend looks back
FULL = 120  # ten-minute buckets of 144 with a check-in before a day counts
LEAST = 21  # days a trend needs
AHEAD = 365  # the furthest day projected, and never more than
REACH = 3  # times the days the trend was measured over
EARLY = 30  # days projected without a trend
MONTH = 30
SURE = 1.645  # normal quantile: 90% between low and high

# From counted bytes to bytes on the line. The hub counts an upload as compact JSON; the
# connector sends it with spaces (7% more on real reports). Packets of 1,448 bytes add
# 52 bytes of TCP/IP headers each, and an acknowledgement for every other one.
PACKETS = 1.05
UPLOAD = 1.07 * PACKETS
# Per check-in and direction: TCP/IP, TLS and WebSocket headers and an acknowledgement.
HEADERS = 134
# A connector with nothing to report, per day: about 49,000 check-ins of 480 bytes and
# their short replies.
IDLE = 49_000 * (480 * UPLOAD + 40 * PACKETS + 2 * HEADERS)


class Fit(NamedTuple):
    """A line through the days, and how far off it may be."""

    level: float  # at the middle of the days
    middle: float
    slope: float
    level_error: float
    slope_error: float
    noise: float
    weekday: tuple  # what each weekday adds
    since: int
    last: int
    changed: bool

    def at(self, day):
        return max(0.0, self.level + self.slope * (day - self.middle))

    def error(self, day):
        return math.hypot(self.level_error, self.slope_error * (day - self.middle))


@functools.lru_cache(maxsize=4096)  # the days change once a day
def fit(points):
    """points: ((day number, bytes), ...), oldest first, at least one."""
    changed = False
    while True:
        slopes, variance = capacity._slopes(points)
        slope = statistics.median(slopes) if slopes else 0.0
        at = capacity._jump(points, slope)
        if at is None:
            break
        points, changed = points[at:], True
    first, last = points[0][0], points[-1][0]
    trend = last - first + 1 >= LEAST and len(points) >= LEAST * 2 // 3 and slopes
    slope_error = 0.0
    if trend:
        n, width = len(slopes), SURE * variance**0.5
        low = slopes[max(0, int((n - width) / 2))]
        high = slopes[min(n - 1, int((n + width) / 2) + 1)]
        slope_error = (high - low) / 2
        if low <= 0 <= high:
            slope = 0.0
    else:
        slope = 0.0
    middle = statistics.fmean(d for d, _ in points)
    flat = [v - slope * (d - middle) for d, v in points]
    weekday = [0.0] * 7
    if last - first >= 13:
        for w in range(7):
            same = [v for v, (d, _) in zip(flat, points, strict=True) if d % 7 == w]
            weekday[w] = statistics.median(same or flat)
        usual = statistics.fmean(weekday)
        weekday = [w - usual for w in weekday]
    plain = [v - weekday[d % 7] for v, (d, _) in zip(flat, points, strict=True)]
    # One day of a trap storm is not how the site goes on.
    typical = statistics.median(plain)
    spread = 6 * 1.4826 * statistics.median(abs(v - typical) for v in plain)
    if spread:
        plain = [min(typical + spread, max(typical - spread, v)) for v in plain]
    noise = statistics.stdev(plain) if len(plain) > 1 else 0.0
    return Fit(
        statistics.fmean(plain),
        middle,
        slope,
        SURE * noise / len(plain) ** 0.5,
        slope_error,
        SURE * noise,
        tuple(weekday),
        first,
        last,
        changed,
    )


def reach(found: Fit | None):
    """How many days ahead the measured days allow."""
    if found is None:
        return 0
    span = found.last - found.since + 1
    return min(AHEAD, REACH * span) if span >= LEAST else EARLY


def total(found: Fit, start: int, days: int, download=0.0):
    """What a run of days adds up to: expected, low and high. An early site has no
    trend whose error could be told, so its range is its days, half as wide again."""
    span = range(start, start + days)
    expected = sum(max(0.0, found.at(d) + found.weekday[d % 7]) for d in span)
    error = math.hypot(sum(found.error(d) for d in span), found.noise * days**0.5)
    if found.last - found.since + 1 < LEAST:
        error = max(error, 0.25 * expected)
    fixed = download * days
    return {
        "expected": round(expected + fixed),
        "low": round(max(0.0, expected - error) + fixed),
        "high": round(expected + error + fixed),
    }


# ------------------------------------------------------------------ what was measured


class Site(NamedTuple):
    days: dict  # {day number: [upload, download or None, spans]}, on the line
    types: dict  # {type: bytes} of the last 30 days, as counted
    software: float  # one-off downloads of the last 30 days
    peak: float  # bytes of the busiest ten minutes of the last 30 days


def _measured(c, tenant, site, today, since=WINDOW):
    """{(tenant, site): Site}. A connector's days follow it when its site is renamed."""
    found: dict = {}
    where = "(:t='' OR t.tenant=:t) AND (:s='' OR COALESCE(s.site,t.site)=:s)"
    params = {"t": tenant or "", "s": site or ""}

    def of(r):
        return found.setdefault((r.tenant, r.site), Site({}, {}, 0.0, 0.0))

    joined = "LEFT JOIN site_connectors s ON s.id=t.connector"
    for r in run(
        c,
        f"""SELECT t.tenant,COALESCE(s.site,t.site) AS site,t.bucket,SUM(t.bytes) AS bytes,
        SUM(t.sent) AS sent,SUM(t.exchanges) AS exchanges,SUM(t.replies) AS replies,
        MAX(t.spans) AS spans FROM connector_days t {joined}
        WHERE t.kind='all' AND t.bucket>=:a AND {where}
        GROUP BY t.tenant,COALESCE(s.site,t.site),t.bucket ORDER BY t.bucket""",
        a=(today - since) * DAY,
        **params,
    ):
        exchanges = int(r.exchanges)
        up = float(r.bytes) * UPLOAD + exchanges * HEADERS
        # Days before the hub counted its replies have none.
        known = int(r.replies) >= 0.9 * exchanges
        down = float(r.sent) * PACKETS + exchanges * HEADERS if known else None
        of(r).days[r.bucket // DAY] = [up, down, int(r.spans)]
    for r in run(
        c,
        f"""SELECT t.tenant,COALESCE(s.site,t.site) AS site,t.kind,SUM(t.bytes) AS bytes,
        SUM(t.sent) AS sent FROM connector_days t {joined}
        WHERE t.bucket>=:a AND {where}
        GROUP BY t.tenant,COALESCE(s.site,t.site),t.kind""",
        a=(today - MONTH) * DAY,
        **params,
    ):
        held = of(r)
        if r.kind == "software":
            found[r.tenant, r.site] = held._replace(software=float(r.sent))
        else:
            held.types[r.kind] = int(r.bytes)
    for r in run(
        c,
        f"""SELECT x.tenant,x.site,MAX(x.bytes) AS bytes FROM (
        SELECT t.tenant,COALESCE(s.site,t.site) AS site,t.bucket,SUM(t.bytes) AS bytes
        FROM connector_traffic t {joined} WHERE t.bucket>=:a AND {where}
        GROUP BY t.tenant,COALESCE(s.site,t.site),t.bucket) x GROUP BY x.tenant,x.site""",
        a=(today - MONTH) * DAY,
        **params,
    ):
        found[r.tenant, r.site] = of(r)._replace(peak=float(r.bytes))
    return found


def _sites(c, tenant, site=""):
    """Every site with a connector of its own, and how many devices it polls."""
    return [
        dict(r)
        for r in run(
            c,
            """SELECT r.tenant,r.site,o.name AS organization,
            (SELECT COUNT(*) FROM devices d WHERE d.tenant=r.tenant AND d.site=r.site) AS devices
            FROM remote_sites r JOIN organizations o ON o.id=r.tenant
            WHERE (:t='' OR r.tenant=:t) AND (:s='' OR r.site=:s) AND o.status='active'
            ORDER BY o.name,r.site""",
            t=tenant or "",
            s=site or "",
        ).mappings()
    ]


def _project(held: Site | None, today):
    """The line through the full days of a site and its usual download."""
    full = {d: v for d, v in (held.days if held else {}).items() if v[2] >= FULL}
    # Today is not over.
    points = tuple((d, v[0]) for d, v in sorted(full.items()) if d < today)
    if not points or points[-1][0] < today - 14:
        return None, 0.0, 0
    downs = [v[1] for d, v in full.items() if d < today and v[1] is not None]
    return fit(points), statistics.median(downs) if downs else 0.0, len(points)


def _per_device(sites, measured, today):
    """What one device adds per day, from the measured sites: the middle, and the
    middle half as low and high. None when no site can tell."""
    found = []
    for s in sites:
        line, down, _ = _project(measured.get((s["tenant"], s["site"])), today)
        if line and s["devices"]:
            found.append(max(0.0, line.at(line.last) + down - IDLE) / s["devices"])
    if not found:
        return None
    found.sort()
    if len(found) < 3:
        low, high = found[0] / 2, found[-1] * 2
    else:
        low, _, high = statistics.quantiles(found, n=4, method="inclusive")
    return {
        "expected": round(statistics.median(found)),
        "low": round(low),
        "high": round(high),
        "sites": len(found),
    }


def _estimate(model, devices):
    """30 days of a site nobody measured yet."""
    if not model or not devices:
        return None
    return {
        k: round(MONTH * (IDLE + devices * model[k]))
        for k in ("expected", "low", "high")
    }


def _figures(s, held, model, today):
    line, down, count = _project(held, today)
    row = {
        **{k: s[k] for k in ("tenant", "site", "organization", "devices")},
        "days": count,
        "state": "none",
        "last30": None,
        "next30": None,
        "later": None,
        "later_days": 0,
        "weekly": None,
        "since": None,
        "changed": None,
        "peak_bps": round(held.peak * UPLOAD * 8 / BUCKET) if held else None,
    }
    if line is None:
        row["next30"] = _estimate(model, s["devices"])
        if row["next30"]:
            row["state"] = "estimate"
        return row
    span = line.last - line.since + 1
    ahead = reach(line)
    recent = [v for d, v in held.days.items() if today - MONTH <= d < today]
    row |= {
        "state": "early" if span < LEAST else "measured",
        # Every day counts here, also the ones the connector was away for hours.
        "last30": round(sum(u + (down if d is None else d) for u, d, _ in recent)),
        "last30_days": len(recent),
        "next30": total(line, today, MONTH, down),
        "weekly": round(7 * line.slope),
        "since": line.since * DAY,
        "changed": line.since * DAY if line.changed else None,
    }
    if span >= LEAST:
        # A month that ends as far ahead as the days allow, at most a year.
        months = ahead // MONTH
        row["later"] = total(line, today + (months - 1) * MONTH, MONTH, down)
        row["later_days"] = months * MONTH
    return row


def _today():
    return now() // DAY


def overview(user, everyone=False):
    """The projection of every site of the organization, or of all organizations."""
    today = _today()
    with db.engine.connect() as c:
        # What a device causes is learned from every site here. Only counts leave it.
        sites = _sites(c, "")
        measured = _measured(c, "", "", today)
    model = _per_device(sites, measured, today)
    rows = [
        _figures(s, measured.get((s["tenant"], s["site"])), model, today)
        for s in sites
        if everyone or s["tenant"] == user["tenant"]
    ]
    rows.sort(key=lambda r: -(r["next30"] or {}).get("expected", -1))
    return {
        "stamp": now(),
        "least": LEAST,
        "idle": round(IDLE),
        "per_device": model,
        "sites": rows,
    }


def detail(user, site, organization=""):
    """One site: its days, the coming days and months, and what the traffic is."""
    today = _today()
    tenant = organization or user["tenant"]
    with db.engine.connect() as c:
        everywhere = _sites(c, "")
        own = [s for s in everywhere if (s["tenant"], s["site"]) == (tenant, site)]
        if not own:
            raise HTTPException(404, "Site unavailable")
        measured = _measured(c, "", "", today)
    held = measured.get((tenant, site))
    model = _per_device(everywhere, measured, today)
    row = _figures(own[0], held, model, today)
    line, down, _ = _project(held, today)
    points, ahead = [], []
    for day, (up, received, spans) in sorted((held.days if held else {}).items()):
        if day < today:
            points.append(
                {
                    "at": day * DAY,
                    "up": round(up),
                    "down": None if received is None else round(received),
                    "full": spans >= FULL,
                }
            )
    if line:
        early = line.last - line.since + 1 < LEAST
        for day in range(today, today + reach(line)):
            expected = max(0.0, line.at(day) + line.weekday[day % 7])
            error = math.hypot(line.error(day), line.noise)
            if early:
                error = max(error, 0.25 * expected)
            ahead.append(
                {
                    "at": day * DAY,
                    "expected": round(expected + down),
                    "low": round(max(0.0, expected - error) + down),
                    "high": round(expected + error + down),
                }
            )
    types = dict(held.types) if held else {}
    everything = types.pop("all", 0)
    typed = sum(types.values())
    return {
        "stamp": now(),
        "least": LEAST,
        "idle": round(IDLE),
        "per_device": model,
        "site": row,
        "download": round(down) if down else None,
        "software": round(held.software) if held else 0,
        "points": points,
        "ahead": ahead,
        "months": _months(line, down, today),
        # Before this release only the total was counted.
        "types": types | {"checkins": max(0, everything - typed)} if typed else {},
    }


def _months(line, down, today):
    """Whole calendar months that the projection reaches, in UTC."""
    if line is None:
        return []
    found, end = [], today + reach(line)
    moment = datetime.fromtimestamp(today * DAY, UTC)
    year, month = moment.year, moment.month
    while True:
        year, month = (year + 1, 1) if month == 12 else (year, month + 1)
        after = (year + 1, 1) if month == 12 else (year, month + 1)
        first = int(datetime(year, month, 1, tzinfo=UTC).timestamp()) // DAY
        stop = int(datetime(*after, 1, tzinfo=UTC).timestamp()) // DAY
        if stop > end:
            return found
        found.append({"at": first * DAY, **total(line, first, stop - first, down)})
