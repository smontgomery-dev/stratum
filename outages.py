"""Outages that may affect a site, matched to its place on the site map.

Reports from public sources, all fetched whole and compared with the sites here, so
no site name or position leaves the server:

- Power: ODIN, the outage reports US utilities share with Oak Ridge National
  Laboratory, by county. Not every utility takes part, so the page also names the
  utilities that serve the site's county (utilities.json.gz) and whether each reports.
- Weather: active alerts of the US National Weather Service that can take out power
  or lines, by area or county.
- Internet: IODA (Georgia Tech) watches networks and states for loss of
  connectivity. It is asked by network number and state code only.

Next to them stands what Stratum sees itself: the site's own internet outages, a UPS
on battery, and other sites of the organization that are down nearby or behind the
same provider.

The worker refreshes every few minutes while an organization has a site on the map.
``STRATUM_OUTAGE_FEEDS=0`` turns every outside request off.
"""

from __future__ import annotations

import asyncio
import datetime
import gzip
import json
import logging
import math
import os
from functools import lru_cache
from pathlib import Path

import httpx

import db
import isp
import places
import threat_intel
from db import now, run

LOG = logging.getLogger(__name__)
FILE = Path(__file__).with_name("counties.json.gz")
UTILITIES = Path(__file__).with_name("utilities.json.gz")
ODIN_API = "https://odin.ornl.gov/odi"
# A copy of the same reports, for when ODIN itself does not answer.
ODIN_URL = "https://ornl.opendatasoft.com/api/explore/v2.1/catalog/datasets/odin-real-time-outages-county/exports/json"
NWS_URL = "https://api.weather.gov/alerts/active"
IODA_URL = "https://api.ioda.inetintel.cc.gatech.edu/v2"
IODA_PAGE = "https://ioda.inetintel.cc.gatech.edu"
EVERY = {"power": 600, "weather": 300, "internet": 600}
RETRY = 900  # after a source failed
STALE = 3600  # older reports are shown as out of date
NEAR_KM = 40  # counties this close to the site count as its area
SITES_KM = 80
IODA_HOURS = 24
POWER_OLD = 6 * 3600  # ODIN publishes every few minutes, but has stalled for weeks
# Longer events are cut here: a network that changed for good, not an outage.
IODA_LONGEST = 14 * 86400
IODA_LAG = 1800  # IODA's newest figures trail by up to half an hour
MAX_BYTES = 64 * 1024 * 1024
# Weather that takes out power, lines or the way to a site. Matched as whole words.
WEATHER = (
    "Tornado",
    "Thunderstorm",
    "Hurricane",
    "Tropical Storm",
    "Typhoon",
    "Wind",
    "Ice Storm",
    "Winter Storm",
    "Blizzard",
    "Snow Squall",
    "Freezing Rain",
    "Flood",
    "Storm Surge",
    "Dust Storm",
    "Fire",
    "Red Flag",
    "Extreme Heat",
    "Excessive Heat",
    "Extreme Cold",
    "Tsunami",
    "Earthquake",
    "Avalanche",
    "Evacuation",
    "Telephone Outage",
)
RANK = {"Extreme": 0, "Severe": 1, "Moderate": 2, "Minor": 3}
SIGNALS = {
    "bgp": "routes withdrawn",
    "ping-slash24": "addresses stopped answering",
    "merit-nt": "traffic dropped",
    "gtr": "Google traffic dropped",
    "gtr-norm": "Google traffic dropped",
}


def enabled():
    return os.getenv("STRATUM_OUTAGE_FEEDS", "1") != "0"


# ------------------------------------------------------------------ counties


@lru_cache(maxsize=1)
def _map():
    data = json.loads(gzip.decompress(FILE.read_bytes()))
    (sx, sy), (tx, ty) = data["scale"], data["translate"]
    arcs = []
    for arc in data["arcs"]:
        x = y = 0
        line = []
        for dx, dy in arc:
            x, y = x + dx, y + dy
            line.append((x * sx + tx, y * sy + ty))
        arcs.append(line)
    counties = []
    for fips, name, shapes in data["counties"]:
        rings = []
        for shape in shapes:
            for ring in shape:
                points = []
                for n in ring:
                    # A line shared with the neighbour is stored once: ~n runs backwards.
                    line = arcs[n] if n >= 0 else arcs[~n][::-1]
                    points += line[1:] if points else line
                rings.append(points)
        xs = [x for ring in rings for x, _ in ring]
        ys = [y for ring in rings for _, y in ring]
        counties.append((fips, name, (min(xs), min(ys), max(xs), max(ys)), rings))
    return data["states"], counties


def inside(lon, lat, rings):
    """Even-odd rule over every ring, so holes work too."""
    found = False
    for ring in rings:
        x1, y1 = ring[-1][:2]
        for x2, y2, *_ in ring:
            if (y1 > lat) != (y2 > lat) and lon < (x2 - x1) * (lat - y1) / (
                y2 - y1
            ) + x1:
                found = not found
            x1, y1 = x2, y2
    return found


def _to_ring(lon, lat, rings):
    """Kilometres from a point to the nearest edge."""
    kx, ky = 111.32 * math.cos(math.radians(lat)), 110.57
    nearest = math.inf
    for ring in rings:
        ax, ay = (ring[-1][0] - lon) * kx, (ring[-1][1] - lat) * ky
        for x, y in ring:
            bx, by = (x - lon) * kx, (y - lat) * ky
            dx, dy = bx - ax, by - ay
            length = dx * dx + dy * dy
            at = max(0, min(1, -(ax * dx + ay * dy) / length)) if length else 0
            nearest = min(nearest, math.hypot(ax + at * dx, ay + at * dy))
            ax, ay = bx, by
    return nearest


@lru_cache(maxsize=4096)
def area(lat, lon):
    """The county a point lies in and those around it, nearest first. None outside the US."""
    states, counties = _map()
    dy = NEAR_KM / 110.57
    dx = NEAR_KM / (111.32 * max(0.1, math.cos(math.radians(lat))))
    found = []
    for fips, name, (west, south, east, north), rings in counties:
        if not (west - dx <= lon <= east + dx and south - dy <= lat <= north + dy):
            continue
        home = west <= lon <= east and south <= lat <= north and inside(lon, lat, rings)
        away = 0 if home else _to_ring(lon, lat, rings)
        if away <= NEAR_KM:
            found.append((away, fips, name))
    found.sort()
    # A pin just off the shore still belongs to the coast; one farther out does not.
    if not found or found[0][0] > 15:
        return None
    return {
        "fips": found[0][1],
        "county": found[0][2],
        "state": states.get(found[0][1][:2], ""),
        "near": [
            {"fips": f, "county": n, "state": states.get(f[:2], ""), "km": round(km)}
            for km, f, n in found
        ],
    }


def distance(a, b):
    """Kilometres between two positions."""
    la, lb = math.radians(a["latitude"]), math.radians(b["latitude"])
    dl = math.radians(b["longitude"] - a["longitude"])
    h = (
        math.sin((lb - la) / 2) ** 2
        + math.cos(la) * math.cos(lb) * math.sin(dl / 2) ** 2
    )
    return 6371 * 2 * math.asin(min(1, math.sqrt(h)))


# ------------------------------------------------------------------ sources


def _read(client, url, **options):
    with client.stream("GET", url, headers=isp.AGENT, **options) as answer:
        answer.raise_for_status()
        body = bytearray()
        for part in answer.iter_bytes():
            body += part
            if len(body) > MAX_BYTES:
                raise ValueError("The answer is larger than expected")
    return json.loads(body)


def _stamp(value):
    """Seconds since 1970 for an ISO time, or None. Times without a zone are UTC."""
    try:
        found = datetime.datetime.fromisoformat(str(value))
    except ValueError:
        return None
    if found.tzinfo is None:
        found = found.replace(tzinfo=datetime.UTC)
    return int(found.timestamp())


@lru_cache(maxsize=1)
def _names():
    """{(state code or name, county name): fips}, all folded."""
    states, counties = _map()
    regions = places._tables()[2]
    short = {
        places.fold(name): code.split(".")[1].lower()
        for code, name in regions.items()
        if code.startswith("US.")
    }
    out = {}
    for fips, name, _, _ in counties:
        state = places.fold(states.get(fips[:2], ""))
        for key in (state, short.get(state, state)):
            out[(key, places.fold(name))] = fips
    return out


SUFFIX = (
    " county",
    " parish",
    " borough",
    " census area",
    " municipality",
    " municipio",
)


@lru_cache(maxsize=1)
def _utilities():
    return json.loads(gzip.decompress(UTILITIES.read_bytes()))


def power(client):
    """Customers without power by county, from ODIN or from the copy of its reports."""
    try:
        found = power_direct(client)
        if now() - found["asof"] <= POWER_OLD:
            return found
    except (httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError) as exc:
        LOG.info("ODIN itself is unavailable: %s", type(exc).__name__)
        found = None
    try:
        copy = power_copy(client)
    except (httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError):
        if found:
            return found
        raise
    return max((r for r in (found, copy) if r), key=lambda r: r["asof"])


def power_direct(client):
    """{counties: {fips: customers, utilities}, utilities: {id: last report, outages}}."""
    base = os.getenv("STRATUM_ODIN_API_URL", ODIN_API).rstrip("/")
    utilities = {}
    for row in _read(client, f"{base}/status"):
        received = _stamp(row.get("receivedDate"))
        if received and row.get("eiaId"):
            utilities[str(row["eiaId"])] = {
                "received": received,
                "outages": int(row.get("totalOutages") or 0),
                "placed": False,
            }
    if not utilities:
        raise ValueError("ODIN lists no utilities")
    asof = max(u["received"] for u in utilities.values())
    rows = _read(client, base, params={"view": "county"})["outage"]
    known = {c[0] for c in _map()[1]}
    counties: dict = {}
    placed = 0
    for row in rows:
        fips = str(row.get("communityDescriptor") or "")
        if fips not in known:
            continue
        placed += 1
        pairs = [n for n in row.get("names") or [] if isinstance(n, dict)]
        ids = [str(n.get("name")) for n in pairs if n.get("nameType") == "UtilityId"]
        for i in ids:
            if i in utilities:
                utilities[i]["placed"] = True
        # The last figures of a utility that fell silent say nothing about today.
        if ids and all(
            i in utilities and asof - utilities[i]["received"] > POWER_OLD for i in ids
        ):
            continue
        customers = int(float(row.get("metersAffected") or 0))
        if customers <= 0:
            continue
        entry = counties.setdefault(
            fips, {"customers": 0, "incidents": None, "since": None, "utilities": []}
        )
        entry["customers"] += customers
        # ODIN writes "CONSUMERS ENERGY CO": use the name shown for the county.
        book = _utilities()["utilities"]
        called = [
            str(n.get("name")) for n in pairs if n.get("nameType") == "UtilityName"
        ]
        names = [
            book[i][0] if i in book else name[:120]
            for name, i in zip(called, ids, strict=False)
        ]
        entry["utilities"] = sorted({*entry["utilities"], *names})
    if rows and not placed:
        raise ValueError("ODIN's county report has an unknown layout")
    return {"counties": counties, "asof": asof, "utilities": utilities}


def power_copy(client):
    """{counties: {fips: customers without power, incidents, the oldest start}}."""
    url = os.getenv("STRATUM_ODIN_URL", ODIN_URL)
    # The download works even when nothing new was published: ask how old it is.
    about = _read(client, url.split("/exports/")[0])
    asof = _stamp(about["metas"]["default"]["data_processed"])
    if not asof:
        raise ValueError("The power outage report does not say how old it is")
    if now() - asof > POWER_OLD:
        return {"counties": {}, "asof": asof}
    rows = _read(client, url)
    if not isinstance(rows, list):
        raise TypeError("Unexpected power outage report")
    known, names = {c[0] for c in _map()[1]}, _names()
    homes = {state: fips[:2] for (state, _), fips in names.items()}
    out: dict = {}
    seen = set()
    placed = 0
    for row in rows:
        if not isinstance(row, dict):
            continue
        state = places.fold(str(row.get("state") or ""))
        county = places.fold(str(row.get("county") or ""))
        for end in SUFFIX:
            county = county.removesuffix(end)
        fips = names.get((state, county))
        if not fips:
            # The descriptor is a county code or a ZIP code: only a code that exists
            # in the row's own state is taken for a county.
            code = str(row.get("communitydescriptor") or "").split(".")[0].zfill(5)
            fips = code if code in known and code[:2] == homes.get(state) else None
        if not fips:
            continue
        placed += 1
        status = str(row.get("statuskind") or "").lower()
        if any(w in status for w in ("restor", "clos", "complet", "resolv", "cancel")):
            continue
        try:
            customers = int(float(row.get("metersaffected") or 0))
        except (TypeError, ValueError):
            continue
        key = (
            row.get("utility_id"),
            row.get("incident") or row.get("incident_id"),
            fips,
        )
        if customers <= 0 or (key[1] and key in seen):
            continue
        seen.add(key)
        entry = out.setdefault(fips, {"customers": 0, "incidents": 0, "since": None})
        entry["customers"] += customers
        entry["incidents"] += 1
        began = _stamp(row.get("reportedstarttime"))
        # Some utilities swap day and month, which gives starts months ago.
        if (
            began
            and 0 <= asof - began <= 14 * 86400
            and (entry["since"] is None or began < entry["since"])
        ):
            entry["since"] = began
    if rows and not placed:
        # The columns changed. Saying "no outages" would be wrong.
        raise ValueError("The power outage report has an unknown layout")
    return {"counties": out, "asof": asof}


def weather(client):
    """Active alerts that can take out power or lines, with their area."""
    data = _read(
        client, os.getenv("STRATUM_NWS_URL", NWS_URL), params={"status": "actual"}
    )
    out = []
    for item in data["features"]:
        p = item.get("properties") or {}
        event = str(p.get("event") or "")
        if p.get("messageType") == "Cancel" or not any(w in event for w in WEATHER):
            continue
        codes = (p.get("geocode") or {}).get("SAME") or []
        out.append(
            {
                "id": str(p.get("id") or item.get("id") or "")[:200],
                "event": event[:80],
                "severity": p.get("severity")
                if p.get("severity") in RANK
                else "Unknown",
                "headline": str(p.get("headline") or "")[:300],
                "advice": str(p.get("instruction") or "")[:600],
                "start": _stamp(p.get("onset") or p.get("effective")),
                "end": _stamp(p.get("ends") or p.get("expires")),
                # SAME codes are the county code behind a digit for a part of it.
                "counties": sorted({str(s)[-5:] for s in codes if len(str(s)) == 6}),
                "shape": _shape(item.get("geometry")),
            }
        )
    return {"alerts": out}


def _shape(geometry):
    if not isinstance(geometry, dict):
        return None
    shapes = geometry.get("coordinates") or []
    if geometry.get("type") == "Polygon":
        shapes = [shapes]
    elif geometry.get("type") != "MultiPolygon":
        return None
    return [
        [[round(x, 3), round(y, 3)] for x, y, *_ in ring] for s in shapes for ring in s
    ]


def internet(client, asns, regions, t):
    """IODA's outages of the last day for these networks and states."""
    base = os.getenv("STRATUM_IODA_URL", IODA_URL).rstrip("/")
    out = {
        "asn": {},
        "region": {},
        "asked": {"asn": sorted(asns), "region": sorted(regions)},
    }
    for kind, codes in (("asn", asns), ("region", regions)):
        codes = sorted(map(str, codes))
        for i in range(0, len(codes), 50):
            answer = _read(
                client,
                f"{base}/outages/events",
                params={
                    "entityType": kind,
                    "entityCode": ",".join(codes[i : i + 50]),
                    "from": t - IODA_HOURS * 3600,
                    "until": t,
                    "format": "ioda",
                },
            )
            if answer.get("error"):
                raise ValueError("IODA refused the question")
            for row in answer["data"]:
                code = str(row["entity"]["code"])
                began, ended = int(row["from"]), int(row["until"])
                if ended - began >= IODA_LONGEST:
                    continue
                out[kind].setdefault(code, []).append(
                    {
                        "name": str(row["entity"].get("name") or "")[:120],
                        "start": began,
                        "end": ended,
                        "ongoing": ended >= t - IODA_LAG,
                        "signal": SIGNALS.get(
                            row.get("datasource"), "connectivity dropped"
                        ),
                        "score": round(float(row.get("score") or 0)),
                    }
                )
    return out


def region_codes(client, countries):
    """IODA's own numbers for the states of these countries: {US: {texas: 4430}}."""
    base = os.getenv("STRATUM_IODA_URL", IODA_URL).rstrip("/")
    out = {}
    for country in sorted(countries):
        answer = _read(
            client,
            f"{base}/entities/query",
            params={"entityType": "region", "relatedTo": f"country/{country}"},
        )
        out[country] = {places.fold(r["name"]): str(r["code"]) for r in answer["data"]}
    return out


# ------------------------------------------------------------------ the worker


def positioned(c, tenant=None, scope=""):
    """Sites with a place on the map: [(tenant, site, position)]."""
    rows = run(
        c,
        """SELECT tenant,name,location,latitude,longitude FROM sites
        WHERE (:every=1 OR tenant=:t) AND (:scope='' OR name=:scope) ORDER BY tenant,name""",
        every=int(tenant is None),
        t=tenant or "",
        scope=scope or "",
    ).mappings()
    return [(r["tenant"], r["name"], at) for r in rows if (at := places.of_site(r))]


@lru_cache(maxsize=4096)
def state_of(lat, lon):
    """(country, state name) of a point: the US county's, else the nearest town's."""
    here = area(lat, lon)
    if here:
        return ("US", here["state"])
    town = places.nearest(lat, lon)
    return (town["country"], town["region"]) if town else None


def _due(c, name, t):
    stored, fetched = threat_intel._get(c, f"outages:{name}")
    if stored is None:
        return True
    # "tried" is newer than "fetched" only after a failure.
    tried = stored.get("tried", 0)
    if tried > fetched:
        return t - tried >= RETRY
    return t - fetched >= EVERY[name]


def _keep(name, body, t):
    with db.engine.begin() as c:
        threat_intel._put(c, f"outages:{name}", body, t)


def _failed(name, exc, t):
    """Keep the last good report and say that the newest could not be read."""
    LOG.warning("Outage source %s unavailable: %s", name, type(exc).__name__)
    with db.engine.begin() as c:
        stored, fetched = threat_intel._get(c, f"outages:{name}")
        threat_intel._put(c, f"outages:{name}", (stored or {}) | {"tried": t}, fetched)


def refresh(client):
    t = now()
    if not enabled():
        return
    with db.engine.connect() as c:
        spots = [(at["latitude"], at["longitude"]) for _, _, at in positioned(c)]
        wanted = [n for n in EVERY if _due(c, n, t)]
        asns = {
            r.asn
            for r in run(
                c,
                "SELECT DISTINCT asn FROM site_isp WHERE asn IS NOT NULL AND last_seen>:cut",
                cut=t - 86400,
            )
        }
        codes, coded = threat_intel._get(c, "outages:regions")
    if not wanted or not (spots or asns):
        return
    american = any(area(*s) for s in spots)
    areas = {found for s in spots if (found := state_of(*s))}
    for name in wanted:
        try:
            if name == "internet":
                countries = {country for country, _ in areas}
                if t - coded > 7 * 86400 or countries - set(codes or {}):
                    codes = region_codes(client, countries)
                    _keep("regions", codes, t)
                regions = {
                    code
                    for country, state in areas
                    if (code := (codes.get(country) or {}).get(places.fold(state)))
                }
                _keep(name, internet(client, asns, regions, t), t)
            elif american:
                _keep(name, {"power": power, "weather": weather}[name](client), t)
        except (
            httpx.HTTPError,
            ValueError,
            KeyError,
            TypeError,
            IndexError,
            AttributeError,
        ) as exc:
            _failed(name, exc, t)


async def worker():
    import dbfailover

    while True:
        try:
            if dbfailover.mode() != "staging":
                await asyncio.to_thread(_turn)
        except Exception as exc:  # noqa: BLE001 - tried again on the next turn
            LOG.warning("Outage reports were not refreshed: %s", type(exc).__name__)
        await asyncio.sleep(60)


def _turn():
    with httpx.Client(timeout=45, follow_redirects=True) as client:
        try:
            isp.refresh(client)
        except (httpx.HTTPError, OSError, ValueError) as exc:
            LOG.warning("Provider lookup unavailable: %s", type(exc).__name__)
        refresh(client)


# ------------------------------------------------------------------ reading


def _old(body, t):
    """True when the source itself has published nothing new for hours."""
    return bool(body and body.get("asof") and t - body["asof"] > POWER_OLD)


def _source(c, name, t):
    body, fetched = threat_intel._get(c, f"outages:{name}")
    return body or {}, {
        "fetched": fetched or None,
        "asof": body.get("asof") if body else None,
        "stale": not fetched or t - fetched > STALE,
        "old": _old(body, t),
        "failed": bool(body) and body.get("tried", 0) > fetched,
    }


def report(user, site=""):
    """Outages around the chosen site, and in short around every other site."""
    from fastapi import HTTPException

    import wan_quality

    if user["scope"] and site and site != user["scope"]:
        raise HTTPException(403, "Site unavailable")
    t = now()
    tenant, scope = user["tenant"], user["scope"] or ""
    with db.engine.connect() as c:
        rows = (
            run(
                c,
                """SELECT name,location,latitude,longitude FROM sites
                WHERE tenant=:t AND (:scope='' OR name=:scope) ORDER BY name""",
                t=tenant,
                scope=scope,
            )
            .mappings()
            .all()
        )
        feeds = {n: _source(c, n, t) for n in EVERY}
        codes = threat_intel._get(c, "outages:regions")[0] or {}
        providers = isp.current(c, tenant, scope)
        down = {
            r.site: r
            for r in run(
                c,
                """SELECT o.site,o.started,o.ended,o.gateway FROM site_outages o
                WHERE o.tenant=:t AND (:scope='' OR o.site=:scope) AND o.ended>:cut
                ORDER BY o.ended""",
                t=tenant,
                scope=scope,
                cut=t - 86400,
            )
        }
        newest = {
            r.site: r.at + wan_quality.BLOCK
            for r in run(
                c,
                """SELECT site,max(at) AS at FROM site_pings WHERE tenant=:t
                AND (:scope='' OR site=:scope) GROUP BY site""",
                t=tenant,
                scope=scope,
            )
        }
        battery = _on_battery(c, tenant, scope, t)
    if site and not any(r["name"] == site for r in rows):
        raise HTTPException(404, "Site unavailable")
    spots = {r["name"]: places.of_site(r) for r in rows}
    out = []
    for r in rows:
        name, at = r["name"], spots[r["name"]]
        found = _around(at, providers.get(name), feeds, codes, t) if at else _nothing()
        found["seen"] = _seen(name, spots, providers, down, newest, battery, t)
        entry = {
            "site": name,
            "position": at,
            "place": found.pop("place"),
            "provider": _provider(providers.get(name)),
            "counts": {
                k: sum(bool(x.get("ongoing", True)) for x in found[k]) for k in found
            },
        }
        if name == site:
            entry |= found
            entry["utilities"] = _serving(at, feeds["power"][0], t)
        out.append(entry)
    return {
        "stamp": t,
        "enabled": enabled(),
        "sources": {n: feeds[n][1] for n in EVERY},
        "sites": out,
    }


def _serving(at, power, t):
    """The utilities of the site's county, and whether each one's reports arrive."""
    here = area(at["latitude"], at["longitude"]) if at else None
    if not here:
        return []
    book = _utilities()
    # Only ODIN itself tells who reports; its copy lists outages alone.
    told = None if _old(power, t) else power.get("utilities")
    out = []
    for i in book["counties"].get(here["fips"], []):
        name, page, phone = book["utilities"][str(i)]
        state, row = None, (told or {}).get(str(i))
        if told:
            state = "none" if not row else "reports"
            if row and power["asof"] - row["received"] > POWER_OLD:
                state = "silent"
            elif row and row["outages"] and not row["placed"]:
                state = "unplaced"
        out.append(
            {
                "name": name,
                "page": page,
                "phone": phone,
                "state": state,
                "outages": row["outages"] if row else None,
                "received": row["received"] if row else None,
            }
        )
    return out


def _nothing():
    return {"place": None, "power": [], "weather": [], "internet": []}


def _provider(row):
    return (
        {"asn": row["asn"], "name": isp.plain(row["name"])}
        if row and row["asn"]
        else None
    )


def _around(at, provider, feeds, codes, t):
    lat, lon = at["latitude"], at["longitude"]
    here = area(lat, lon)
    found = _nothing()
    where = state_of(lat, lon)
    if here:
        found["place"] = {
            "county": here["county"],
            "state": here["state"],
            "country": "US",
        }
        power = feeds["power"][0]
        counties = {} if _old(power, t) else power.get("counties") or {}
        for near in here["near"]:
            if entry := counties.get(near["fips"]):
                found["power"].append(
                    near | entry | {"home": near["fips"] == here["fips"]}
                )
        for alert in feeds["weather"][0].get("alerts") or []:
            if alert["end"] and alert["end"] < t:
                continue
            if alert["shape"]:
                hit = inside(lon, lat, alert["shape"])
            else:
                hit = here["fips"] in alert["counties"]
            if hit:
                kept = {
                    k: v for k, v in alert.items() if k not in ("shape", "counties")
                }
                found["weather"].append(
                    kept
                    | {
                        "ongoing": not alert["start"] or alert["start"] <= t,
                        # Without a drawn area the alert may be for another part
                        # of the county, such as its mountains or its coast.
                        "part": not alert["shape"],
                    }
                )
        found["weather"] = _merged(found["weather"])
        found["weather"].sort(
            key=lambda a: (RANK.get(a["severity"], 9), a["start"] or 0)
        )
    elif where:
        found["place"] = {"county": None, "state": where[1], "country": where[0]}
    reports = feeds["internet"][0]
    wanted = []
    if provider and provider["asn"]:
        wanted.append(("asn", str(provider["asn"]), "provider"))
    if where and (code := (codes.get(where[0]) or {}).get(places.fold(where[1]))):
        wanted.append(("region", code, "state"))
    for kind, code, scope in wanted:
        for row in (reports.get(kind) or {}).get(code, []):
            found["internet"].append(
                row | {"scope": scope, "link": f"{IODA_PAGE}/{kind}/{code}"}
            )
    found["internet"].sort(key=lambda o: (not o["ongoing"], -o["start"]))
    return found


def _merged(alerts):
    """One row per kind of alert: offices issue the same one for many small areas."""
    out: dict = {}
    for a in alerts:
        key = (a["event"], a["ongoing"])
        kept = out.get(key)
        # One drawn around the site says more than one for some part of the county.
        if kept is None or (not a["part"], a["end"] or 0) > (
            not kept["part"],
            kept["end"] or 0,
        ):
            out[key] = a
    # What is announced for later says nothing new while the same alert is active.
    return [a for (e, on), a in out.items() if on or (e, True) not in out]


def _on_battery(c, tenant, scope, t):
    """{site: names of UPS units running on battery at their last poll}."""
    out: dict = {}
    for r in run(
        c,
        """SELECT name,site,latest FROM devices WHERE tenant=:t AND platform='ups'
        AND offline_at IS NULL AND (:scope='' OR site=:scope)""",
        t=tenant,
        scope=scope,
    ):
        latest = json.loads(r.latest or "{}")
        fresh = t - (latest.get("stamp") or 0) < 1800
        if fresh and (latest.get("ups") or {}).get("source") == "battery":
            out.setdefault(r.site, []).append(r.name)
    return out


def _seen(name, spots, providers, down, newest, battery, t):
    """What Stratum itself noticed at this site and at sites that may share its cause."""
    out = [
        {"kind": "battery", "device": d, "ongoing": True} for d in battery.get(name, [])
    ]

    def current(site):
        row = down.get(site)
        return bool(row and row.ended >= newest.get(site, 0) and t - row.ended < 300)

    if row := down.get(name):
        out.append(
            {
                "kind": "internet",
                "start": row.started,
                "end": row.ended,
                "gateway": row.gateway,
                "ongoing": current(name),
            }
        )
    mine, at = providers.get(name), spots.get(name)
    for other, row in down.items():
        if other == name:
            continue
        theirs, there = providers.get(other), spots.get(other)
        shared = bool(mine and theirs and mine["asn"] and mine["asn"] == theirs["asn"])
        km = round(distance(at, there)) if at and there else None
        if shared or (km is not None and km <= SITES_KM):
            out.append(
                {
                    "kind": "site",
                    "site": other,
                    "km": km,
                    "same_provider": shared,
                    "start": row.started,
                    "end": row.ended,
                    "ongoing": current(other),
                }
            )
    return sorted(out, key=lambda x: not x["ongoing"])
