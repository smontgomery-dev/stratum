"""Where a site is on the map, from the location an administrator typed.

Everything is looked up in places.tsv.gz, a list of towns shipped with Stratum
(GeoNames, CC BY 4.0; see map_data.py). No location is sent to a map service. A
place is used only when the text settles it: "Springfield, IL" does,
"Springfield" alone and "Main data center" do not, and those sites wait for an
administrator to place them by hand.
"""

from __future__ import annotations

import gzip
import math
import re
import unicodedata
from functools import lru_cache
from pathlib import Path

from fastapi import HTTPException
from pydantic import BaseModel, Field, model_validator

FILE = Path(__file__).with_name("places.tsv.gz")
SHORT = {"st": "saint", "ste": "sainte", "ft": "fort", "mt": "mount"}
COUNTRIES = {
    "usa": "US",
    "us": "US",
    "united states of america": "US",
    "america": "US",
    "uk": "GB",
    "great britain": "GB",
    "england": "GB",
    "scotland": "GB",
    "wales": "GB",
    "northern ireland": "GB",
    "uae": "AE",
    "holland": "NL",
    "czech republic": "CZ",
    "turkey": "TR",
}
CAPITAL = {"d c": ("US", "DC"), "district of columbia": ("US", "DC")}
# GeoNames numbers Canadian provinces; people write the postal code.
PROVINCES = {
    "ab": "01",
    "bc": "02",
    "mb": "03",
    "nb": "04",
    "nl": "05",
    "ns": "07",
    "on": "08",
    "pe": "09",
    "qc": "10",
    "sk": "11",
    "yt": "12",
    "nt": "13",
    "nu": "14",
}
# Words that describe a site, not a place.
GENERIC = set(
    re.findall(
        r"\w+",
        "office offices hq dr headquarters campus dc datacenter datacentre data center"
        " centre branch plant warehouse store site main building bldg lab network"
        " downtown north south east west central the",
    )
)
# A name without a state or country counts only when it is a large city and
# clearly the largest of that name.
LARGE, CLEARLY = 100_000, 8
COORDINATES = re.compile(r"\s*(-?\d{1,2}(?:\.\d+)?)\s*[,; ]\s*(-?\d{1,3}(?:\.\d+)?)\s*")
POSTCODE = re.compile(r"\b\d{5}(?:-\d{4})?\b\s*$")


def fold(text):
    """Lower case without accents or punctuation, with St., Ft. and Mt. spelled out."""
    text = unicodedata.normalize("NFKD", text.replace("'", "").replace("’", ""))
    text = "".join(ch for ch in text if not unicodedata.combining(ch)).lower()
    words = re.sub(r"[^\w]+", " ", text).split()
    return " ".join(SHORT.get(w, w) for w in words)


@lru_cache(maxsize=1)
def _tables():
    text = gzip.decompress(FILE.read_bytes()).decode()
    head, towns = text.split("\nP\t", 1)
    countries, regions = {}, {}
    for line in head.splitlines():
        if line:
            kind, code, name = line.split("\t")
            (countries if kind == "C" else regions)[code] = name
    # Every way to write a country or state, to the codes it can mean.
    known = {}
    for code, name in countries.items():
        known.setdefault(fold(name), set()).add((code, None))
    for name, code in COUNTRIES.items():
        known.setdefault(name, set()).add((code, None))
    for code, name in regions.items():
        country, region = code.split(".", 1)
        known.setdefault(fold(name), set()).add((country, region))
        if country == "US":
            known.setdefault(region.lower(), set()).add((country, region))
    for name, area in CAPITAL.items():
        known.setdefault(name, set()).add(area)
    for short, region in PROVINCES.items():
        known.setdefault(short, set()).add(("CA", region))
    return "\nP\t" + towns, countries, regions, known


def _rows(needle, limit):
    text = _tables()[0]
    at = text.find(needle)
    while at >= 0 and limit:
        end = text.index("\n", at + 1)
        _, _, name, region, country, lat, lon, people = text[at + 1 : end].split("\t")
        yield {
            "name": name,
            "region": region,
            "country": country,
            "latitude": float(lat),
            "longitude": float(lon),
            "people": int(people),
        }
        limit -= 1
        at = text.find(needle, end)


def _label(row):
    _, countries, regions, _ = _tables()
    region = regions.get(f"{row['country']}.{row['region']}")
    country = countries.get(row["country"], row["country"])
    parts = [row["name"]]
    if region and region != row["name"]:
        parts.append(region)
    if country != row["name"]:
        parts.append(country)
    return ", ".join(parts)


def _town(name, areas):
    """Towns with exactly this name inside the areas, or a clear winner without any."""
    if not name:
        return None
    rows = sorted(_rows(f"\nP\t{name}\t", 400), key=lambda r: -r["people"])
    if areas:
        for area in areas:  # Every state and country named has to fit.
            rows = [
                r
                for r in rows
                if (r["country"], None) in area or (r["country"], r["region"]) in area
            ]
        return rows[0] if rows else None
    if not rows or rows[0]["people"] < LARGE:
        return None
    if len(rows) > 1 and rows[1]["people"] * CLEARLY > rows[0]["people"]:
        return None
    return rows[0]


def coordinates(text):
    match = COORDINATES.fullmatch(text or "")
    if not match:
        return None
    lat, lon = map(float, match.groups())
    return (lat, lon) if abs(lat) <= 90 and abs(lon) <= 180 else None


def _readings(part):
    """The words of one part that could name a town, most specific first."""
    words = fold(part).split()
    yield " ".join(words)
    while words and (words[-1] in GENERIC or words[-1].isdigit()):
        words.pop()
    yield " ".join(words)
    while words and words[0] in GENERIC:
        words.pop(0)
    yield " ".join(words)


@lru_cache(maxsize=4096)
def resolve(text):
    """{latitude, longitude, label} for a typed location, or None when unsure."""
    text = (text or "").strip()
    exact = coordinates(text)
    if exact:
        return {
            "latitude": exact[0],
            "longitude": exact[1],
            "label": f"{exact[0]:g}, {exact[1]:g}",
        }
    known = _tables()[3]
    parts = []
    for part in re.split(r"[,;|/\n·()]+| - ", text):
        part = POSTCODE.sub("", part).strip()
        if part:
            parts.append(part)
    # "Chicago, IL": later parts that are a state or country narrow the search. Most
    # of them first, then fewer: Washington is a state in one address, a city in another.
    ends = 0
    while ends < len(parts) - 1 and fold(parts[-1 - ends]) in known:
        ends += 1
    found = None
    for count in range(ends, -1, -1):
        cut = len(parts) - count
        found = _search(parts[:cut], [known[fold(p)] for p in parts[cut:]])
        if found or (count == 1 and ends):
            break
    if not found and parts and not ends:
        # "Chicago IL" and "Austin Texas", without a comma. Two letters count only
        # in capitals, so "in" and "or" stay words.
        words = parts[-1].split()
        for size in (1, 2):
            tail = " ".join(words[-size:])
            if len(words) <= size or fold(tail) not in known:
                continue
            if len(fold(tail)) == 2 and not tail.isupper():
                continue
            found = _search([*parts[:-1], " ".join(words[:-size])], [known[fold(tail)]])
            if found:
                break
    return found


def _search(parts, areas):
    for part in reversed(parts):
        for reading in _readings(part):
            row = _town(reading, areas)
            if row:
                return _answer(row)
        if areas:
            # "200 Main St Springfield" with a state: the town ends the street line.
            words = fold(part).split()
            for start in range(max(1, len(words) - 4), len(words)):
                row = _town(" ".join(words[start:]), areas)
                if row:
                    return _answer(row)
    return None


def _answer(row):
    return {
        "latitude": row["latitude"],
        "longitude": row["longitude"],
        "label": _label(row),
    }


def suggest(text, limit=8):
    """Towns whose name starts with what was typed, largest first."""
    text = (text or "").strip()[:160]
    found = resolve(text)
    out = [found] if found else []
    if found and coordinates(text):
        return out
    name, _, rest = text.partition(",")
    name, rest = fold(name), fold(rest)
    if len(name) >= 2:
        _, countries, regions, known = _tables()
        rows = sorted(_rows(f"\nP\t{name}", 5000), key=lambda r: -r["people"])
        for row in rows:
            if rest:
                region = regions.get(f"{row['country']}.{row['region']}", "")
                spoken = (region, row["region"], countries.get(row["country"], ""))
                area = known.get(rest, ())
                if not any(fold(w).startswith(rest) for w in spoken) and not (
                    (row["country"], None) in area
                    or (row["country"], row["region"]) in area
                ):
                    continue
            answer = _answer(row)
            if answer not in out:
                out.append(answer)
            if len(out) >= limit:
                break
    return out


def nearest(lat, lon, reach=3):
    """The closest listed town within `reach` degrees, with its state's name."""
    text, _, regions, _ = _tables()
    best, shrink = None, max(0.1, math.cos(math.radians(lat))) ** 2
    for line in text.split("\nP\t")[1:]:
        _, name, region, country, y, x, _ = line.split("\t")
        off = abs(float(x) - lon)
        off = min(off, 360 - off)
        far = (float(y) - lat) ** 2 + off * off * shrink
        if best is None or far < best[0]:
            best = (far, name, region, country)
    if best is None or best[0] > reach * reach:
        return None
    _, name, region, country = best
    return {
        "name": name,
        "country": country,
        "region": regions.get(f"{country}.{region}", ""),
    }


class Position(BaseModel):
    """A pin placed by hand. Both null returns to the site's location text."""

    latitude: float | None = Field(default=None, ge=-90, le=90, allow_inf_nan=False)
    longitude: float | None = Field(default=None, ge=-180, le=180, allow_inf_nan=False)

    @model_validator(mode="after")
    def together(self):
        if (self.latitude is None) != (self.longitude is None):
            raise ValueError("Give both a latitude and a longitude")
        return self


def of_site(site):
    """What the console draws for a site row: a pin, a match on its text, or null."""
    if site["latitude"] is not None and site["longitude"] is not None:
        return {
            "latitude": site["latitude"],
            "longitude": site["longitude"],
            "label": "",
            "source": "pin",
        }
    for source in ("location", "name"):
        found = resolve(site[source])
        if found:
            return found | {"source": source}
    return None


def place(c, user, site, data):
    from db import run
    from tenancy import audit, require_admin

    require_admin(user, organization=True)
    if not run(
        c,
        "UPDATE sites SET latitude=:lat,longitude=:lon WHERE tenant=:t AND name=:s",
        lat=data.latitude,
        lon=data.longitude,
        t=user["tenant"],
        s=site,
    ).rowcount:
        raise HTTPException(404, "Site unavailable")
    action = "clear site map pin" if data.latitude is None else "place site on map"
    audit(c, user, action, site, site)
    return {"site": site, "latitude": data.latitude, "longitude": data.longitude}
