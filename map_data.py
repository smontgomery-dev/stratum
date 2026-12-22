"""Generate the built-in data behind the site map: map_data.js and places.tsv.gz.

map_data.js is the drawing: land, lakes, borders and place labels from Natural
Earth 1:50m and 1:10m (public domain). places.tsv.gz is what places.py searches:
towns from GeoNames (CC BY 4.0, https://www.geonames.org), with state names.
Both ship with Stratum, so no site location is ever sent to a map service.

    python map_data.py <folder>

The folder holds, from https://github.com/nvkelso/natural-earth-vector/tree/v5.1.2/geojson:
ne_50m_land, ne_50m_lakes, ne_50m_admin_0_boundary_lines_land, ne_50m_admin_0_countries,
ne_50m_admin_1_states_provinces, ne_50m_admin_1_states_provinces_lines and
ne_10m_populated_places_simple (.geojson); and from https://download.geonames.org/export/dump/:
cities1000.txt, admin1CodesASCII.txt, plus countries.txt (code, tab, name).
"""

from __future__ import annotations

import gzip
import json
import sys
from pathlib import Path

from places import fold

HERE = Path(__file__).parent
SCALE = 100  # hundredths of a degree, about 1 km
# Towns kept: everywhere from 5,000 people, and from 1,000 in North America.
SMALLEST, SMALLEST_NEAR, NEAR = 5000, 1000, {"US", "CA"}
LABELLED = 10000
# What people write, where GeoNames uses a longer name.
ALSO = {
    "new york city": ("new york", "nyc"),
    "washington d c": ("washington",),
}


def features(folder, name):
    return json.loads((folder / f"{name}.geojson").read_text("utf-8"))["features"]


def lines(geometry):
    kind, shape = geometry["type"], geometry["coordinates"]
    if kind in ("Polygon", "MultiLineString"):
        return shape
    if kind == "MultiPolygon":
        return [ring for polygon in shape for ring in polygon]
    return [shape]


def pack(rows, smallest=0):
    """Each line as a start point followed by steps, all in whole hundredths."""
    out = []
    for row in rows:
        for line in lines(row["geometry"]):
            points = []
            for x, y, *_ in line:
                point = (round(x * SCALE), round(y * SCALE))
                if not points or points[-1] != point:
                    points.append(point)
            if len(points) < 2:
                continue
            xs, ys = zip(*points, strict=True)
            if max(max(xs) - min(xs), max(ys) - min(ys)) < smallest:
                continue
            flat, last = [], (0, 0)
            for x, y in points:
                flat += [x - last[0], y - last[1]]
                last = (x, y)
            out.append(flat)
    return out


def drawing(folder):
    borders = features(folder, "ne_50m_admin_0_boundary_lines_land")

    def settled(row):
        return "isput" not in row["properties"]["FEATURECLA"]

    towns = []
    for row in features(folder, "ne_10m_populated_places_simple"):
        p = row["properties"]
        towns.append(
            [
                p["name"],
                round(p["longitude"] * SCALE),
                round(p["latitude"] * SCALE),
                round(p["min_zoom"] * 10),
            ]
        )
    # Natural Earth stops at larger cities. Zoomed in on one metro area, North
    # American towns from GeoNames keep the map readable.
    known = {(name, x // 30, y // 30) for name, x, y, _ in towns}
    for row in read(folder, "cities1000.txt"):
        if row[8] not in NEAR or int(row[14] or 0) < LABELLED or row[7] == "PPLX":
            continue
        x, y = round(float(row[5]) * SCALE), round(float(row[4]) * SCALE)
        around = {
            (row[1], x // 30 + i, y // 30 + j) for i in (-1, 0, 1) for j in (-1, 0, 1)
        }
        if not known & around:
            towns.append([row[1], x, y, 78 if int(row[14]) > 40000 else 85])
    towns.sort(key=lambda t: t[3])
    countries = [
        [
            p["NAME"],
            round(p["LABEL_X"] * SCALE),
            round(p["LABEL_Y"] * SCALE),
            round(p["MIN_LABEL"] * 10),
        ]
        for p in (r["properties"] for r in features(folder, "ne_50m_admin_0_countries"))
    ]
    states = [
        [p["postal"], round(p["longitude"] * SCALE), round(p["latitude"] * SCALE)]
        for p in (
            r["properties"] for r in features(folder, "ne_50m_admin_1_states_provinces")
        )
        if p.get("postal") and p["iso_a2"] in {"US", "CA", "AU", "BR"}
    ]
    return {
        "scale": SCALE,
        "land": pack(features(folder, "ne_50m_land")),
        "lakes": pack(features(folder, "ne_50m_lakes"), smallest=10),
        "borders": pack([b for b in borders if settled(b)]),
        "disputed": pack([b for b in borders if not settled(b)]),
        "regions": pack(features(folder, "ne_50m_admin_1_states_provinces_lines")),
        "countries": sorted(countries, key=lambda c: c[3]),
        "states": states,
        "towns": towns,
    }


def read(folder, name):
    text = (folder / name).read_text("utf-8")
    return [line.split("\t") for line in text.splitlines() if line]


def table(folder):
    out = [f"C\t{code}\t{name}" for code, name, *_ in read(folder, "countries.txt")]
    out += [
        f"A\t{code}\t{name}" for code, name, *_ in read(folder, "admin1CodesASCII.txt")
    ]
    towns = []
    for row in read(folder, "cities1000.txt"):
        name, lat, lon, code, country, region = (row[i] for i in (1, 4, 5, 7, 8, 10))
        people = int(row[14] or 0)
        # PPLX is a district of a city, PPLH and PPLQ no longer exist.
        if code in ("PPLX", "PPLH", "PPLQ", "PPLW") or not fold(name):
            continue
        capital = code in ("PPLC", "PPLA")
        if people < (SMALLEST_NEAR if country in NEAR else SMALLEST) and not capital:
            continue
        where = f"{float(lat):.3f}\t{float(lon):.3f}"
        for key in (fold(name), *ALSO.get(fold(name), ())):
            towns.append((key, -people, f"{name}\t{region}\t{country}\t{where}"))
    towns.sort()
    # A leading marker lets places.py find a whole name with a plain text search.
    return out + [f"P\t{key}\t{rest}\t{-people}" for key, people, rest in towns]


def main(folder):
    note = (
        "// Generated by map_data.py from Natural Earth (public domain). Do not edit.\n"
    )
    data = json.dumps(drawing(folder), ensure_ascii=False, separators=(",", ":"))
    (HERE / "map_data.js").write_text(
        f"{note}window.mapData={data};\n", "utf-8", newline="\n"
    )
    text = "\n" + "\n".join(table(folder)) + "\n"
    # mtime=0 so the same input always gives the same file.
    (HERE / "places.tsv.gz").write_bytes(gzip.compress(text.encode(), 9, mtime=0))


if __name__ == "__main__":
    main(Path(sys.argv[1]))
