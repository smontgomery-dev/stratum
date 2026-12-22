"""Generate counties.json.gz, the US county outlines outages.py matches sites against.

    python county_data.py <counties-10m.json>

The input is counties-10m.json from the npm package us-atlas 3.0.1 (ISC licence),
made from the US Census Bureau's cartographic boundary files, which are public
domain. The outlines ship with Stratum so that a site's position is compared with
outage reports here and never sent anywhere.
"""

from __future__ import annotations

import gzip
import json
import sys
from pathlib import Path

HERE = Path(__file__).parent


def pack(atlas):
    """County outlines as shared lines (arcs), in the atlas's own whole-number grid."""
    rows = []
    for county in atlas["objects"]["counties"]["geometries"]:
        if county["type"] is None:
            continue
        shapes = county["arcs"]
        if county["type"] == "Polygon":
            shapes = [shapes]
        rows.append([county["id"], county["properties"]["name"], shapes])
    states = {
        s["id"]: s["properties"]["name"]
        for s in atlas["objects"]["states"]["geometries"]
    }
    return {
        "scale": atlas["transform"]["scale"],
        "translate": atlas["transform"]["translate"],
        "arcs": atlas["arcs"],
        "states": states,
        "counties": sorted(rows),
    }


if __name__ == "__main__":
    packed = pack(json.loads(Path(sys.argv[1]).read_text("utf-8")))
    text = json.dumps(packed, separators=(",", ":"), ensure_ascii=False)
    (HERE / "counties.json.gz").write_bytes(gzip.compress(text.encode(), 9, mtime=0))
    print(len(packed["counties"]), "counties")
