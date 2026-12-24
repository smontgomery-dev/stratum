"""Generate utilities.json.gz, the electric utilities that serve each US county.

    python utility_data.py <directory>

The directory holds three files of the US Energy Information Administration's form 861
(public domain) as the PUDL project publishes them (Catalyst Cooperative, CC BY 4.0) at
https://s3.us-west-2.amazonaws.com/pudl.catalyst.coop/stable/: core_eia861__yearly_
service_territory, sales and utility_data_misc, each .parquet. Needs pyarrow, here only.

The result ships with Stratum, so that finding a site's utility sends nothing anywhere.
"""

from __future__ import annotations

import gzip
import json
import re
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).parent
KINDS = ("Investor Owned", "Cooperative", "Municipal", "Political Subdivision", "State")
# Where people see and report an outage, read on each utility's own website.
PAGES = {
    4254: ("https://www.consumersenergy.com/outagemap", "800-477-5050"),
    5109: ("https://outage.dteenergy.com/map", "800-477-4747"),
    38084: ("https://glenergy.outagemap.coop/", "888-485-2537"),
}


def tidy(name):
    """ "Consumers Energy Co - (MI)" is "Consumers Energy" to the people it serves."""
    name = re.sub(r"\s*-?\s*\([A-Z]{2}\)$", "", name.strip())
    while True:
        short = re.sub(r"[,\s]+(Inc|LLC|Corp|Corporation|Company|Co)\.?$", "", name)
        if short == name:
            return name
        name = short


def pack(territory, sales, about):
    """{year, utilities: {id: [name, page, phone]}, counties: {fips: [ids]}}.

    A county's utilities stand in the order of their customers in the whole state: the
    form does not say how many of them are in the county.
    """
    year = max(r["report_date"] for r in territory)
    customers: Counter = Counter()
    for r in sales:
        if (
            r["report_date"] == year
            and r["customer_class"] == "residential"
            and r["service_type"] in ("bundled", "delivery")
            and r["entity_type"] in KINDS
        ):
            customers[r["utility_id_eia"], r["state"]] += r["customers"] or 0
    # In Texas the companies that own the lines sell to nobody: retailers do.
    lines = {
        (r["utility_id_eia"], r["state"])
        for r in about
        if r["report_date"] == year
        and r["entity_type"] == "Investor Owned"
        and r["distribution_activity"]
    }
    counties: dict = {}
    names = {}
    for r in territory:
        key = (r["utility_id_eia"], r["state"])
        if r["report_date"] != year or not r["county_id_fips"]:
            continue
        rank = customers[key] or (10**9 if r["state"] == "TX" and key in lines else 0)
        if rank:
            counties.setdefault(r["county_id_fips"], {})[key[0]] = rank
            names[key[0]] = tidy(r["utility_name_eia"])
    return {
        "year": year.year,
        "utilities": {
            str(i): [n, *PAGES.get(i, (None, None))] for i, n in sorted(names.items())
        },
        "counties": {
            fips: sorted(found, key=lambda i: (-found[i], i))
            for fips, found in sorted(counties.items())
        },
    }


if __name__ == "__main__":
    import pyarrow.parquet

    def read(name):
        path = Path(sys.argv[1]) / f"core_eia861__yearly_{name}.parquet"
        return pyarrow.parquet.read_table(path).to_pylist()

    packed = pack(read("service_territory"), read("sales"), read("utility_data_misc"))
    text = json.dumps(packed, separators=(",", ":"))
    (HERE / "utilities.json.gz").write_bytes(gzip.compress(text.encode(), 9, mtime=0))
    print(len(packed["counties"]), "counties,", len(packed["utilities"]), "utilities")
