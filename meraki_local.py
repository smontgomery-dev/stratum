"""EXPERIMENTAL: Meraki MS switches with no dashboard (docs/meraki-local.md).

The reader itself is ``drivers.MerakiLocal`` (site connectors ship drivers.py).
This module holds what only the server or an administrator's own computer needs:
the shape report that tells us what a firmware's local status page offers.

    python meraki_local.py 192.0.2.50
    python meraki_local.py 192.0.2.50 --user admin --password Q2XX-XXXX-XXXX

It makes the one read the driver makes (``GET http://<address>/index.json``) and
prints the names and types of the fields in the answer, never their values, so the
output holds no serial number, address or client name and can be shared. Use it
only on a switch you own, on a private address.
"""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import sys

import drivers

MAX_LINES = 400


def shape(data, path="", out=None):
    """Sorted ``path: type`` lines. Values are never included; list items and keys
    that look like values (numbers, MAC or IP addresses) are folded into ``*``."""
    out = set() if out is None else out
    if isinstance(data, dict):
        out.add(f"{path or '.'}: object")
        for key, value in data.items():
            key = str(key)
            plain = key.replace("_", "").isalpha() and len(key) <= 40
            shape(value, f"{path}.{key if plain else '*'}", out)
    elif isinstance(data, list):
        out.add(f"{path or '.'}: list")
        for value in data[:200]:
            shape(value, f"{path}[]", out)
    else:
        kind = (
            "null"
            if data is None
            else "boolean"
            if isinstance(data, bool)
            else "number"
            if isinstance(data, (int, float))
            else "text"
        )
        out.add(f"{path or '.'}: {kind}")
    return sorted(out)[:MAX_LINES]


def report(data):
    """What the driver would show, as found or not found, plus the shape."""
    seen = drivers.MerakiLocal.normalize(data)
    found = [
        f"{name}: {'found' if seen[name] is not None else 'not found'}"
        for name in ("hostname", "model", "serial", "release", "uptime_seconds")
    ]
    found.append(
        "ports: "
        + (f"{len(seen['ports'])} rows" if seen["ports"] is not None else "not found")
    )
    return "\n".join(["Stratum reads", *found, "", "Fields offered", *shape(data)])


def main(argv=None):
    args = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    args.add_argument("address", help="the switch's private IPv4 address")
    args.add_argument("--user", default="", help="local status page user")
    args.add_argument("--password", default="", help="local status page password")
    opts = args.parse_args(argv)
    try:
        ip = ipaddress.IPv4Address(opts.address)
    except ValueError:
        args.error("Give an IPv4 address.")
    # 1.1.1.100 is the address Cisco documents for a switch with no DHCP server.
    if not (ip.is_private or str(ip) == "1.1.1.100"):
        args.error("Use the switch's private address.")
    try:
        data = asyncio.run(
            drivers.MerakiLocal().read(
                str(ip), opts.user, opts.password, networks=f"{ip}/32"
            )
        )
    except Exception as e:  # noqa: BLE001 - one line, never the device's own text
        print(f"No answer to read: {type(e).__name__}", file=sys.stderr)
        return 1
    print(report(data))
    return 0


if __name__ == "__main__":
    sys.exit(main())
