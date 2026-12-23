"""Who made a network adapter, from its MAC address.

The first bytes of a MAC address are a block the IEEE assigns to a manufacturer.
``mac_vendors.tsv.gz`` is that public registry (MA-L, MA-M and MA-S blocks), shipped
with Stratum, so no address is ever sent to a lookup service. Refresh it with::

    python mac_vendors.py <index.json of the npm package oui-data>

A private (randomized) address has no manufacturer: phones, tablets and laptops make
one up per network. ``lookup`` says so instead of naming whoever happens to own those
bytes. The vendor is the maker of the network adapter, which is usually but not always
the maker of the device (an Intel adapter in a Dell laptop says Intel).
"""

from __future__ import annotations

import gzip
import json
import re
import sys
from functools import lru_cache
from pathlib import Path

FILE = Path(__file__).with_name("mac_vendors.tsv.gz")
BLOCKS = (9, 7, 6)  # hex digits of an MA-S, MA-M and MA-L block, narrowest first
# The registry lists these instead of a maker.
_NOBODY = {"private", "ieee registration authority"}
_SUFFIX = re.compile(
    r"""[\s,.]+(?:inc|incorporated|corp|corporation|co|company|ltd|limited|llc|l\.l\.c|
    gmbh|ag|s\.?a|s\.?p\.?a|s\.?r\.?l|b\.?v|n\.?v|a/?s|ab|oy|oyj|plc|pte|pty|kg|k\.?k|
    sas|s\.?a\.?s|holdings?|international|intl|technologies|technology|
    electronics|communications?|systems|industries|industrial)\.?$""",
    re.IGNORECASE | re.VERBOSE,
)
# Names people know better than the registered one.
BRANDS = {
    "hewlett packard": "HP",
    "hewlett packard enterprise": "HPE",
    "hon hai precision ind": "Foxconn",
    "hon hai precision industry": "Foxconn",
    "tp-link": "TP-Link",
    "samsung electro-mechanics(thailand)": "Samsung",
    "samsung electro mechanics": "Samsung",
    "murata manufacturing": "Murata",
    "azurewave technology": "AzureWave",
    "liteon technology": "Lite-On",
    "lg electronics (mobile communications)": "LG",
    "huawei device": "Huawei",
    "huawei technologies": "Huawei",
    "xiaomi communications": "Xiaomi",
    "beijing xiaomi mobile software": "Xiaomi",
    "espressif": "Espressif",
    "raspberry pi trading": "Raspberry Pi",
    "raspberry pi foundation": "Raspberry Pi",
    "raspberry pi (trading)": "Raspberry Pi",
    "vmware": "VMware",
    "microsoft": "Microsoft",
    "ubiquiti": "Ubiquiti",
    "ubiquiti networks": "Ubiquiti",
    "cisco meraki": "Cisco Meraki",
    "cisco": "Cisco",
    "aruba, a hewlett packard enterprise": "Aruba (HPE)",
    "juniper networks": "Juniper",
    "zebra technologies": "Zebra",
    "sonos": "Sonos",
    "amazon technologies": "Amazon",
    "google": "Google",
    "apple": "Apple",
    "dell": "Dell",
    "intel corporate": "Intel",
    "lenovo mobile communication technology": "Lenovo",
    "nintendo": "Nintendo",
    "sony interactive entertainment": "Sony PlayStation",
    "texas instruments": "Texas Instruments",
    "zte": "ZTE",
    "motorola mobility llc, a lenovo": "Motorola",
    "guangdong oppo mobile telecommunications": "OPPO",
    "vivo mobile": "vivo",
    "asustek computer": "ASUS",
    "new h3c": "H3C",
}
# Makers whose adapters sit in one kind of device. A weak hint, used only when DHCP
# says nothing: (pattern over the registered name, what it likely is, category).
KINDS = (
    (r"^raspberry pi", "Raspberry Pi", "iot"),
    (r"^espressif", "IoT device (Espressif chip)", "iot"),
    (r"^(sonos|roku)\b", "Media player", "media"),
    (
        r"^(axis communications|hangzhou hikvision|zhejiang dahua|hanwha)",
        "Camera",
        "iot",
    ),
    (
        r"^(zebra technologies|brother industries|lexmark|kyocera|ricoh|seiko epson)",
        "Printer",
        "printer",
    ),
    (r"^(polycom|yealink|grandstream|snom|mitel|avaya)", "IP phone", "phone-voip"),
    (
        r"^(ubiquiti|cisco meraki|ruckus|aruba|juniper networks|fortinet|palo alto networks|arista networks|extreme networks|mikrotik|netgear|sonicwall|watchguard|cisco systems)",
        "Network device",
        "network",
    ),
    (r"^(vmware|proxmox|xensource|nutanix|red hat)", "Virtual machine", "virtual"),
    (r"^(nintendo|sony interactive)", "Game console", "media"),
    (
        r"^(american power conversion|schneider electric|eaton|vertiv)",
        "Power or rack equipment",
        "iot",
    ),
    (
        r"^(nest labs|ring |ecobee|signify|philips lighting|tuya|shelly|lutron)",
        "Smart-home device",
        "iot",
    ),
)


def flat(mac) -> str:
    return re.sub(r"[^0-9a-f]", "", str(mac or "").lower())


def private(mac) -> bool:
    """A locally administered unicast address: made up by the device, not assigned."""
    digits = flat(mac)
    if len(digits) < 2:
        return False
    first = int(digits[:2], 16)
    return bool(first & 0x02) and not first & 0x01


def short(name: str) -> str:
    """The name people use: Apple for "Apple, Inc.", HP for "Hewlett Packard"."""
    text = " ".join(str(name or "").split())
    for _ in range(4):
        cut = _SUFFIX.sub("", text).rstrip(" ,.")
        if cut == text or not cut:
            break
        text = cut
    known = BRANDS.get(text.lower())
    if known:
        return known
    # The registry shouts some names. Leave short ones (IBM, NEC) alone.
    if text.isupper() and len(text) > 4:
        text = " ".join(w if len(w) <= 3 else w.capitalize() for w in text.split())
    return text


@lru_cache(maxsize=1)
def table() -> dict[str, str]:
    out: dict[str, str] = {}
    try:
        with gzip.open(FILE, "rt", encoding="utf-8") as f:
            for line in f:
                prefix, _, name = line.rstrip("\n").partition("\t")
                if prefix and name:
                    out[prefix] = name
    except OSError:
        pass  # without the file every address is simply unknown
    return out


def lookup(mac) -> dict | None:
    """What the MAC address says about its maker, or None for no usable address.

    ``{"name": registered name, "short": everyday name, "block": "aa:bb:cc", "kind",
    "category"}`` for a registered block, ``{"private": True}`` for a randomized
    address, and ``{"unknown": True}`` when the registry has no maker for it. A
    shortened address (viewers) cannot be looked up."""
    digits = flat(mac)
    if len(digits) != 12 or "•" in str(mac):
        return None
    if int(digits[:2], 16) & 0x01:
        return None  # a group address is not a device
    if private(digits):
        return {"private": True}
    known = table()
    for size in BLOCKS:
        name = known.get(digits[:size])
        if name and name.lower() not in _NOBODY:
            block = digits[:size] + "0" * (-size % 2)
            out = {
                "name": name,
                "short": short(name),
                "block": ":".join(block[i : i + 2] for i in range(0, len(block), 2)),
            }
            for pattern, kind, category in KINDS:
                if re.search(pattern, name, re.IGNORECASE):
                    out.update(kind=kind, category=category)
                    break
            return out
    return {"unknown": True}


def name(mac) -> str | None:
    """The everyday vendor name, or None when there is none to show."""
    found = lookup(mac)
    return found.get("short") if found else None


def names(macs) -> dict[str, str]:
    """Vendor names for many addresses, keyed as given. Addresses without one are left out."""
    out = {}
    for mac in macs:
        found = name(mac)
        if found:
            out[mac] = found
    return out


def build(source: Path, target: Path = FILE) -> int:
    """Write the table from oui-data's index.json: {"AABBCC": "Name\\nAddress…"}."""
    raw = json.loads(Path(source).read_text(encoding="utf-8"))
    rows = {}
    for prefix, text in raw.items():
        prefix = flat(prefix)
        label = " ".join(str(text or "").split("\n", 1)[0].split())
        if len(prefix) in BLOCKS and label and "\t" not in label:
            rows[prefix] = label[:120]
    body = "".join(f"{p}\t{rows[p]}\n" for p in sorted(rows))
    # mtime 0 keeps the file identical when the registry did not change.
    with open(target, "wb") as f, gzip.GzipFile(fileobj=f, mode="wb", mtime=0) as z:
        z.write(body.encode("utf-8"))
    table.cache_clear()
    return len(rows)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    print(build(Path(sys.argv[1])), "blocks written to", FILE.name)
