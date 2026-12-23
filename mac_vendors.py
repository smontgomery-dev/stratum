"""Who made a network adapter, from its MAC address.

The first bytes of a MAC address are a block the IEEE assigns to a manufacturer.
``mac_vendors.tsv.gz`` is that public registry (MA-L, MA-M and MA-S blocks), shipped
with Stratum, so no address is ever sent to a lookup service. Refresh it with::

    python mac_vendors.py <index.json of the npm package oui-data>

A private (randomized) address has no manufacturer: phones, tablets and laptops make
one up per network. ``lookup`` says so instead of naming whoever happens to own those
bytes. The registry names the maker of the network adapter, which is usually but not
always the maker of the device (an Intel adapter in a Dell laptop says Intel).

``discover`` therefore weighs the address with what the device says about itself: its
DHCP vendor class, its host name, the operating system its DHCP behavior gives away,
what it advertises over CDP or LLDP, and its virtualization host. It returns the
likeliest maker with a confidence and one sentence per clue. An iPhone with a private
address is still an Apple device, and an Intel adapter alone is only an adapter.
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


# ------------------------------------------------- the maker of the device
# The MAC address names who made the network adapter. That is one clue among
# several to who made the device, and ``discover`` weighs them all.

# Makers of adapters and radio modules that sit inside other brands' devices. Their
# name on a MAC address says little about the device around it.
COMPONENTS = re.compile(
    r"""^(?:intel|realtek|broadcom|qualcomm|atheros|mediatek|ralink|marvell|murata|
    azurewave|liteon|lite-on|hon\ hai|foxconn|wistron|pegatron|compal|quanta|
    cloud\ network\ technology|chongqing\ fugui|universal\ global\ scientific|
    espressif|texas\ instruments|silicon\ laboratories|nordic\ semiconductor|
    microchip|tuya|shenzhen\ bilian|fn-link|ampak|gemtek|askey|sercomm|arcadyan|
    wnc|wistron\ neweb|usi|u-blox|telit|quectel|sierra\ wireless|laird|
    rivet\ networks|tp-link\ corporation\ limited\ usb|asix|aquantia|mellanox|
    emulex|qlogic|chelsio|solarflare)""",
    re.IGNORECASE | re.VERBOSE,
)
# Address blocks that software uses without registering them. The private-address bit
# is set, but these are not phones hiding: they are virtual machines and containers.
SOFTWARE = (
    ("525400", "QEMU/KVM", "Virtual machine (QEMU/KVM, also Proxmox VE)", "virtual"),
    ("0242", "Docker", "Docker container", "virtual"),
    ("0a0027", "VirtualBox", "VirtualBox host-only adapter", "virtual"),
    ("fe163e", "Xen", "Virtual machine (Xen back end)", "virtual"),
    ("02004c4f4f50", "Microsoft", "Microsoft loopback adapter", "computer"),
)
# Makers named in what a device says about itself: DHCP vendor class, CDP platform,
# LLDP description. (pattern, maker). The first match wins.
MAKERS = (
    (r"\bcisco\s+meraki|\bmeraki\b", "Cisco Meraki"),
    (r"\bcisco\b", "Cisco"),
    (r"\baruba\b|\barubaos\b", "Aruba (HPE)"),
    (r"\bhewlett[- ]packard enterprise|\bhpe\b|\bprocurve\b", "HPE"),
    (r"\bhewlett[- ]packard\b|\bhp\b|\bjetdirect\b|\blaserjet\b|\bofficejet\b", "HP"),
    (r"\bubnt\b|\bubiquiti\b|\bunifi\b", "Ubiquiti"),
    (r"\bpolycom\b|\bpoly\b", "Polycom"),
    (r"\byealink\b", "Yealink"),
    (r"\bavaya\b", "Avaya"),
    (r"\bmitel\b", "Mitel"),
    (r"\bgrandstream\b", "Grandstream"),
    (r"\bsnom\b", "Snom"),
    (r"^aapl|\bapple\b", "Apple"),
    (r"\bsamsung\b", "Samsung"),
    (r"\bhuawei\b", "Huawei"),
    (r"\bbrother\b", "Brother"),
    (r"\bepson\b", "Epson"),
    (r"\blexmark\b", "Lexmark"),
    (r"\bxerox\b", "Xerox"),
    (r"\bcanon\b", "Canon"),
    (r"\bricoh\b", "Ricoh"),
    (r"\bkyocera\b", "Kyocera"),
    (r"\bkonica\b", "Konica Minolta"),
    (r"\bzebra\b", "Zebra"),
    (r"\baxis\b", "Axis"),
    (r"\bhikvision\b", "Hikvision"),
    (r"\bdahua\b", "Dahua"),
    (r"\bsonos\b", "Sonos"),
    (r"\broku\b", "Roku"),
    (r"\bdell\b", "Dell"),
    (r"\blenovo\b|\bthinkpad\b", "Lenovo"),
    (r"\bjuniper\b|\bjunos\b", "Juniper"),
    (r"\bfortinet\b|\bforti(?:gate|ap|switch)\b", "Fortinet"),
    (r"\bruckus\b", "Ruckus"),
    (r"\barista\b", "Arista"),
    (r"\bmikrotik\b|\brouteros\b", "MikroTik"),
    (r"\bnetgear\b", "Netgear"),
    (r"\btp-?link\b", "TP-Link"),
    (r"\bcrestron\b", "Crestron"),
    (r"\bvmware\b", "VMware"),
    (r"\braspberry\b|\braspbian\b", "Raspberry Pi"),
    (r"\bsynology\b", "Synology"),
    (r"\bqnap\b", "QNAP"),
    (r"\bapc\b|\bschneider\b", "APC (Schneider Electric)"),
)
# Makers that a host name gives away. (pattern, maker). Case matters, as in the names.
NAMED = (
    (
        r"^(?:iPhone|iPad|iPod|Mac(?:Book|-mini|mini|Pro|Studio)|iMac|Apple-?TV|HomePod|.*s-(?:iPhone|iPad|MacBook|Mac|iMac)\b)",
        "Apple",
    ),
    (r"^(?:Galaxy|SM-[A-Z]\d{3}|Samsung)", "Samsung"),
    (r"^(?:Pixel|Chromecast|Google-?(?:Home|Nest)|Nest-)", "Google"),
    (r"^SEP[0-9A-Fa-f]{12}$", "Cisco"),
    (r"^(?:NPI[0-9A-F]{6}|HP[0-9A-F]{6}|HPLJ|OfficeJet|LaserJet)", "HP"),
    (r"^BR[NW][0-9A-Fa-f]{12}", "Brother"),
    (r"^(?:EPSON|ET[0-9A-F]{12})", "Epson"),
    (r"^(?:ZBR|ZT\d{3})", "Zebra"),
    (r"^Roku", "Roku"),
    (r"^(?:amazon-|echo-|Echo|Kindle|FireTV|fire-?tv)", "Amazon"),
    (r"^(?:ESP[_-]|espressif)", "Espressif"),
    (r"^(?:Sonos|SonosZP)", "Sonos"),
    (r"^(?:XBOX|Xbox|Surface)", "Microsoft"),
    (r"^(?:PS4|PS5|PlayStation)", "Sony"),
    (r"^(?:raspberrypi|octopi|pihole|retropie)", "Raspberry Pi"),
    (r"^(?:polycom|Poly|VVX)", "Polycom"),
    (r"^(?:axis-[0-9a-f]{6,})", "Axis"),
    (r"^(?:HUAWEI|HONOR)[_-]", "Huawei"),
    (r"^(?:Xiaomi|Redmi|POCO|MiBox)", "Xiaomi"),
    (r"^(?:OnePlus)", "OnePlus"),
    (r"^(?:LGwebOSTV|LG-)", "LG"),
    (r"^(?:Dell-|DELL)", "Dell"),
    (r"^(?:ThinkPad|Lenovo|LENOVO)", "Lenovo"),
)
# Operating systems only one maker ships.
SYSTEMS = (
    (r"^(?:iOS|iPadOS|macOS|tvOS|watchOS)", "Apple", "{0} runs only on Apple devices"),
    (
        r"^Android \(Samsung\)",
        "Samsung",
        "its host name is that of a Samsung Android device",
    ),
    (r"^Android \(Google\)", "Google", "its host name is that of a Google Pixel"),
    (
        r"^Android \(Huawei\)",
        "Huawei",
        "it asks for an address the way Huawei's Android does",
    ),
    (r"^Xbox", "Microsoft", "it is an Xbox"),
    (r"^PlayStation", "Sony", "it is a PlayStation"),
    (r"^Chrome OS", "Google", "it runs Chrome OS"),
)
SURE, LIKELY = 85, 60


def _same(a: str, b: str) -> bool:
    """Whether two maker names mean one maker: HP and "Aruba (HPE)" do not, Cisco and
    "Cisco Meraki" do."""
    a, b = a.lower(), b.lower()
    first = lambda n: re.split(r"[\s(/]", n, maxsplit=1)[0]
    return a == b or first(a) == first(b)


def software(mac) -> dict | None:
    """A virtual machine or container address that looks private but is not."""
    digits = flat(mac)
    if len(digits) != 12:
        return None
    for prefix, maker, kind, category in SOFTWARE:
        if digits.startswith(prefix):
            return {
                "short": maker,
                "name": maker,
                "kind": kind,
                "category": category,
                "software": True,
            }
    return None


def discover(
    mac=None,
    *,
    vendor_class=None,
    hostname=None,
    system=None,
    advertised=None,
    host=None,
) -> dict:
    """Who made a device, from every clue Stratum has, with how sure and why.

    ``mac``: its address (the adapter's maker, from the IEEE registry).
    ``vendor_class``: DHCP option 60. ``hostname``: its DHCP or reported name.
    ``system``: the operating system the fingerprint settled on.
    ``advertised``: what it says about itself over CDP or LLDP.
    ``host``: the virtualization host that reports it as one of its machines.

    Returns ``name`` (None when nothing names a maker), ``confidence`` (0 to 97),
    ``level`` (sure, likely, possible or unknown), ``source`` (the strongest clue),
    ``evidence`` (one sentence per clue, strongest first), ``adapter`` (the registry
    entry of the MAC address, or None), ``private`` (a made-up address) and
    ``component`` (the adapter's maker builds parts, so it is not taken as the
    device's maker)."""
    clues: list[tuple[int, str, str, str]] = []  # score, maker, source, sentence
    found = lookup(mac) if mac else None
    made_up = bool(found and found.get("private"))
    adapter = found if found and found.get("short") else None
    component = False
    program = software(mac) if made_up else None
    if program:
        made_up = False
        clues.append(
            (
                85,
                program["short"],
                "mac",
                f"Its MAC address is in the block that {program['short']} software gives out. {program['kind']}",
            )
        )
    if host:
        clues.append(
            (
                95,
                str(host),
                "host",
                f"The virtualization host reports it as one of its virtual machines ({host})",
            )
        )
    if adapter:
        component = bool(COMPONENTS.search(adapter["name"]))
        if component:
            clues.append(
                (
                    30,
                    adapter["short"],
                    "mac",
                    f"Its MAC address is registered to {adapter['name']}, which makes network adapters that other brands build in",
                )
            )
        else:
            clues.append(
                (
                    70,
                    adapter["short"],
                    "mac",
                    f"Its MAC address ({adapter['block']}) is registered to {adapter['name']}",
                )
            )
    text = " ".join(str(advertised or "").split())[:200]
    if text:
        for pattern, maker in MAKERS:
            if re.search(pattern, text, re.IGNORECASE):
                clues.append(
                    (
                        90,
                        maker,
                        "advertised",
                        f"It tells the switch what it is over CDP or LLDP: “{text[:80]}”",
                    )
                )
                break
    text = " ".join(str(vendor_class or "").split())[:200]
    if text and not re.match(
        r"MSFT|android-dhcp|dhcpcd|udhcp|PXEClient|iPXE|Linux", text, re.IGNORECASE
    ):
        for pattern, maker in MAKERS:
            if re.search(pattern, text, re.IGNORECASE):
                clues.append(
                    (
                        85,
                        maker,
                        "dhcp",
                        f"It names itself to the DHCP server as “{text[:80]}”",
                    )
                )
                break
    text = str(system or "")
    for pattern, maker, why in SYSTEMS:
        if re.search(pattern, text):
            clues.append(
                (
                    80,
                    maker,
                    "system",
                    "It behaves like "
                    + text
                    + ": "
                    + why.format(text.split(" or ")[0]),
                )
            )
            break
    text = str(hostname or "").strip()
    if text:
        for pattern, maker in NAMED:
            if re.search(pattern, text):
                clues.append(
                    (
                        55,
                        maker,
                        "hostname",
                        f"Its host name “{text[:60]}” is the kind {maker} devices use",
                    )
                )
                break
    out = {
        "name": None,
        "confidence": 0,
        "level": "unknown",
        "source": None,
        "evidence": [],
        "adapter": adapter,
        "private": made_up,
        "component": component,
        "software": bool(program),
    }
    if made_up:
        out["evidence"].append(
            "Its MAC address is private (randomized): the device made it up, so it names no manufacturer"
        )
    if not clues:
        if found and found.get("unknown"):
            out["evidence"].append(
                "Its MAC address is in a block the IEEE registry does not list"
            )
        return out
    # Clues that name the same maker add up; the best-backed maker wins.
    groups: list[dict] = []
    for score, maker, source, sentence in sorted(clues, key=lambda c: -c[0]):
        for g in groups:
            if _same(g["name"], maker):
                g["score"] = min(97, g["score"] + 10)
                g["sentences"].append(sentence)
                break
        else:
            groups.append(
                {
                    "name": maker,
                    "score": score,
                    "source": source,
                    "sentences": [sentence],
                }
            )
    groups.sort(key=lambda g: -g["score"])
    best = groups[0]
    # A parts maker alone names the adapter, not the device.
    if best["source"] == "mac" and component and len(best["sentences"]) == 1:
        out["evidence"] = [
            *best["sentences"],
            *out["evidence"],
            "Nothing else says who made the device itself",
        ]
        out["confidence"] = best["score"]
        return out
    for other in groups[1:]:
        # A second maker with real backing lowers the trust in the first.
        if other["score"] >= 60 and not (other["source"] == "mac" and component):
            best["score"] = max(40, best["score"] - 15)
            break
    out.update(
        name=best["name"],
        confidence=best["score"],
        level="sure"
        if best["score"] >= SURE
        else "likely"
        if best["score"] >= LIKELY
        else "possible",
        source=best["source"],
        evidence=[
            *best["sentences"],
            *out["evidence"],
            *(s for g in groups[1:] for s in g["sentences"]),
        ],
    )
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
