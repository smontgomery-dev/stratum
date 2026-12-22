"""Generate switch_models.js, the built-in front-panel ports of each switch model.

The source is the NetBox community device-type library (CC0 1.0):
https://github.com/netbox-community/devicetype-library

    git clone --depth 1 https://github.com/netbox-community/devicetype-library /tmp/dtl
    python switch_models.py /tmp/dtl            # writes switch_models.js
    python switch_models.py /tmp/dtl --check    # fails when switch_models.js differs

Only fixed front-panel data ports of the switch families Stratum polls are kept:
management, console, stacking and virtual interfaces are dropped, and ports on
field-replaceable modules are not in the library, so they are never assumed.
UniFi switches report the connector of every port, so they are not listed.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import yaml

# Library folder, file name pattern, Stratum platform used to parse the names.
FAMILIES = [
    ("Cisco", r"^(C9200|C9300|C9500-|WS-C2960|WS-C3650|WS-C3850|C1000-|C1300-)", "iosxe"),
    ("Cisco", r"^(N9K-C93|N9K-C9336|N9K-C9348|N9K-C9364|N3K-C3)", "nxos"),
    # Cisco Business. "iosxe" only shortens the interface names (Gi1, Te1/0/1).
    ("Cisco", r"^CBS[23]\d0-", "iosxe"),
    ("Arista", r"^(DCS|CCS)-7", "eos"),
    ("Juniper", r"^(EX[234]\d{3}|QFX5)", "junos"),
    ("Dell", r"^PowerSwitch-(S4|S5|N3|Z9)", "os10"),
    ("HPE", r"^Aruba-(4100|6000|6100|6200|6300|6400|8100|8320|8325|8360|10000)", "aoscx"),
    ("HPE", r"^Aruba-(2530|2540|2620|2920|2930|3810)", "aoss"),
]
SKIP_TYPES = re.compile(r"virtual|lag|stack|bridge|other-wireless|ieee802\.11|cisco-stackwise")
MGMT_NAMES = re.compile(r"^(mgmt|management|me\d|em\d|vme|fxp|ma\d|out-of-band|oob|fastethernet0$|gigabitethernet0/0$|appgigabitethernet)", re.IGNORECASE)
SHORT = [("TwentyFiveGigE", "Twe"), ("TenGigabitEthernet", "Te"), ("FortyGigabitEthernet", "Fo"),
         ("HundredGigE", "Hu"), ("GigabitEthernet", "Gi"), ("FastEthernet", "Fa"),
         ("TwoGigabitEthernet", "Tw"), ("FiveGigabitEthernet", "Fi")]


def media(kind: str) -> str:
    kind = kind.lower()
    if "qsfp-dd" in kind or "qsfpdd" in kind:
        return "QSFP-DD"
    for key, label in (("osfp", "OSFP"), ("qsfp56", "QSFP56"), ("qsfp28", "QSFP28"), ("qsfpp", "QSFP+"),
                       ("qsfp", "QSFP"), ("sfp56", "SFP56"), ("sfp28", "SFP28"), ("sfpp", "SFP+"), ("sfp", "SFP")):
        if key in kind:
            return label
    if kind in ("2.5gbase-t", "5gbase-t") or "multi" in kind:
        return "Multigigabit"
    if kind == "10gbase-t":
        return "10GBASE-T"
    if kind == "100base-tx":
        return "10/100BASE-TX"
    if kind.endswith(("base-t", "base-tx")):
        return "1000BASE-T"
    return ""


def port_name(name: str, platform: str) -> str:
    name = re.sub(r"\{vc_position(?::\d+)?\}", "1", name.strip())
    if platform == "iosxe":
        for long, short in SHORT:
            if name.startswith(long):
                return short + name[len(long):]
    if platform == "os10":
        return re.sub(r"^ethernet\s*", "ethernet", name, flags=re.IGNORECASE)
    return name


def runs(ports: list[tuple[str, str]], platform: str) -> list[str]:
    """Compress consecutive names into runs such as Gi1/0/{1-48}=1000BASE-T."""
    pattern = re.compile(r"^(Ethernet)(\d+)(/\d+)$") if platform == "eos" else re.compile(r"^(.*\D|)(\d+)()$")
    out: list[list] = []
    for name, kind in ports:
        m = pattern.match(name) or re.match(r"^(.*\D|)(\d+)()$", name)
        if not m:
            out.append([name, None, None, "", kind])
            continue
        head, number, tail = m.group(1), int(m.group(2)), m.group(3)
        last = out[-1] if out else None
        if last and last[1] is not None and last[0] == head and last[3] == tail and last[4] == kind and number == last[2] + 1:
            last[2] = number
        else:
            out.append([head, number, number, tail, kind])
    text = []
    for head, first, last, tail, kind in out:
        span = head if first is None else f"{head}{{{first}-{last}}}{tail}" if last != first else f"{head}{first}{tail}"
        text.append(f"{span}={kind}")
    return text


def build(root: Path) -> dict[str, list]:
    models: dict[str, list] = {}
    for vendor, pattern, platform in FAMILIES:
        for path in sorted((root / "device-types" / vendor).glob("*.y*ml")):
            if not re.search(pattern, path.stem, re.IGNORECASE):
                continue
            data = yaml.safe_load(path.read_text())
            ports = [(port_name(i["name"], platform), media(i["type"])) for i in data.get("interfaces") or []
                     if not i.get("mgmt_only") and not SKIP_TYPES.search(i["type"]) and not MGMT_NAMES.match(i["name"])]
            ports = [p for p in ports if p[1]]
            if len(ports) < 4:
                continue
            # Keyed by part number (or file name); the console also matches the model name.
            # Some Cisco Business files carry another model's part number: their file name is right.
            business = path.stem.startswith("CBS")
            if business and path.stem.endswith("G"):
                ports = [(n, m.replace("SFP+", "SFP")) for n, m in ports]
            ident = re.sub(r"[^A-Z0-9+]", "", (not business and data.get("part_number") or path.stem.replace("PowerSwitch-", "")).upper())
            name = re.sub(r"^(PowerSwitch|HPE)\s+", "", path.stem if business else str(data.get("model")))
            models[ident] = [name, ";".join(runs(ports, platform)), platform]
    return models


def render(table: dict[str, list], commit: str) -> str:
    body = json.dumps(table, separators=(",", ":"), sort_keys=True)
    return ("// Generated by switch_models.py from the NetBox community device-type library\n"
            f"// (CC0 1.0), commit {commit}. Do not edit by hand.\n"
            f"const switchModels = {body};\n")


def main(argv: list[str]) -> int:
    root = Path(argv[1])
    commit = subprocess.run(["git", "-C", str(root), "rev-parse", "--short=12", "HEAD"],
                            capture_output=True, text=True, check=True).stdout.strip()
    text = render(build(root), commit)
    target = Path(__file__).with_name("switch_models.js")
    if "--check" in argv:
        current = target.read_text() if target.exists() else ""
        body = lambda s: s.split("\n", 2)[-1]
        if body(current) != body(text):
            print("switch_models.js is out of date: run python switch_models.py <library>")
            return 1
        return 0
    target.write_text(text)
    print(f"wrote {target.name}: {text.count('":["')} models, {len(text)//1024} KB")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
