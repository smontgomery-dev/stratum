"""Turn switch syslog messages into issues.

This module only parses and applies messages; it opens no port. The syslog intake
(site connectors forward messages over their encrypted channel) hands each message
here, or calls issues.py directly. ``ingest`` accepts a message only from the
management address of an enrolled device polled by this collector. Recognized messages become the same
normalized changes the poller records: link up and down, error-disabled ports,
BGP and OSPF adjacency changes, MAC flaps and hardware faults (fans, power supplies,
temperature, modules). Everything else is dropped. The raw message is never stored
or logged; only the interface, peer, state and mnemonic are kept.

Patterns follow the documented message formats of IOS and IOS XE (LINK, LINEPROTO,
PM, BGP, OSPF, SW_MATM, PLATFORM_ENV), NX-OS (ETHPORT, BGP, OSPF, L2FM, PLATFORM),
Arista EOS (LINEPROTO, BGP, OSPF, ETH, ENVMON), Junos (SNMP_TRAP_LINK, RPD_BGP,
RPD_OSPF, CHASSISD), Dell OS10 (IFM_OSTATE) and AOS-S (ports). Times are when the
message arrived, because switch clocks are not trusted.
"""

import json
import os
import re
import time

import db
import issues
from db import run

PRI = re.compile(rb"^<(\d{1,3})>")
CISCO_MNEMONIC = re.compile(r"%([A-Z][A-Z0-9_]{1,30})-(\d)-([A-Z0-9_]{2,48})")
TAG = re.compile(r"\b([A-Z][A-Z0-9]{2,}(?:_[A-Z0-9]+){1,8})\b")
NAME = r"([A-Za-z0-9][\w/.:-]{0,47})"
PEER = r"(?P<peer>[0-9A-Fa-f][0-9A-Fa-f.:]{2,44})"

PORT_PATTERNS = (
    # IOS, IOS XE and EOS LINK-3-UPDOWN and LINEPROTO-5-UPDOWN.
    re.compile(
        rf"Interface {NAME}, changed state to (up|down|administratively down)",
        re.IGNORECASE,
    ),
    # NX-OS ETHPORT-5-IF_UP / IF_DOWN_*: "Interface Ethernet1/1 is down (Link failure)".
    re.compile(
        rf"Interface {NAME} is (up|down)\b(?:\s*\(([^)]{{0,80}})\))?", re.IGNORECASE
    ),
    # AOS-S: "port 12 is now off-line".
    re.compile(rf"\bport {NAME} is now (on-line|off-line)", re.IGNORECASE),
)
JUNOS_LINK = re.compile(
    rf"ifAdminStatus (up|down)\(\d\), ifOperStatus (up|down)\(\d\), ifName {NAME}",
    re.IGNORECASE,
)
OS10_LINK = re.compile(rf"IFM_OSTATE_(UP|DN)\b.*?:\s*{NAME}\s*$", re.IGNORECASE)
ERR_DISABLE = re.compile(
    rf"([\w-]{{2,30}}) error detected on {NAME}, putting \S+ in err-disable state",
    re.IGNORECASE,
)
BGP_CISCO = re.compile(
    rf"(?:\((?P<vrf>[\w.-]{{1,64}})\)\s+)?neighbor {PEER}(?:\s+vpn vrf (?P<vrf2>[\w.-]{{1,64}}))?\s+(?P<state>Up|Down)\b"
)
BGP_EOS = re.compile(
    rf"peer {PEER} \(VRF (?P<vrf>[\w.-]{{1,64}}) AS [\d.]+\) old state \w+ event \w+ new state (?P<state>\w+)"
)
BGP_JUNOS = re.compile(
    rf"BGP peer {PEER}(?:\+\d+)? \([^)]*\) changed state from \w+ to (?P<state>\w+)"
)
OSPF_PATTERNS = (
    re.compile(rf"Nbr {PEER} on \S+ from [\w-]+ to (?P<state>[\w-]+)"),
    re.compile(rf"Nbr {PEER} on \S+ went (?P<state>[\w-]+)"),
    re.compile(
        rf"OSPF neighbor {PEER} \([^)]*\) state changed from \w+ to (?P<state>\w+)"
    ),
    re.compile(rf"NGB {PEER}, interface \S+ adjacency (?P<state>dropped|established)"),
)
MAC_FLAP = re.compile(
    rf"(?:Host|Mac)\s+([0-9A-Fa-f.:-]{{12,17}})\s+in\s+vlan\s+(\d{{1,4}})\s+(?:is flapping between|has moved from)\s+(?:port|interface)?\s*{NAME}\s+(?:and|to)\s+(?:port|interface)?\s*{NAME}",
    re.IGNORECASE,
)
HARDWARE_FACILITIES = {
    "PLATFORM",
    "PLATFORM_ENV",
    "ENVMON",
    "ENVM",
    "ENVIRONMENT",
    "POWER",
    "POWER_SUPPLY",
    "PSU",
    "FAN",
    "FANTRAY",
    "TEMP",
    "THERMAL",
    "OIR",
    "MODULE",
    "HARDWARE",
    "CHASSIS",
}
COMPONENT = re.compile(
    r"\b(power[ -]?supply|psu|ps|fan(?:[ -]?(?:tray|module))?|module|slot|line ?card|fpc|pic|fru|transceiver)\s*#?\s*(\d[\w/.-]{0,8})?",
    re.IGNORECASE,
)
HARDWARE_WORDS = re.compile(
    r"\b(fan|power[ -]?supply|psu|temperature|thermal|overheat|module|line ?card|fru|transceiver|chassis)\b",
    re.IGNORECASE,
)
FAILED = re.compile(
    r"fail|fault|remov|absent|not present|shut ?down|critical|alarm|exceed|too high|over ?temp|offline|off-line|missing|error|major",
    re.IGNORECASE,
)
CLEARED = re.compile(
    r"\b(ok|normal|recovered|restored|inserted|online|on-line|cleared|returned|present)\b",
    re.IGNORECASE,
)
# Several platforms log the recovery at the severity of the fault it ends, such as
# Nexus %PLATFORM-2-PS_OK and IOS XE %PLATFORM_FEP-1-FRU_PS_SIGNAL_OK.
RECOVERED = re.compile(
    r"\b(recovered|restored|returned to (?:the )?normal|back to normal|(?:is|now) (?:ok|normal)|alarm (?:is )?cleared)\b",
    re.IGNORECASE,
)
NOT_RECOVERED = re.compile(
    r"\b(not|never|cannot|unable|until|if|when|to be) (?:\w+ ){0,3}(recovered|restored|returned|ok|normal|cleared)\b",
    re.IGNORECASE,
)
RECOVERY_NAME = re.compile(
    r"(?<!NOT)(?<!NOT_)(?:OK|NORMAL|RESTORED|RECOVERED|CLEARED|CLEAR|RECOVERY)$"
)
PREFIXES = {
    "gi": "gigabitethernet",
    "te": "tengigabitethernet",
    "tw": "twogigabitethernet",
    "fi": "fivegigabitethernet",
    "twe": "twentyfivegige",
    "fo": "fortygigabitethernet",
    "hu": "hundredgige",
    "fa": "fastethernet",
    "eth": "ethernet",
    "et": "ethernet",
    "ethernet": "ethernet",
    "po": "port-channel",
    "ap": "appgigabitethernet",
}


def canonical(name):
    match = re.match(r"([A-Za-z-]+)(.*)", name.strip())
    if not match:
        return name.strip().lower()
    prefix, rest = match[1].lower(), match[2]
    return PREFIXES.get(prefix, prefix) + rest


def port_name(name, ports):
    """Use the device's own name for a port when syslog shortens it."""
    wanted = canonical(name)
    for p in ports or []:
        if isinstance(p, dict) and p.get("port") and canonical(p["port"]) == wanted:
            return p["port"]
    return name


def neighbor(protocol, peer, state, vrf=None):
    up = state.lower() in ("up", "established", "full")
    return {
        "type": "neighbor",
        "subject": issues.neighbor_name(protocol, peer, vrf),
        "up": up,
    }


def parse(data):
    """Normalized events in one syslog message. Unrecognized messages give none."""
    match = PRI.match(data)
    severity = int(match[1]) & 7 if match else 6
    text = data.decode("utf-8", "replace").replace("\x00", "")
    events = []
    cisco = CISCO_MNEMONIC.search(text)
    mnemonic = "-".join(cisco.groups()) if cisco else None
    facility = cisco[1] if cisco else None
    if cisco:
        severity = int(cisco[2])
    body = text[cisco.end() :] if cisco else text
    if not mnemonic:
        tag = TAG.search(text)
        mnemonic = tag[1] if tag else None
        facility = mnemonic.split("_")[0] if mnemonic else None
        body = text[tag.end() :] if tag else text

    flap = MAC_FLAP.search(text)
    if flap:
        mac = re.sub(r"[^0-9a-f]", "", flap[1].lower())
        ports = sorted((flap[3], flap[4]))
        return [
            {
                "type": "mac_flap",
                "subject": f"VLAN {int(flap[2])}: {ports[0]} and {ports[1]}",
                "detail": f"MAC ••:••:••:{mac[-6:-4]}:{mac[-4:-2]}:{mac[-2:]}"
                if len(mac) == 12
                else None,
            }
        ]
    err = ERR_DISABLE.search(text)
    if err:
        return [
            {"type": "port", "port": err[2], "state": "err", "reason": err[1].lower()}
        ]
    junos = JUNOS_LINK.search(text)
    if junos:
        state = "admin" if junos[1].lower() == "down" else junos[2].lower()
        return [{"type": "port", "port": junos[3], "state": state, "reason": None}]
    os10 = OS10_LINK.search(text)
    if os10:
        return [
            {
                "type": "port",
                "port": os10[2],
                "state": "up" if os10[1].upper() == "UP" else "down",
                "reason": None,
            }
        ]
    if "BGP" in text:
        for pattern in (BGP_EOS, BGP_JUNOS, BGP_CISCO):
            m = pattern.search(text)
            if m:
                vrf = m.groupdict().get("vrf") or m.groupdict().get("vrf2")
                return [neighbor("BGP", m["peer"], m["state"], vrf)]
    if "OSPF" in text.upper() or "NGB " in text:
        for pattern in OSPF_PATTERNS:
            m = pattern.search(text)
            if m:
                state = m["state"].lower()
                state = "up" if state in ("full", "established") else "down"
                return [neighbor("OSPF", m["peer"], state)]
    for pattern in PORT_PATTERNS:
        m = pattern.search(text)
        if not m:
            continue
        state = m[2].lower()
        reason = (m[3] if m.lastindex and m.lastindex >= 3 else None) or ""
        if state.startswith("admin") or "administratively" in reason.lower():
            state = "admin"
        elif "error disabled" in reason.lower() or "err-disabled" in reason.lower():
            state = "err"
        else:
            state = "up" if state in ("up", "on-line") else "down"
        return [
            {
                "type": "port",
                "port": m[1],
                "state": state,
                "reason": reason[:60] or None,
            }
        ]

    hardware_facility = facility in HARDWARE_FACILITIES or (mnemonic or "").startswith(
        "CHASSISD"
    )
    words = HARDWARE_WORDS.search(text)
    if (hardware_facility and (words or severity <= 3)) or (words and severity <= 3):
        part = COMPONENT.search(body)
        if part:
            label = part[1].lower().replace("-", " ")
            label = re.sub(r"fan ?(tray|module)", "fan", label)
            label = {
                "ps": "power supply",
                "psu": "power supply",
                "fpc": "FPC",
                "pic": "PIC",
            }.get(label, label)
            subject = (label if label.isupper() else label.capitalize()) + (
                f" {part[2]}" if part[2] else ""
            )
        elif re.search(r"temperature|thermal|overheat", text, re.IGNORECASE):
            subject = "Temperature"
        else:
            subject = "Chassis"
        recovered = not NOT_RECOVERED.search(body) and (
            RECOVERY_NAME.search(mnemonic or "") or RECOVERED.search(body)
        )
        if not recovered and (FAILED.search(text) or severity <= 3):
            events.append(
                {
                    "type": "hardware",
                    "subject": subject,
                    "clear": False,
                    "severity": "critical" if severity <= 2 else "warning",
                    "detail": mnemonic,
                }
            )
        elif recovered or CLEARED.search(text):
            events.append({"type": "hardware", "subject": subject, "clear": True})
    return events


class Directory:
    """Enrolled device by management address, refreshed every minute."""

    def __init__(self, pool=None):
        self.pool = pool or os.getenv("COLLECTOR", "local")
        self.cache: dict = {}

    def find(self, c, address):
        hit = self.cache.get(address)
        if hit and hit[0] > time.monotonic():
            return hit[1]
        rows = run(
            c,
            """SELECT id,latest FROM devices d WHERE address=:a AND collector=:p
            AND platform NOT IN ('unifi','aos8','c9800','fortiap')
            AND NOT EXISTS (SELECT 1 FROM remote_sites r WHERE r.tenant=d.tenant AND r.site=d.site)""",
            a=address,
            p=self.pool,
        ).all()
        found = None
        if len(rows) == 1:
            latest = issues.answered(c, rows[0].id, json.loads(rows[0].latest or "{}"))
            found = {
                "id": rows[0].id,
                "ports": latest.get("ports") or [],
                "neighbors": latest.get("neighbors") or [],
            }
        self.cache[address] = (time.monotonic() + 60, found)
        return found


def apply(c, device, event, stamp):
    kind = event["type"]
    uid = device["id"]
    if kind == "port":
        port = port_name(event["port"], device["ports"])
        issues.port_event(
            c,
            uid,
            port,
            event["state"],
            stamp,
            "syslog",
            infra=event["state"] == "down"
            and issues.infrastructure(port, device["neighbors"]),
            reason=event.get("reason"),
        )
        if event["state"] == "err" and event.get("reason") == "link-flap":
            # The switch itself detected the flap and shut the port.
            issues.open_issue(
                c,
                uid,
                "port_flap",
                port,
                stamp,
                "syslog",
                detail="Detected by the switch",
            )
    elif kind == "neighbor":
        issues.neighbor_event(
            c,
            uid,
            event["subject"],
            event["up"],
            stamp,
            "syslog",
            detail=None if event["up"] else "Adjacency down",
        )
    elif kind == "hardware":
        if event["clear"]:
            issues.close_issue(c, uid, "hardware", event["subject"], stamp)
        else:
            issues.open_issue(
                c,
                uid,
                "hardware",
                event["subject"],
                stamp,
                "syslog",
                detail=event.get("detail"),
                severity=event["severity"],
            )
    elif kind == "mac_flap":
        issues.open_issue(
            c,
            uid,
            "mac_flap",
            event["subject"],
            stamp,
            "syslog",
            detail=event.get("detail"),
        )


def ingest(batch, directory):
    """Write a batch of (source address, message, arrival time). Return events applied."""
    applied = 0
    with db.engine.begin() as c:
        for source, data, stamp in batch:
            events = parse(data)
            if not events:
                continue
            device = directory.find(c, source)
            if not device:
                continue
            for event in events:
                apply(c, device, event, stamp)
                applied += 1
    return applied
