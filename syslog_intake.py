"""Syslog parsing, classification, storage and analysis (hub side).

The receivers (syslog_receiver.py on the main host, and the same listener inside
site connectors, forwarded over their encrypted hub channel) hand raw messages
here. Each message is:

1. parsed as RFC 5424 or RFC 3164 (including the Cisco, NX-OS, EOS, Junos,
   Dell OS10 and Aruba variants of the latter);
2. matched to an enrolled device by its source address within the receiver's
   scope (the main host's collector pool, or the connector's own site). Other
   senders are counted under "Unknown senders" and their text is not kept;
3. classified into an event kind (link_down, neighbor_down, err_disabled,
   hardware, ...) with its subject (interface or neighbor);
4. sanitized (control characters removed, secrets redacted, 1 KiB cap) and
   stored for as long as Settings > History says (30 days by default);
5. passed to the issues dashboard (issues.py) when that module is installed.

``summary()`` turns the stored messages into findings: flapping ports and
routing neighbors, error spikes, hardware faults and the rest, each with a
short hint on what to check.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import re
import secrets
import time
from dataclasses import dataclass, field
from types import ModuleType
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, Field, SecretStr

import client_identity
import db
import events
import firewall_logs
import history
import hub_traffic
import log_spool
import meraki
import radius_auth
import radius_logs
import snmp_trap
from db import now, run

issues: ModuleType | None
try:  # Optional in standalone builds.
    import issues  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - depends on the branch
    issues = None

SEVERITIES = (
    "emergency",
    "alert",
    "critical",
    "error",
    "warning",
    "notice",
    "informational",
    "debug",
)
FACILITIES = [
    "kern",
    "user",
    "mail",
    "daemon",
    "auth",
    "syslog",
    "lpr",
    "news",
    "uucp",
    "cron",
    "authpriv",
    "ftp",
    "ntp",
    "audit",
    "alert",
    "clock",
    "local0",
    "local1",
    "local2",
    "local3",
    "local4",
    "local5",
    "local6",
    "local7",
]
MAX_TEXT = 1024
MAX_RAW = 8192
TRANSPORTS = ("udp", "tcp", "tls", "snmp")

# ------------------------------------------------------------------ parsing

MONTHS = "Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec"
_PRI = re.compile(r"^<(\d{1,3})>")
_5424 = re.compile(
    r"^1 (?P<ts>\S+) (?P<host>\S+) (?P<app>\S+) (?P<proc>\S+) (?P<msgid>\S+) (?P<rest>.*)$",
    re.DOTALL,
)
# RFC 3164 and vendor variants. Cisco may prefix a sequence number and '*' or '.'
# (clock not synchronized); NX-OS puts the year first; EOS and Junos follow BSD.
_3164 = re.compile(
    r"^(?:\d+: )?(?:(?P<host0>[\w.-]+): )?[*.]?"
    r"(?P<ts>(?:\d{4} )?(?:"
    + MONTHS
    + r") +\d{1,2}(?: \d{4})? \d{2}:\d{2}:\d{2}(?:\.\d+)?"
    r"(?: [A-Z]{2,5})?|\d{4}-\d{2}-\d{2}T\S+):? "
    r"(?:(?P<host>[\w.:-]+) (?=\S))?(?P<rest>.*)$",
    re.DOTALL,
)
_CISCO = re.compile(
    r"%(?P<fac>[A-Z][A-Z0-9_]*)-(?:[A-Z0-9_]+-)?(?P<sev>[0-7])-(?P<mn>[A-Z0-9_]+)"
)
_DELL = re.compile(r"%(?P<mn>[A-Z][A-Z0-9_]{2,}):")
_TAG = re.compile(r"^(?P<tag>[\w./-]{1,48})(?:\[(?P<pid>\d+)\])?: ")
_JUNOS = re.compile(r"^(?P<ev>[A-Z][A-Z0-9_]{3,}): ")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_SECRET = re.compile(
    r"\b(password|passwd|secret|community|key-string|pre-shared-key|psk|token)"
    r"(\s*[=:]?\s*(?:(?:secret|password|key|\d)\s+)*)(\S+)",
    re.IGNORECASE,
)
_USER = re.compile(
    r"(\buser(?:name)?\b\s*[:=]?\s*['\"]?)([^\s'\"\],;)]+)", re.IGNORECASE
)


@dataclass
class Message:
    severity: int = 5
    facility: int | None = 1
    sent: str | None = None
    host: str | None = None
    tag: str | None = None
    text: str = ""
    kind: str = "info"
    subject: str | None = None
    state: str | None = None
    protocol: str | None = None
    peer: str | None = None
    vrf: str | None = None
    extra: dict = field(default_factory=dict)


def sanitize(text: str) -> str:
    text = _CONTROL.sub(" ", text).replace("﻿", "").strip()
    text = _SECRET.sub(lambda m: m.group(1) + m.group(2) + "[redacted]", text)
    return text if len(text) <= MAX_TEXT else text[: MAX_TEXT - 1] + "…"


def mask_users(text: str) -> str:
    return _USER.sub(lambda m: m.group(1) + "***", text)


def _structured(rest: str) -> tuple[str, str]:
    """Split RFC 5424 STRUCTURED-DATA from MSG."""
    if rest.startswith("- ") or rest == "-":
        return "", rest[2:]
    depth, i, escaped, quoted = 0, 0, False, False
    while i < len(rest):
        ch = rest[i]
        if escaped:
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == '"' and depth:
            quoted = not quoted
        elif quoted:
            pass
        elif ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth == 0 and (i + 1 == len(rest) or rest[i + 1] == " "):
                return rest[: i + 1], rest[i + 2 :]
        i += 1
    return "", rest


def parse(raw: bytes | str) -> Message:
    text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw
    text = text[:MAX_RAW].rstrip("\r\n\x00")
    msg = Message()
    pri = _PRI.match(text)
    if pri and int(pri.group(1)) <= 191:
        value = int(pri.group(1))
        msg.facility, msg.severity = value // 8, value % 8
        text = text[pri.end() :]
    else:
        msg.facility = None
    line = meraki.parse_line(text)
    if line:
        # Meraki: "1 <epoch> <device> <category> <message>" (not RFC 5424 fields).
        msg.host, msg.tag, body = line
        msg.text = sanitize(body)
        if not meraki.classify(msg):
            classify(msg)
        return msg
    m = _5424.match(text)
    if m:
        msg.sent = None if m["ts"] == "-" else m["ts"]
        msg.host = None if m["host"] == "-" else m["host"]
        msg.tag = None if m["app"] == "-" else m["app"]
        _, body = _structured(m["rest"])
        if m["msgid"] != "-":
            msg.extra["msgid"] = m["msgid"]
        body = body.lstrip("﻿")
    else:
        m = _3164.match(text)
        if m:
            msg.sent = m["ts"]
            msg.host = m["host0"] or m["host"]
            body = m["rest"]
            # "host" may really be the tag ("sw1 Ebra: ..." vs "Ebra: ...").
            if msg.host and msg.host.endswith(":"):
                body, msg.host = msg.host + " " + body, None
        else:
            body = text
        tag = _TAG.match(body)
        if tag and not body.startswith("%"):
            msg.tag = tag["tag"]
            body = body[tag.end() :]
    cisco = _CISCO.search(body)
    if cisco:
        msg.tag = f"{cisco['fac']}-{cisco['sev']}-{cisco['mn']}"
        msg.severity = int(cisco["sev"])
    else:
        junos = _JUNOS.match(body)
        dell = _DELL.search(body)
        if junos:
            msg.tag = (msg.tag + " " if msg.tag else "") + junos["ev"]
        elif dell:
            msg.tag = dell["mn"]
    if msg.host:
        msg.host = msg.host[:120]
    if msg.tag:
        msg.tag = msg.tag[:120]
    msg.text = sanitize(body)
    classify(msg)
    return msg


# ------------------------------------------------------------------ classification

_IFACE = (
    r"(?:(?:TwentyFive|Forty|Hundred|FourHundred|Ten|Two|Five|Fast)?Gig(?:abit)?E(?:thernet)?"
    r"|FastEthernet|Ethernet|Eth|Et|Gi|Te|Fa|Twe|Fo|Hu|Port-channel|port-channel|Po|Vlan|Tunnel|"
    r"Loopback|mgmt|ethernet|ge-|xe-|et-|ae|irb\.|vlan)\s?(?:[\d/.:]*\d)"
    r"|(?:ge|xe|et|mge)-\d+/\d+/\d+(?:\.\d+)?|ae\d+(?:\.\d+)?"
    r"|\b\d+/\d+/\d+\b"
)
IFACE = re.compile(r"(?:Interface |interface |port |ifName |Port |:)?(" + _IFACE + r")")
IP = r"(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]*:[0-9a-fA-F:]+)"

SHORT = (
    ("FourHundredGigE", "FH"),
    ("HundredGigE", "Hu"),
    ("FortyGigabitEthernet", "Fo"),
    ("TwentyFiveGigE", "Twe"),
    ("TenGigabitEthernet", "Te"),
    ("FiveGigabitEthernet", "Fi"),
    ("TwoGigabitEthernet", "Tw"),
    ("GigabitEthernet", "Gi"),
    ("FastEthernet", "Fa"),
    ("Port-channel", "Po"),
    ("port-channel", "Po"),
)


def port_name(name: str) -> str:
    """GigabitEthernet1/0/1 -> Gi1/0/1. Other vendors' names stay as reported."""
    name = name.strip().rstrip(",.:")
    for long, short in SHORT:
        if name.startswith(long):
            return short + name[len(long) :].strip()
    if re.match(r"^Ethernet\d", name):  # NX-OS and EOS
        return "Eth" + name[8:] if "/" in name else "Et" + name[8:]
    return name


def interface(text: str) -> str | None:
    m = IFACE.search(text)
    return port_name(m.group(1)) if m else None


# (kind, pattern). The first match wins. State words decide up/down later.
RULES: list[tuple[str, re.Pattern]] = [
    (k, re.compile(p, re.IGNORECASE))
    for k, p in (
        ("err_disabled", r"err[-_ ]?disable|ERROR_DISABLED|error disabled"),
        ("mac_flap", r"MACFLAP|MAC_MOVE|mac.?flap|is flapping between port|MAC_FLAP"),
        ("duplex_mismatch", r"duplex.?mismatch"),
        (
            # Port security, DHCP snooping, ARP inspection, IP source guard, storm
            # control and 802.1X/MAB failures: something on an access port broke a rule.
            "client_security",
            (
                r"PSECURE_VIOLATION|PORT_SECURITY|port.?security violation|Security violation occurred|"
                r"DHCP_SNOOPING|DHCP(?:v4)?.?snoop|untrusted DHCP|blocked DHCP server|"
                r"DHCP_UNTRUSTED|DAI_FAILED|SW_DAI|ARP.?INSPECTION|Invalid ARPs?|IP_SOURCE_GUARD|\bIPSG\b|"
                r"STORM_CONTROL|storm.?control|packet storm|"
                r"DOT1X-\d-FAIL|MAB-\d-FAIL|AUTHMGR-\d-(?:FAIL|SECURITY_VIOLATION)|SESSION_MGR-\d-FAIL"
            ),
        ),
        (
            "neighbor",
            (
                r"ADJCHANGE|ADJCHG|NBRCHANGE|NBR_?CHANGE|NBRDOWN|NBRUP|NEIGHBOR_STATE_CHANGED|"
                r"BGP_NEIGHBOR|OSPF_NBR|BFD.*(?:DOWN|UP)\b|ISIS.*ADJ|LDP.*NBR|"
                r"\bneighbou?r \S+ .*\b(?:up|down)\b|\bpeer \S+ .*(?:old state|changed state)"
            ),
        ),
        (
            "link",
            (
                r"LINK-\d-UPDOWN|LINEPROTO|IF_DOWN|IF_UP\b|IF_UP:|SNMP_TRAP_LINK_(?:DOWN|UP)|"
                r"IFM_OSTATE_(?:DN|UP)|is now (?:off|on)-line|Link status for interface|"
                r"link (?:is )?(?:down|up)\b|changed state to (?:up|down)|"
                r"Interface \S+ is (?:up|down)"
            ),
        ),
        (
            "hardware",
            (
                r"\bFAN|fan (?:fail|fault|tray)|PS_FAIL|POWER.?SUPPLY|PSU|PWR|\bPOWER-|"
                r"TEMP|temperature|over.?temp|ENVMON|ENVIRONMENT|ENV_|CHASSISD|MODULE.*(?:FAIL|REMOV|OFFLINE|DOWN)|"
                r"module \S+ (?:fail|removed|offline)|TRANSCEIVER|SFF8472|\bSFP\b|optic|DOM_|"
                r"ECC|PARITY|ILPOWER.*(?:FAULT|DENY)|HARDWARE|HW_|ASIC"
            ),
        ),
        (
            "stp_change",
            r"SPANTREE|TOPOTRAP|topology change|\bSTP\b|\bRSTP\b|\bMSTP\b|LOOPGUARD|ROOTGUARD|BPDUGUARD|STP_",
        ),
        (
            "auth_failure",
            (
                r"LOGIN_FAILED|AUTHENTICATION.?FAIL|authentication fail|Login failed|"
                r"invalid user|Failed password|AUTH_FAIL|AAA.*FAIL|access denied"
            ),
        ),
        (
            "config_change",
            (
                r"CONFIG_I\b|CONFIG_I:|UI_COMMIT\b|UI_COMMIT_COMPLETED|configured from|"
                r"commit complete|CONFIG_CHANGE|CFGLOG|config(?:uration)? (?:change|saved)|startup-config"
            ),
        ),
        (
            "resource",
            r"CPUHOG|MALLOCFAIL|out of memory|high cpu|CPU utili[sz]ation|MEMORY",
        ),
        (
            "duplicate_address",
            r"DUPADDR|DUP_(?:VADDR_)?SRC_?IP|duplicate (?:ip )?address|IP conflict|ADDRESS_CONFLICT",
        ),
        (
            "redundancy",
            (
                r"HSRP|STANDBY-\d-STATECHANGE|VRRP|VPC.*(?:PEER|KEEPALIVE)|MLAG|STACKMGR|"
                r"REDUNDANCY|SWITCHOVER|failover"
            ),
        ),
    )
]

HINTS = {
    "port_flap": "The link went down several times. Check the cable, optic and patching, "
    "and the far end's port. Look for CRC or input errors on both sides.",
    "link_down": "A link went down. If this was not planned, check the far end, the cable "
    "or optic, and whether the port was shut.",
    "route_flap": "A routing neighbor keeps dropping. Check the link under it, timers and "
    "MTU, and CPU on both peers.",
    "neighbor_down": "A routing adjacency went down. Check the link, the peer's state and "
    "any recent configuration change.",
    "err_disabled": "The switch shut the port to protect the network (BPDU guard, port "
    "security, storm control or link flap). Fix the cause, then bounce the port.",
    "mac_flap": "One MAC address is seen on two ports. This usually means a loop or a "
    "misconfigured port channel or bridge.",
    "duplex_mismatch": "The two ends disagree on duplex. Set both to auto, or both to the "
    "same fixed speed and duplex.",
    "hardware": "The device reports a hardware or environmental fault (fan, power, "
    "temperature, module or optic). Check the chassis and open a vendor case if it stays.",
    "stp_change": "Spanning tree changed. Frequent changes point to a flapping edge port "
    "without PortFast/edge mode or a loop.",
    "auth_failure": "Failed sign-ins on the device. Many in a short time can mean a wrong "
    "saved password or someone guessing.",
    "config_change": "The device configuration changed. Compare with the latest backup if "
    "this was not expected.",
    "resource": "CPU or memory pressure. Check for broadcast storms, routing churn or a "
    "process leak.",
    "duplicate_address": "Two hosts use the same IP address.",
    "client_security": "A client on an access port broke a security rule (port security, "
    "DHCP snooping, ARP inspection, IP source guard, storm control or 802.1X). See "
    "Security › Suspicious clients.",
    "redundancy": "A first-hop or chassis redundancy state changed (HSRP, VRRP, vPC, MLAG "
    "or stack).",
    "log_spike": "This device is logging much more than usual. Open its messages to see "
    "what changed.",
    "other_error": "The device logged an error. Read the message for details.",
    "device_restart": "The device restarted (SNMP cold or warm start). Check uptime, power "
    "and crash files if this was not planned.",
}
# Kinds a finding is built for (informational kinds are kept but not raised).
NOTABLE = {
    "link_down",
    "neighbor_down",
    "err_disabled",
    "mac_flap",
    "duplex_mismatch",
    "hardware",
    "stp_change",
    "auth_failure",
    "config_change",
    "resource",
    "duplicate_address",
    "client_security",
    "redundancy",
    "other_error",
    "device_restart",
}
KINDS = sorted(
    NOTABLE | {"link_up", "neighbor_up", "info", "port_flap", "route_flap", "log_spike"}
)

_DOWN = re.compile(
    r"\b(?:down|DN\b|off-line|DOWN|Idle|Active|Connect|went DOWN|from FULL to|"
    r"to (?:DOWN|INIT|Init|Down|Idle))\b|LINK_DOWN|OSTATE_DN|IF_DOWN|NBRDOWN",
)
_UP = re.compile(
    r"\b(?:up|UP|on-line|Established|to FULL|to Full|new state Established)\b|LINK_UP|OSTATE_UP|IF_UP|NBRUP"
)


def _neighbor(msg: Message, text: str):
    t = text
    proto = None
    for name, words in (
        ("BGP", ("BGP", "bgp")),
        ("OSPF", ("OSPF", "ospf")),
        ("EIGRP", ("EIGRP", "DUAL", "eigrp")),
        ("IS-IS", ("ISIS", "IS-IS", "isis")),
        ("BFD", ("BFD", "bfd")),
        ("LDP", ("LDP",)),
    ):
        if any(w in (msg.tag or "") or w in t for w in words):
            proto = name
            break
    peer = re.search(r"(?:neighbou?r|Nbr|peer|Neighbor|Adjacency to)\s+" + IP, t)
    if not peer:
        peer = re.search(IP, t)
    vrf = re.search(r"(?:vrf|VRF|instance)\s+([\w.-]+)", t)
    msg.protocol = proto or "Routing"
    msg.peer = peer.group(1) if peer else None
    msg.vrf = (
        vrf.group(1) if vrf and vrf.group(1) not in ("default", "master") else None
    )
    # Junos/EOS: "changed state from Established to Idle", "old state X ... new state Y".
    new = re.search(r"(?:to|new state)\s+(\w+)", t)
    state_word = new.group(1) if new and re.search(r"from|old state", t) else None
    if state_word:
        up = state_word.lower() in ("established", "full")
    elif re.search(r"\b(?:Down|DOWN|down)\b|NBRDOWN|went DOWN|is down", t):
        up = False
    else:
        up = bool(re.search(r"\b(?:Up|UP|up)\b|NBRUP|FULL|Established", t))
    msg.kind = "neighbor_up" if up else "neighbor_down"
    msg.subject = f"{msg.protocol} {msg.peer}" if msg.peer else msg.protocol
    if msg.vrf:
        msg.subject += f" (VRF {msg.vrf})"


def classify(msg: Message) -> Message:
    text = msg.text
    probe = (msg.tag or "") + " " + text
    for kind, pattern in RULES:
        if not pattern.search(probe):
            continue
        if kind == "neighbor":
            _neighbor(msg, text)
        elif kind == "link":
            msg.subject = interface(text)
            if not msg.subject:
                port = re.search(r"\bport (\S+?) is\b", text)
                msg.subject = port.group(1) if port else None
            down = bool(_DOWN.search(probe)) and not re.search(
                r"changed state to up|is up\b|IF_UP|on-line|OSTATE_UP|LINK_UP", probe
            )
            msg.kind = "link_down" if down else "link_up"
            if down and re.search(
                r"administratively|ADMIN_DOWN|admin(?:istratively)? down", probe
            ):
                msg.state = "admin"
            else:
                msg.state = "down" if down else "up"
        else:
            msg.kind = kind
            if kind in (
                "err_disabled",
                "duplex_mismatch",
                "stp_change",
                "client_security",
            ):
                msg.subject = interface(text)
            elif kind == "mac_flap":
                mac = re.search(
                    r"([0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}|(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2})",
                    text,
                )
                msg.subject = mac.group(1).lower() if mac else interface(text)
            elif kind == "hardware":
                part = re.search(
                    r"(\bfan(?: tray)?(?: ?\d[\w/]*)?|power supply ?\S*|PS ?\d+|PSU ?\S*|module \S+|slot \S+|"
                    r"(?:Te|Gi|Eth|Et|xe-|ge-|et-)\S*\d|temperature|sensor \S+)",
                    _CISCO.sub("", text),
                    re.IGNORECASE,
                )
                msg.subject = part.group(1).rstrip(",.:") if part else None
            elif kind == "auth_failure":
                src = re.search(
                    r"(?:from|Source:?|rhost=)\s*(?:host\s*)?['\"]?" + IP, text
                )
                msg.subject = src.group(1) if src else None
        break
    else:
        msg.kind = "other_error" if msg.severity <= 3 else "info"
    # Recoveries are notices even where the platform logs both directions at
    # one level (IOS LINK-3-UPDOWN), so error filters show only the failures.
    if msg.kind in ("link_up", "neighbor_up"):
        msg.severity = max(msg.severity, 5)
    # Severity floors: a fault never shows as informational.
    if (
        msg.kind == "hardware"
        and msg.severity > 3
        and re.search(r"fail|fault|remov|critical|shutdown|alarm", probe, re.IGNORECASE)
    ):
        msg.severity = 3
    return msg


# ------------------------------------------------------------------ SNMP traps

# Trap OID (or prefix ending in '.') -> (name, kind, severity).
TRAPS = {
    "1.3.6.1.6.3.1.1.5.1": ("coldStart", "device_restart", 4),
    "1.3.6.1.6.3.1.1.5.2": ("warmStart", "device_restart", 5),
    "1.3.6.1.6.3.1.1.5.3": ("linkDown", "link_down", 3),
    "1.3.6.1.6.3.1.1.5.4": ("linkUp", "link_up", 5),
    "1.3.6.1.6.3.1.1.5.5": ("authenticationFailure", "auth_failure", 4),
    "1.3.6.1.2.1.15.7.1": ("bgpEstablished", "neighbor_up", 5),
    "1.3.6.1.2.1.15.7.2": ("bgpBackwardTransition", "neighbor_down", 3),
    "1.3.6.1.4.1.9.9.187.0.1": ("cbgpFsmStateChange", "neighbor", 5),
    "1.3.6.1.4.1.9.9.187.0.2": ("cbgpBackwardTransition", "neighbor_down", 3),
    "1.3.6.1.4.1.9.9.187.0.7": ("cbgpPeer2EstablishedNotification", "neighbor_up", 5),
    "1.3.6.1.4.1.9.9.187.0.8": (
        "cbgpPeer2BackwardTransNotification",
        "neighbor_down",
        3,
    ),
    "1.3.6.1.4.1.2636.5.1.1.1.0.1": ("jnxBgpM2Established", "neighbor_up", 5),
    "1.3.6.1.4.1.2636.5.1.1.1.0.2": ("jnxBgpM2BackwardTransition", "neighbor_down", 3),
    "1.3.6.1.4.1.30065.4.1.0.1": ("aristaBgp4V2Established", "neighbor_up", 5),
    "1.3.6.1.4.1.30065.4.1.0.2": ("aristaBgp4V2BackwardTransition", "neighbor_down", 3),
    "1.3.6.1.2.1.14.16.2.2": ("ospfNbrStateChange", "neighbor", 5),
    "1.3.6.1.2.1.14.16.2.3": ("ospfVirtNbrStateChange", "neighbor", 5),
    "1.3.6.1.2.1.17.0.1": ("newRoot", "stp_change", 4),
    "1.3.6.1.2.1.17.0.2": ("topologyChange", "stp_change", 5),
    "1.3.6.1.4.1.9.9.13.3.0.": ("ciscoEnvMon", "hardware", 2),
    "1.3.6.1.4.1.9.9.91.2.0.1": ("entSensorThresholdNotification", "hardware", 3),
    "1.3.6.1.4.1.9.9.117.2.0.": ("cefcFRU", "hardware", 3),
    "1.3.6.1.4.1.9.9.43.2.0.1": ("ciscoConfigManEvent", "config_change", 5),
    "1.3.6.1.4.1.9.9.548.0.1.1": ("cErrDisableInterfaceEventRev1", "err_disabled", 4),
    "1.3.6.1.4.1.9.9.215.2.0.": ("cmnMacChange", "info", 6),
    "1.3.6.1.4.1.2636.4.1.": ("jnxChassisAlarm", "hardware", 2),
    "1.3.6.1.4.1.2636.4.2.": ("jnxChassisClear", "info", 5),
    "1.3.6.1.4.1.2636.4.5.0.1": ("jnxCmCfgChange", "config_change", 5),
    "1.3.6.1.2.1.131.0.1": ("entStateOperEnabled", "info", 5),
    "1.3.6.1.2.1.131.0.2": ("entStateOperDisabled", "hardware", 3),
    "1.3.6.1.2.1.47.2.0.1": ("entConfigChange", "info", 6),
    "1.3.6.1.2.1.105.0.1": ("pethPsePortOnOffNotification", "info", 5),
    "1.3.6.1.2.1.105.0.2": ("pethMainPowerUsageOnNotification", "hardware", 4),
}
# Varbind OID prefixes worth naming in the message text.
VARS: tuple[tuple[str, str], ...] = (
    ("1.3.6.1.2.1.31.1.1.1.1.", "ifName"),
    ("1.3.6.1.2.1.2.2.1.2.", "ifDescr"),
    ("1.3.6.1.2.1.2.2.1.1.", "ifIndex"),
    ("1.3.6.1.2.1.2.2.1.7.", "ifAdminStatus"),
    ("1.3.6.1.2.1.2.2.1.8.", "ifOperStatus"),
    ("1.3.6.1.2.1.31.1.1.1.18.", "ifAlias"),
    ("1.3.6.1.2.1.15.3.1.14.", "bgpPeerLastError"),
    ("1.3.6.1.2.1.15.3.1.2.", "bgpPeerState"),
    ("1.3.6.1.2.1.15.3.1.7.", "bgpPeerRemoteAddr"),
    ("1.3.6.1.4.1.9.9.187.1.2.5.1.3.", "cbgpPeer2State"),
    ("1.3.6.1.2.1.14.10.1.6.", "ospfNbrState"),
    ("1.3.6.1.2.1.14.10.1.1.", "ospfNbrIpAddr"),
    ("1.3.6.1.2.1.14.10.1.3.", "ospfNbrRtrId"),
    ("1.3.6.1.4.1.9.9.13.1.", "ciscoEnvMon"),
    ("1.3.6.1.4.1.2636.3.1.", "jnxContents"),
    ("1.3.6.1.2.1.47.1.1.1.1.7.", "entPhysicalName"),
    ("1.3.6.1.2.1.47.1.1.1.1.2.", "entPhysicalDescr"),
    ("1.3.6.1.4.1.9.9.548.1.3.1.1.2.", "cErrDisableIfStatusCause"),
)
STATES = {
    "ifAdminStatus": {1: "up", 2: "down", 3: "testing"},
    "ifOperStatus": {
        1: "up",
        2: "down",
        3: "testing",
        5: "dormant",
        7: "lowerLayerDown",
    },
    "bgpPeerState": {
        1: "idle",
        2: "connect",
        3: "active",
        4: "opensent",
        5: "openconfirm",
        6: "established",
    },
    "cbgpPeer2State": {
        1: "idle",
        2: "connect",
        3: "active",
        4: "opensent",
        5: "openconfirm",
        6: "established",
    },
    "ospfNbrState": {
        1: "down",
        2: "attempt",
        3: "init",
        4: "twoWay",
        5: "exchangeStart",
        6: "exchange",
        7: "loading",
        8: "full",
    },
}


TRAPS.update(meraki.TRAPS)
VARS = VARS + meraki.VARS


def _trap_info(oid: str):
    if oid in TRAPS:
        return TRAPS[oid]
    for prefix, info in TRAPS.items():
        if prefix.endswith(".") and oid.startswith(prefix):
            return info
    return None


def _ip_suffix(oid: str, prefix: str) -> str | None:
    rest = oid[len(prefix) :].split(".")
    if len(rest) >= 4 and all(p.isdigit() and int(p) < 256 for p in rest[:4]):
        # BGP4-V2 tables index by type, length, then the address.
        if len(rest) >= 6 and rest[0] in ("1", "2") and rest[1] == "4":
            rest = rest[2:]
        return ".".join(rest[:4])
    return None


def trap_message(trap: dict) -> Message:
    """An SNMPv3 trap decoded at the connector, as a classified message."""
    oid = str(trap.get("oid") or "")[:200]
    info = _trap_info(oid)
    name, kind, severity = info or (oid, "info", 5)
    msg = Message(severity=severity, facility=None, tag="SNMP " + name)
    named: dict[str, object] = {}
    parts = []
    peer = None
    for item in (trap.get("vars") or [])[:40]:
        if not isinstance(item, (list, tuple)) or len(item) != 3:
            continue
        var, _, value = item
        var = str(var)[:200]
        label = next((lbl for prefix, lbl in VARS if var.startswith(prefix)), None)
        if label in (
            "bgpPeerState",
            "bgpPeerRemoteAddr",
            "bgpPeerLastError",
            "cbgpPeer2State",
            "ospfNbrState",
            "ospfNbrIpAddr",
        ):
            prefix = next(p for p, lbl in VARS if lbl == label)
            peer = peer or _ip_suffix(var, prefix)
        if label in STATES and isinstance(value, int):
            value = STATES[label].get(value, value)
        if label == "bgpPeerRemoteAddr" and isinstance(value, str) and not peer:
            peer = value
        if label in meraki.PRIVATE:
            value = "***"
        elif label == "devMac":
            value = meraki.trap_mac(value) or value
        if label:
            named.setdefault(label, value)
        parts.append(f"{label or var}={value}")
    msg.text = sanitize(f"{name}: " + " ".join(parts))
    if meraki.is_trap(oid):
        return _meraki_trap(msg, kind, named)
    if kind in ("link_down", "link_up"):
        port = named.get("ifName") or named.get("ifDescr")
        msg.subject = (
            port_name(str(port))
            if port
            else (f"ifIndex {named['ifIndex']}" if "ifIndex" in named else None)
        )
        msg.kind = kind
        msg.state = (
            "admin"
            if named.get("ifAdminStatus") == "down"
            else ("down" if kind == "link_down" else "up")
        )
    elif kind in ("neighbor", "neighbor_up", "neighbor_down"):
        state = (
            named.get("ospfNbrState")
            or named.get("bgpPeerState")
            or named.get("cbgpPeer2State")
        )
        up = kind == "neighbor_up" or (
            kind == "neighbor" and state in ("full", "established")
        )
        if kind == "neighbor" and state not in (
            "full",
            "established",
            "down",
            "idle",
            None,
        ):
            msg.kind = "info"  # intermediate state changes
        else:
            msg.kind = "neighbor_up" if up else "neighbor_down"
            msg.severity = 5 if up else 3
        msg.protocol = "OSPF" if "ospf" in name.lower() else "BGP"
        msg.peer = peer or (
            str(named["ospfNbrIpAddr"]) if "ospfNbrIpAddr" in named else None
        )
        msg.subject = f"{msg.protocol} {msg.peer}" if msg.peer else msg.protocol
    elif kind == "err_disabled":
        msg.kind = kind
        port = named.get("ifName") or named.get("ifDescr")
        msg.subject = port_name(str(port)) if port else None
    elif kind == "hardware":
        msg.kind = kind
        part = (
            named.get("entPhysicalName")
            or named.get("jnxContents")
            or named.get("entPhysicalDescr")
        )
        msg.subject = str(part)[:120] if part else name
    else:
        msg.kind = kind
        if info is None:
            classify(msg)
    return msg


def _meraki_trap(msg: Message, kind: str, named: dict) -> Message:
    """A MERAKI-CLOUD-CONTROLLER-MIB notification from the Meraki cloud."""
    msg.kind = kind
    port = named.get("devInterfaceDescription") or named.get("portNumber")
    if kind in ("link_down", "link_up", "err_disabled") or (
        kind == "hardware" and port
    ):
        if port is not None:
            number = re.search(r"(\d+(?:[/_]\S+)?)\s*$", str(port))
            msg.subject = f"Port {number[1]}" if number else str(port)[:60]
        if kind in ("link_down", "link_up"):
            msg.state = "down" if kind == "link_down" else "up"
    elif kind == "neighbor":
        up = str(named.get("devStatus", "")).lower() in ("1", "up", "true", "online")
        msg.kind = "neighbor_up" if up else "neighbor_down"
        msg.severity = 5 if up else 3
        msg.protocol = "Auto VPN"
        msg.peer = str(named.get("vpnPeer") or "")[:64] or None
        msg.subject = f"Auto VPN {msg.peer}" if msg.peer else "Auto VPN"
    elif kind == "hardware":
        supply = named.get("powerSupplyNum")
        msg.subject = f"power supply {supply}" if supply is not None else None
    elif kind == "redundancy":
        msg.subject = str(named.get("devInterfaceName") or "")[:60] or None
    elif kind in ("duplicate_address", "client_security"):
        msg.subject = str(named.get("devLanIp") or "")[:60] or None
    return msg


# ------------------------------------------------------------------ device lookup


class Directory:
    """Source address -> enrolled device, refreshed every 30 seconds."""

    def __init__(self, scope_sql: str, **params):
        self.sql = scope_sql
        self.params = params
        self.loaded = 0.0
        self.map: dict[str, dict] = {}
        self.meraki: dict | None = None

    def lookup(self, c, source: str):
        self.refresh(c)
        return self.map.get(source)

    def refresh(self, c):
        if time.time() - self.loaded > 30:
            rows = run(c, self.sql, **self.params).mappings()
            # A Meraki device carries its serial after an address used twice (meraki.py).
            self.map = {}
            for r in sorted(rows, key=lambda r: "/" not in r["address"]):
                self.map[r["address"].partition("/")[0]] = dict(r)
            self.meraki = None
            self.loaded = time.time()

    def meraki_device(self, c, named: dict):
        """The device a Meraki cloud trap is about: the MS or MX by devMac, else the
        organization by organizationName. Traps come from the Meraki cloud, so the
        sender address says nothing; the SNMPv3 user checked at the connector does."""
        self.refresh(c)
        if self.meraki is None and self.params.get("t"):
            self.meraki = {"mac": {}, "org": {}}
            for r in run(
                c,
                """SELECT id,tenant,site,address,name,platform,latest FROM devices
                WHERE tenant=:t AND platform IN ('meraki','meraki-ms','meraki-mx')""",
                t=self.params["t"],
            ).mappings():
                try:
                    latest = json.loads(r["latest"] or "{}")
                except ValueError:
                    latest = {}
                row = {k: r[k] for k in ("id", "tenant", "site", "address", "name")}
                if r["platform"] == "meraki":
                    name = str((latest.get("meraki") or {}).get("organization") or "")
                    self.meraki["org"].setdefault(name.lower(), row)
                else:
                    mac = (latest.get("meraki_member") or {}).get("mac")
                    if mac:
                        self.meraki["mac"][mac] = row
        if not self.meraki:
            return None
        mac = meraki.trap_mac(named.get("devMac"))
        if mac and mac in self.meraki["mac"]:
            return self.meraki["mac"][mac]
        org = str(named.get("organizationName") or "").lower()
        if org in self.meraki["org"]:
            return self.meraki["org"][org]
        if len(self.meraki["org"]) == 1 and not org:
            return next(iter(self.meraki["org"].values()))
        return None


def site_directory(remote):
    # Meraki MS and MX are children of their organization, and send their own syslog.
    return Directory(
        """SELECT id,tenant,site,address,name FROM devices
        WHERE tenant=:t AND site=:s AND (parent IS NULL OR platform IN ('meraki-ms','meraki-mx'))""",
        t=remote["tenant"],
        s=remote["site"],
    )


# ------------------------------------------------------------------ storage


def _valid_source(source) -> str | None:
    try:
        return str(ipaddress.ip_address(str(source).split("%")[0]))
    except ValueError:
        return None


def store(c, records, directory: Directory, receiver: str, allowed=None) -> dict:
    """Parse and keep messages from enrolled devices. Returns counters.

    ``records`` are dicts {source, raw, transport, received}. ``allowed`` is an
    optional check(address) used for connector sites (site management ranges).
    """
    unknown: dict[str, dict] = {}
    kept, rows, feed = 0, [], []
    stamp_now = now()
    for record in records:
        source = _valid_source(record.get("source"))
        raw = record.get("raw")
        if not source or not (
            isinstance(raw, (str, bytes)) or isinstance(record.get("trap"), dict)
        ):
            continue
        transport = (
            record.get("transport") if record.get("transport") in TRANSPORTS else "udp"
        )
        received = log_spool.arrived(record, stamp_now)
        device = directory.lookup(c, source)
        if device and allowed is not None and not allowed(source):
            device = None
        trap = record.get("trap")
        if not device and isinstance(trap, dict) and meraki.is_trap(trap.get("oid")):
            device = directory.meraki_device(c, meraki.trap_fields(trap))
        msg = (
            trap_message(record["trap"])
            if isinstance(record.get("trap"), dict)
            else parse(raw)
        )
        if not device:
            entry = unknown.setdefault(source, {"count": 0, "host": msg.host})
            entry["count"] += 1
            continue
        rows.append(
            {
                "id": secrets.token_hex(10),
                "tenant": device["tenant"],
                "site": device["site"],
                "device": device["id"],
                "stamp": received,
                "sent": (msg.sent or "")[:40] or None,
                "source": source,
                "host": msg.host,
                "facility": msg.facility,
                "severity": msg.severity,
                "tag": msg.tag,
                "kind": msg.kind,
                "subject": (msg.subject or "")[:120] or None,
                "message": msg.text,
                "transport": transport,
                "via": receiver[:64],
            }
        )
        feed.append((device, msg, received, record.get("late") is True))
        if isinstance(raw, str) and radius_logs.QUICK.search(raw):
            # 802.1X and MAC sign-ins and RADIUS servers that stopped answering.
            radius_auth.from_switch(c, device, raw, received)
        kept += 1
    if rows:
        from sqlalchemy import text

        c.execute(
            text(
                """INSERT INTO syslog_messages(id,tenant,site,device,stamp,sent,source,host,facility,
                severity,tag,kind,subject,message,transport,via) VALUES(:id,:tenant,:site,:device,
                :stamp,:sent,:source,:host,:facility,:severity,:tag,:kind,:subject,:message,
                :transport,:via)"""
            ),
            rows,
        )
    for source, entry in unknown.items():
        _unknown(c, receiver, source, entry, directory)
    for device, msg, stamp, late in feed:
        _feed_issues(c, device, msg, stamp, late)
    return {"kept": kept, "unknown": sum(e["count"] for e in unknown.values())}


def _unknown(c, receiver, source, entry, directory):
    scope = directory.params
    updated = run(
        c,
        """UPDATE syslog_senders SET last_seen=:t,count=count+:n,host=COALESCE(:h,host)
        WHERE receiver=:r AND source=:s""",
        t=now(),
        n=entry["count"],
        h=entry["host"],
        r=receiver,
        s=source,
    ).rowcount
    if not updated:
        run(
            c,
            """INSERT INTO syslog_senders(receiver,source,tenant,site,first_seen,last_seen,count,host)
            VALUES(:r,:s,:tenant,:site,:t,:t,:n,:h)""",
            r=receiver,
            s=source,
            tenant=scope.get("t"),
            site=scope.get("s"),
            t=now(),
            n=entry["count"],
            h=entry["host"],
        )
        events.emit(
            "syslog.sender.unknown",
            "Syslog from an address that is not an enrolled device. Its messages are not kept.",
            source=source,
            receiver=receiver,
            host=entry["host"],
        )


def _feed_issues(c, device, msg: Message, stamp, late=False):
    """Hand transitions to the issues dashboard. Never fails the syslog write."""
    if late and msg.kind != "config_change":
        # From an outage. Polls have looked at the device since: a port that went down
        # then must not open an issue now.
        return
    if msg.kind == "config_change":
        import backups

        # Capture soon, so the version is close to the change and its author.
        backups.changed(c, device["id"])
    if issues is None:
        return
    calls: list[tuple[str, tuple, dict]] = []
    reason = msg.text[:200]
    if msg.kind in ("link_down", "link_up") and msg.subject:
        calls.append(
            (
                "port_event",
                (c, device["id"], msg.subject, msg.state or "down", stamp, "syslog"),
                {"reason": reason},
            )
        )
    elif msg.kind == "err_disabled" and msg.subject:
        calls.append(
            (
                "port_event",
                (c, device["id"], msg.subject, "err", stamp, "syslog"),
                {"reason": reason},
            )
        )
    elif msg.kind in ("neighbor_down", "neighbor_up") and msg.peer:
        name = getattr(issues, "neighbor_name", None)
        subject = name(msg.protocol, msg.peer, msg.vrf) if name else msg.subject
        calls.append(
            (
                "neighbor_event",
                (c, device["id"], subject, msg.kind == "neighbor_up", stamp, "syslog"),
                {},
            )
        )
    elif msg.kind in ("hardware", "mac_flap") and msg.severity <= 4:
        calls.append(
            (
                "open_issue",
                (
                    c,
                    device["id"],
                    msg.kind,
                    msg.subject or msg.tag or msg.kind,
                    stamp,
                    "syslog",
                ),
                {
                    "detail": reason,
                    "severity": "critical" if msg.severity <= 2 else "warning",
                },
            )
        )
    for name, args, kwargs in calls:
        method = getattr(issues, name, None)
        if method is None:
            continue
        try:
            with c.begin_nested():
                method(*args, **kwargs)
        except Exception:  # noqa: BLE001 - the dashboard is best effort
            events.emit(
                "system.task.failed",
                "Syslog event could not be passed to the issues dashboard.",
                task="issues." + name,
            )


def prune(c, days=None):
    days = days or history.days("syslog")
    run(
        c, "DELETE FROM syslog_messages WHERE stamp<:cut", cut=int(now() - days * 86400)
    )
    run(c, "DELETE FROM syslog_senders WHERE last_seen<:cut", cut=now() - 7 * 86400)


def receiver_status(c, name, status, tenant=None, site=None):
    import json

    run(c, "DELETE FROM syslog_receivers WHERE name=:n", n=name)
    run(
        c,
        "INSERT INTO syslog_receivers(name,tenant,site,status,updated) VALUES(:n,:t,:s,:x,:u)",
        n=name,
        t=tenant,
        s=site,
        x=json.dumps(status)[:16000],
        u=now(),
    )


# ------------------------------------------------------------------ reading


def _where(user, site, device):
    if site and user["scope"] and site != user["scope"]:
        raise HTTPException(403, "Site unavailable")
    return (
        (
            "m.tenant=:tenant AND (:scope='' OR m.site=:scope) AND (:site='' OR m.site=:site)"
            " AND (:device='' OR m.device=:device)"
        ),
        {
            "tenant": user["tenant"],
            "scope": user["scope"],
            "site": site or "",
            "device": device or "",
        },
    )


def messages(
    user,
    *,
    site="",
    device="",
    severity=7,
    kind="",
    search="",
    hours=24,
    before=0,
    limit=200,
):
    where, params = _where(user, site, device)
    severity = max(0, min(int(severity), 7))
    since = now() - max(1, min(int(hours), 24 * 400)) * 3600
    term = search.strip()[:120]
    limit = max(1, min(int(limit), 1000))
    # Viewers see "***" for a user name, so a search must not find it either: each hit
    # is compared once more with what they are shown.
    full = user["role"] == "admin"
    out = []
    with db.engine.connect().execution_options(stream_results=True) as c:
        rows = run(
            c,
            f"""SELECT m.id,m.stamp,m.sent,m.site,m.device,d.name AS device_name,m.source,m.host,
            m.facility,m.severity,m.tag,m.kind,m.subject,m.message,m.transport,m.via
            FROM syslog_messages m LEFT JOIN devices d ON d.id=m.device
            WHERE {where} AND m.severity<=:sev AND m.stamp>=:since
            AND (:before=0 OR m.stamp<:before) AND (:kind='' OR m.kind=:kind)
            AND (:term='' OR LOWER(m.message) LIKE :like ESCAPE '\\'
                 OR LOWER(COALESCE(m.tag,'')) LIKE :like ESCAPE '\\'
                 OR LOWER(COALESCE(m.subject,'')) LIKE :like ESCAPE '\\')
            ORDER BY m.stamp DESC, m.id DESC {"LIMIT :limit" if full else ""}""",
            sev=severity,
            since=since,
            before=int(before or 0),
            kind=kind if kind in KINDS else "",
            term=term,
            like=db.like(term),
            **({"limit": limit} if full else {}),
            **params,
        )
        for r in rows.mappings():
            item = dict(r)
            if not full:
                item["message"] = mask_users(item["message"])
                shown = (item["message"], item["tag"], item["subject"])
                if term and not any(term.lower() in (x or "").lower() for x in shown):
                    continue
            out.append(item)
            if len(out) >= limit:
                rows.close()
                break
    return {"messages": out, "severities": SEVERITIES, "kinds": KINDS}


def summary(user, *, site="", hours=24):
    """Counts, a timeline and findings for the window."""
    where, params = _where(user, site, "")
    hours = max(1, min(int(hours), 24 * 400))
    end = now()
    since = end - hours * 3600
    with db.engine.connect() as c:
        by_sev = {
            int(s): n
            for s, n in run(
                c,
                f"SELECT m.severity,COUNT(*) FROM syslog_messages m WHERE {where} AND m.stamp>=:since GROUP BY m.severity",
                since=since,
                **params,
            )
        }
        by_kind = dict(
            run(
                c,
                f"SELECT m.kind,COUNT(*) FROM syslog_messages m WHERE {where} AND m.stamp>=:since GROUP BY m.kind",
                since=since,
                **params,
            ).all()
        )
        bucket = 86400 if hours > 720 else 3600 if hours > 6 else 600
        timeline: dict[int, list[int]] = {}
        for slot, sev, n in run(
            c,
            f"""SELECT (m.stamp/:b)*:b AS slot, CASE WHEN m.severity<=3 THEN 0 WHEN m.severity=4 THEN 1 ELSE 2 END AS tier,
            COUNT(*) FROM syslog_messages m WHERE {where} AND m.stamp>=:since GROUP BY slot,tier""",
            b=bucket,
            since=since,
            **params,
        ):
            timeline.setdefault(int(slot), [0, 0, 0])[int(sev)] += n
        devices = [
            dict(r)
            for r in run(
                c,
                f"""SELECT m.device,d.name,m.site,COUNT(*) AS total,
                SUM(CASE WHEN m.severity<=3 THEN 1 ELSE 0 END) AS errors,
                SUM(CASE WHEN m.severity=4 THEN 1 ELSE 0 END) AS warnings, MAX(m.stamp) AS last
                FROM syslog_messages m LEFT JOIN devices d ON d.id=m.device
                WHERE {where} AND m.stamp>=:since GROUP BY m.device,d.name,m.site
                ORDER BY errors DESC, warnings DESC, total DESC LIMIT 15""",
                since=since,
                **params,
            ).mappings()
        ]
        groups = [
            dict(r)
            for r in run(
                c,
                f"""SELECT m.device,d.name,m.site,m.kind,m.subject,COUNT(*) AS count,MIN(m.stamp) AS first,
                MAX(m.stamp) AS last, MIN(m.severity) AS severity
                FROM syslog_messages m LEFT JOIN devices d ON d.id=m.device
                WHERE {where} AND m.stamp>=:since AND (m.kind IN ({",".join(f"'{k}'" for k in sorted(NOTABLE))}))
                GROUP BY m.device,d.name,m.site,m.kind,m.subject ORDER BY MAX(m.stamp) DESC LIMIT 300""",
                since=since,
                **params,
            ).mappings()
        ]
        findings = []
        for g in groups:
            kind = g["kind"]
            if kind in ("other_error",) and g["count"] < 1:
                continue
            if (
                kind == "link_down"
                and g["count"] >= 3
                and g["last"] - g["first"] <= 3600
            ):
                kind = "port_flap"
            elif (
                kind == "neighbor_down"
                and g["count"] >= 3
                and g["last"] - g["first"] <= 3600
            ):
                kind = "route_flap"
            if kind in ("config_change",) and g["severity"] > 4:
                tone = "info"
            elif (
                g["severity"] <= 2
                or kind in ("port_flap", "route_flap", "mac_flap", "err_disabled")
                or (kind == "hardware" and g["severity"] <= 3)
            ):
                tone = "critical"
            elif g["severity"] <= 4 or kind in NOTABLE - {
                "config_change",
                "auth_failure",
            }:
                tone = "warning"
            else:
                tone = "info"
            if kind == "auth_failure" and g["count"] >= 10:
                tone = "warning"
            latest = run(
                c,
                """SELECT message,tag FROM syslog_messages WHERE device IS NOT DISTINCT FROM :d AND kind=:k
                AND subject IS NOT DISTINCT FROM :s AND stamp>=:since ORDER BY stamp DESC LIMIT 1""",
                d=g["device"],
                k=g["kind"],
                s=g["subject"],
                since=since,
            ).first()
            text = latest[0] if latest else ""
            if user["role"] != "admin":
                text = mask_users(text)
            findings.append(
                {
                    **g,
                    "kind": kind,
                    "tone": tone,
                    "hint": HINTS.get(kind, ""),
                    "example": text,
                    "tag": latest[1] if latest else None,
                }
            )
        # Spikes: last hour well above the device's usual hourly rate.
        for r in run(
            c,
            f"""SELECT m.device,d.name,m.site,
            SUM(CASE WHEN m.stamp>=:hour THEN 1 ELSE 0 END) AS recent,
            SUM(CASE WHEN m.stamp<:hour THEN 1 ELSE 0 END) AS earlier
            FROM syslog_messages m LEFT JOIN devices d ON d.id=m.device
            WHERE {where} AND m.stamp>=:day AND m.severity<=4 GROUP BY m.device,d.name,m.site""",
            hour=end - 3600,
            day=end - 86400,
            **params,
        ).mappings():
            usual = (r["earlier"] or 0) / 23
            if (r["recent"] or 0) >= 20 and r["recent"] >= 4 * max(usual, 1):
                findings.append(
                    {
                        "device": r["device"],
                        "name": r["name"],
                        "site": r["site"],
                        "kind": "log_spike",
                        "subject": None,
                        "count": r["recent"],
                        "first": end - 3600,
                        "last": end,
                        "severity": 4,
                        "tone": "warning",
                        "hint": HINTS["log_spike"],
                        "example": f"{r['recent']} warnings or errors in the last hour, usually about {usual:.0f}.",
                        "tag": None,
                    }
                )
    order = {"critical": 0, "warning": 1, "info": 2}
    findings.sort(key=lambda f: (order[f["tone"]], -f["last"]))
    return {
        "hours": hours,
        "total": sum(by_sev.values()),
        "severity": {SEVERITIES[k]: v for k, v in sorted(by_sev.items())},
        "kinds": by_kind,
        "timeline": [
            {"at": k, "errors": v[0], "warnings": v[1], "other": v[2]}
            for k, v in sorted(timeline.items())
        ],
        "bucket": bucket,
        "devices": devices,
        "findings": findings[:150],
        "hints": HINTS,
    }


def status(user):
    """Site receivers (connectors), their certificates and unknown senders (admins)."""
    import json

    from tenancy import require_admin

    require_admin(user)
    with db.engine.connect() as c:
        receivers = []
        for r in run(
            c,
            """SELECT r.name,r.site,r.status,r.updated,k.name AS connector
            FROM syslog_receivers r LEFT JOIN site_connectors k ON k.id=r.name
            WHERE r.tenant=:tenant AND (:scope='' OR r.site=:scope) ORDER BY r.site,k.name""",
            tenant=user["tenant"],
            scope=user["scope"],
        ).mappings():
            item = dict(r)
            item["status"] = json.loads(item["status"] or "{}")
            receivers.append(item)
        senders = [
            dict(r)
            for r in run(
                c,
                """SELECT receiver,source,site,first_seen,last_seen,count,host FROM syslog_senders
                WHERE tenant=:tenant AND (:scope='' OR site=:scope)
                ORDER BY last_seen DESC LIMIT 100""",
                tenant=user["tenant"],
                scope=user["scope"],
            ).mappings()
        ]
    return {
        "receivers": receivers,
        "unknown": senders,
        "retention_days": int(history.days("syslog")),
        "snmp": snmp_sites(user),
    }


# ------------------------------------------------------------------ SNMPv3 credentials


class SnmpSettings(BaseModel):
    """Per-site SNMPv3 trap user. The connector at the site checks traps with it."""

    site: str = Field(min_length=1, max_length=80)
    enabled: bool = True
    username: str = Field(default="stratum", pattern=r"^[\w.@-]{1,32}$")
    auth: Literal["sha", "sha224", "sha256", "sha384", "sha512"] = "sha"
    priv: Literal["aes"] = "aes"
    auth_password: SecretStr | None = Field(default=None, min_length=8, max_length=128)
    priv_password: SecretStr | None = Field(default=None, min_length=8, max_length=128)


def snmp_sites(user):
    with db.engine.connect() as c:
        return {
            r["site"]: {
                "username": r["username"],
                "auth": r["auth"],
                "priv": r["priv"],
                "updated": r["updated"],
            }
            for r in run(
                c,
                """SELECT site,username,auth,priv,updated FROM snmp_credentials
                WHERE tenant=:tenant AND (:scope='' OR site=:scope)""",
                tenant=user["tenant"],
                scope=user["scope"],
            ).mappings()
        }


def save_snmp(user, data: SnmpSettings):
    import json

    from tenancy import audit, require_admin

    require_admin(user)
    if user["scope"] and data.site != user["scope"]:
        raise HTTPException(403, "Site unavailable")
    with db.engine.begin() as c:
        if not run(
            c,
            "SELECT 1 FROM sites WHERE tenant=:t AND name=:s",
            t=user["tenant"],
            s=data.site,
        ).first():
            raise HTTPException(404, "Site unavailable")
        if run(
            c,
            """SELECT 1 FROM snmp_credentials WHERE tenant=:t AND site=:s
            AND pending IS NOT NULL""",
            t=user["tenant"],
            s=data.site,
        ).first():
            raise HTTPException(
                409,
                "The switches of this site are changing to new SNMP secrets. Finish that "
                "under Configuration › Switch passwords first.",
            )
        run(
            c,
            "DELETE FROM snmp_credentials WHERE tenant=:t AND site=:s",
            t=user["tenant"],
            s=data.site,
        )
        if data.enabled:
            if not data.auth_password or not data.priv_password:
                raise HTTPException(
                    422,
                    "Enter the authentication and privacy secrets set on the switches.",
                )
            auth_secret = data.auth_password.get_secret_value()
            priv_secret = data.priv_password.get_secret_value()
            if auth_secret == priv_secret:
                raise HTTPException(
                    422, "Use different authentication and privacy secrets."
                )
            secret = db.vault().encrypt(json.dumps([auth_secret, priv_secret]).encode())
            run(
                c,
                """INSERT INTO snmp_credentials(tenant,site,username,auth,priv,secret,updated)
                VALUES(:t,:s,:u,:a,:p,:x,:now)""",
                t=user["tenant"],
                s=data.site,
                u=data.username,
                a=data.auth,
                p=data.priv,
                x=secret.decode(),
                now=now(),
            )
        audit(
            c,
            user,
            "SNMPv3 trap user " + ("set" if data.enabled else "removed"),
            data.username,
            data.site,
        )
    return {"saved": True}


SERVER_SIDE = "server"


def snmp_config(c, remote) -> dict:
    """The site's trap user with its secrets (or none) and a digest of them, for the
    server's own use: they are never sent to a connector."""
    import hashlib
    import json

    row = (
        run(
            c,
            """SELECT username,auth,priv,secret,pending,updated FROM snmp_credentials
            WHERE tenant=:t AND site=:s""",
            t=remote["tenant"],
            s=remote["site"],
        )
        .mappings()
        .first()
    )
    config: dict = {}
    if row:
        auth_secret, priv_secret = json.loads(
            db.vault().decrypt(row["secret"].encode())
        )
        config = {
            "username": row["username"],
            "auth": row["auth"],
            "priv": row["priv"],
            "auth_password": auth_secret,
            "priv_password": priv_secret,
        }
        if row["pending"]:
            # The site's switches are changing to new secrets (credential_rotation.py):
            # both pairs are good until the last one has.
            auth_secret, priv_secret = json.loads(
                db.vault().decrypt(row["pending"].encode())
            )
            config["next"] = {
                "auth_password": auth_secret,
                "priv_password": priv_secret,
            }
    marker = json.dumps(
        [row["username"], row["auth"], row["priv"], row["secret"]]
        + ([row["pending"]] if row["pending"] else [])
        if row
        else []
    )
    config["digest"] = hashlib.sha256(marker.encode()).hexdigest()[:32]
    return config


_directories: dict[str, Directory] = {}


class Traps:
    """Decodes the traps one connector passes on. Kept between exchanges: it knows
    each switch's clock."""

    def __init__(self):
        self.receiver = snmp_trap.Receiver()
        self.digest = None

    def configure(self, config):
        if config["digest"] == self.digest:
            return
        self.digest = config["digest"]
        user = {k: v for k, v in config.items() if k not in ("digest", "next")}
        try:
            self.receiver.credentials = snmp_trap.Credentials.load(user or None)
            pair = config.get("next")
            self.receiver.next = snmp_trap.Credentials.load(pair and {**user, **pair})
        except (ValueError, KeyError, TypeError):
            self.receiver.credentials = self.receiver.next = None

    def open(self, record, tally):
        """The record with its trap decoded, or None."""
        source, reason = str(record.get("source"))[:45], None
        try:
            data = base64.b64decode(record["sealed"], validate=True)
            if self.receiver.credentials is None:
                raise snmp_trap.Refused("credentials not set")
            received = record.get("received")
            trap = self.receiver.decode(
                data, received if type(received) is int else now()
            )
        except snmp_trap.Refused as why:
            reason = "SNMP " + str(why)
        except Exception:  # noqa: BLE001 - whatever a site sent, the others go on
            reason = "SNMP malformed"
        tally.heard("snmp", source, reason)
        if reason:
            return None
        return {**{k: v for k, v in record.items() if k != "sealed"}, "trap": trap}


_traps: dict[str, Traps] = {}


def open_traps(c, remote, records, late=False) -> list:
    """Decode the SNMPv3 traps among a connector's records (site_receiver.py)."""
    if not any(isinstance(r, dict) and "sealed" in r for r in records):
        return records
    traps = _traps.setdefault(remote["id"] + ("/late" if late else ""), Traps())
    traps.configure(snmp_config(c, remote))
    tally = hub_traffic.tally(remote["id"])
    out = []
    for record in records:
        if isinstance(record, dict) and "sealed" in record:
            record = traps.open(record, tally)
        if record is not None:
            out.append(record)
    return out


def accept_late(c, remote, records, allowed):
    """Records a connector kept on disk during an outage, oldest first. They go where
    live ones go, with the time they arrived at the site."""
    # The switches' clocks are followed apart: these are older than the live traps.
    records = open_traps(c, remote, records, late=True)
    records = firewall_logs.split(c, remote, records)
    records = radius_auth.split(c, remote, records)
    if records:
        store(
            c,
            records,
            site_directory(remote),
            remote["id"],
            allowed=lambda address: allowed(remote, address),
        )


def accept_from_site(c, remote, message, allowed) -> dict:
    """Records and listener status a connector sent with its exchange.

    Returns extra replies for the connector."""
    import json

    replies = {}
    records = message.get("syslog")
    firewall_lines = 0
    if isinstance(records, list) and records:
        if len(records) > 2500:
            raise ValueError()
        records = open_traps(c, remote, records)
        # Lines from the site's registered firewalls (firewall_logs.py).
        received = [r for r in records if isinstance(r, dict)]
        records = firewall_logs.split(c, remote, received)
        firewall_lines = len(received) - len(records)
        # Sign-in logs of the site's RADIUS servers (radius_auth.py).
        records = radius_auth.split(c, remote, records)
        # Relayed client DHCP packets (client_identity.py).
        records = client_identity.split(c, remote, records)
    # What this connector sent, for the Connector traffic page. connector_hub.exchange
    # records it once the reply is known (hub_traffic.py).
    remote["traffic"] = hub_traffic.counts(message, firewall_lines)
    if isinstance(records, list) and records:
        params = {"t": remote["tenant"], "s": remote["site"]}
        directory = _directories.get(remote["id"])
        if directory is None or directory.params != params:
            directory = _directories[remote["id"]] = site_directory(remote)
        counts = store(
            c,
            [r for r in records if isinstance(r, dict)],
            directory,
            remote["id"],
            allowed=lambda address: allowed(remote, address),
        )
        events.emit(
            "syslog.forwarded", connector=remote["id"], site=remote["site"], **counts
        )
    status = message.get("intake")
    if isinstance(status, dict):
        config = snmp_config(c, remote)
        status = {**status, "snmp": "username" in config}
        if refused := hub_traffic.tally(remote["id"]).reasons("snmp"):
            before = status.get("refused")
            status["refused"] = {
                **(before if isinstance(before, dict) else {}),
                **refused,
            }
        text = json.dumps(status)
        receiver_status(
            c,
            remote["id"],
            status if len(text) <= 16000 else {"error": "Status too large"},
            remote["tenant"],
            remote["site"],
        )
        if "snmp_digest" in message and message["snmp_digest"] != SERVER_SIDE:
            # A connector from before 2026-12-24 held the secrets itself. This makes it
            # forget them; it refuses traps until its update.
            replies["snmp"] = {"digest": SERVER_SIDE}
        if secrets.randbelow(200) == 0:
            prune(c)
    # DHCP/DNS agents behind this connector: pairings and reports (dhcp_role.py).
    if "dhcp" in message:
        replies.update(client_identity.exchange(c, remote, message["dhcp"]))
    return replies


def ensure_snmp(c, tenant, site, *, rotate=False) -> dict:
    """The site's SNMPv3 trap user, created with random secrets when missing.

    For the switch setup wizard: call inside its transaction, put the returned
    values in the generated configuration, and the site's connector receives
    the same credentials at its next check-in.
    """
    import json

    row = (
        run(
            c,
            "SELECT username,auth,priv,secret FROM snmp_credentials WHERE tenant=:t AND site=:s",
            t=tenant,
            s=site,
        )
        .mappings()
        .first()
    )
    if row and not rotate:
        auth_secret, priv_secret = json.loads(
            db.vault().decrypt(row["secret"].encode())
        )
        return {
            "username": row["username"],
            "auth": row["auth"],
            "priv": row["priv"],
            "auth_password": auth_secret,
            "priv_password": priv_secret,
        }
    values = {
        "username": row["username"] if row else "stratum",
        "auth": "sha",
        "priv": "aes",
        "auth_password": secrets.token_urlsafe(18),
        "priv_password": secrets.token_urlsafe(18),
    }
    run(c, "DELETE FROM snmp_credentials WHERE tenant=:t AND site=:s", t=tenant, s=site)
    run(
        c,
        """INSERT INTO snmp_credentials(tenant,site,username,auth,priv,secret,updated)
        VALUES(:t,:s,:u,'sha','aes',:x,:now)""",
        t=tenant,
        s=site,
        u=values["username"],
        x=db.vault()
        .encrypt(
            json.dumps([values["auth_password"], values["priv_password"]]).encode()
        )
        .decode(),
        now=now(),
    )
    return values


def rotate_snmp(c, tenant, site) -> dict:
    return ensure_snmp(c, tenant, site, rotate=True)
