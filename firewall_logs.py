"""Firewall syslog: traffic, DHCP and DNS insight from a site's firewall.

A firewall sends syslog to the site connector like any switch (UDP 514 or TLS
6514). Its address is registered on the site (``firewalls`` table, migration
055), so the connector gives it a larger rate allowance and the hub routes its
lines here instead of to the switch syslog store. Nothing here contacts the
firewall, and nothing is sent to it.

Each line is parsed into one of:

- ``traffic``: a connection allowed or blocked (source, destination, port,
  protocol, bytes when the firewall reports them);
- ``dhcp``: a lease (IP, MAC, host name);
- ``dns``: a query (client, name, type, whether it was blocked);
- ``event``: threats, VPN, sign-ins, configuration changes and system messages, kept
  as short sanitized text with its type, severity, addresses, rule and outcome.

Lines are folded into ten-minute buckets before they are written, so a busy
firewall costs a few rows per client and destination instead of one per line.
Raw lines are never stored. Formats (auto-detected per line):

| Firewall | Traffic | DHCP | DNS |
|---|---|---|---|
| pfSense, OPNsense | filterlog CSV | dhcpd, Kea, dnsmasq | Unbound, dnsmasq |
| UniFi Network 9.3 and later | CEF: blocked connections, threats | — | — |
| UniFi gateways, Linux, MikroTik | iptables/nftables, RouterOS firewall | dnsmasq | dnsmasq |
| FortiGate | type=traffic key=value | DHCP event log | type=dns |
| Palo Alto | TRAFFIC CSV | (DHCP lines when logged) | — |
| Cisco ASA / FTD | 106023, 106100, 302013-302016 | — | — |
| WatchGuard Firebox | Fireware traffic log (msg_id 3000-xxxx) | dhcpd lines | — |
| SonicWall, Sophos, Meraki MX | key=value logs | Meraki DHCP events | — |
"""

from __future__ import annotations

import csv
import hashlib
import ipaddress
import json
import logging
import re
import secrets
from collections import Counter, defaultdict
from datetime import datetime

from fastapi import HTTPException
from pydantic import BaseModel, Field

import db
import history
import intrusion
import intrusion_logs
import log_spool
import vpn_clients
from db import now, run

BUCKET = 600
EVENT_LIMIT = 200  # event rows kept per batch and category, at most
PAGE = 100  # rows per page of the traffic log and the event tabs
COUNTED = 10_000  # matching rows are counted up to here
SEVERITIES = ("critical", "high", "medium", "low", "info")
# The tabs of Security > Firewall logs, by the category an event is stored with.
GROUPS = {
    "security": ("threat",),
    "vpn": ("vpn",),
    "admin": ("auth", "admin", "system", "dhcp"),
}
VENDORS = (
    "auto",
    "pfsense",
    "opnsense",
    "unifi",
    "fortigate",
    "paloalto",
    "asa",
    "watchguard",
    "sonicwall",
    "sophos",
    "meraki",
    "mikrotik",
    "checkpoint",
    "juniper",
    "linux",
    "other",
)
# The syslog format to expect from a firewall added on Devices, by platform.
LOG_FORMAT = {
    "fortigate": "fortigate",
    "asa": "asa",
    "ftd": "asa",
    "panos": "paloalto",
    "watchguard": "watchguard",
    "sonicwall": "sonicwall",
    "sophos": "sophos",
    "pfsense": "pfsense",
    "opnsense": "opnsense",
    "checkpoint": "checkpoint",
    "srx": "juniper",
    "mikrotik": "mikrotik",
    "barracuda": "other",
}
PROTOCOLS = {
    "1": "icmp",
    "6": "tcp",
    "17": "udp",
    "58": "icmp6",
    "47": "gre",
    "50": "esp",
}

_PRI = re.compile(r"^<\d{1,3}>(?:1 )?")
_IP4 = r"\d{1,3}(?:\.\d{1,3}){3}"
_IP = rf"(?:{_IP4}|[0-9a-fA-F:]*:[0-9a-fA-F:.]+)"
_MAC = r"(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}"
_HOST = r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}"
_NAME = re.compile(r"^[a-z0-9_*](?:[a-z0-9_.*-]{0,251}[a-z0-9_*])?$")


def _ip(value) -> str | None:
    try:
        return str(ipaddress.ip_address(str(value).strip().strip("[]")))
    except ValueError:
        return None


def _port(value) -> int | None:
    try:
        port = int(str(value).strip())
    except ValueError:
        return None
    return port if 0 <= port <= 65535 else None


def _mac(value) -> str | None:
    value = str(value or "").strip().lower().replace("-", ":")
    return value if re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", value) else None


def _proto(value) -> str:
    value = str(value or "").strip().lower()
    value = PROTOCOLS.get(value, value)
    return value if re.fullmatch(r"[a-z0-9-]{1,12}", value) else "other"


def _bytes(*values) -> int:
    total = 0
    for value in values:
        try:
            total += max(0, int(str(value).strip() or 0))
        except ValueError:
            continue
    return min(total, 2**53)


def _hostname(value) -> str | None:
    value = str(value or "").strip().strip("\"'()").rstrip(".")
    return value[:63] if re.fullmatch(_HOST, value) else None


def _qname(value) -> str | None:
    value = str(value or "").strip().strip('"').rstrip(".").lower()
    return value[:253] if value and _NAME.match(value) else None


def _action(value) -> str:
    value = str(value or "").strip().strip('"').lower()
    if value in ("block", "deny", "drop", "reject", "blocked", "denied", "dropped"):
        return "block"
    if value.startswith(("deny", "drop", "block", "reset-")) or "reject" in value:
        return "block"
    return "allow"


def _label(value, limit=60) -> str | None:
    """A short printable name from a log field, or None."""
    value = re.sub(r"[^\x20-\x7e]", "", str(value or "")).strip().strip("\"'")
    if not value or value.lower() in ("unknown", "none", "n/a", "undefined", "-"):
        return None
    return value[:limit]


def _traffic(
    action,
    proto,
    src,
    dst,
    sport=None,
    dport=None,
    size=0,
    rule=None,
    app=None,
    service=None,
    host=None,
    sent=0,
):
    src, dst = _ip(src), _ip(dst)
    if not src or not dst:
        return None
    # The application the firewall identified, else the service it matched by port.
    app, service = _label(app), _label(service)
    return {
        "app": app or service,
        "app_source": "app" if app else "service" if service else None,
        "host": (_qname(host) if "." in str(host or "") else None) or _label(host),
        "kind": "traffic",
        "action": _action(action),
        "proto": _proto(proto),
        "src": src,
        "dst": dst,
        "dport": _port(dport) if dport not in (None, "") else None,
        "bytes": size,
        # What src sent of it. 0 with bytes above 0: the log does not say.
        "sent": min(_bytes(sent), size),
        "rule": str(rule)[:60] if rule else None,
    }


_SEVERITY = {
    "critical": ("critical", "emergency", "alert", "elevated"),
    "high": ("high", "error"),
    "medium": ("medium", "warning"),
    "low": ("low",),
    "info": ("info", "information", "informational", "notice", "debug"),
}
_SEVERITY_OF = {word: name for name, words in _SEVERITY.items() for word in words}
# What firewalls say when they stopped something, beyond the words of _action.
_STOPPED = re.compile(
    r"^(?:block|den(?:y|ied)|drop|reset|reject|quarantine|sinkhole|clear_session|random-drop)",
    re.IGNORECASE,
)


def _severity(*values) -> str | None:
    """The first severity word a firewall gave, on Stratum's five steps."""
    for value in values:
        found = _SEVERITY_OF.get(str(value or "").strip().lower())
        if found:
            return found
    return None


def _outcome(value) -> str | None:
    """ "block" or "allow" for what the firewall did, None when it did not say."""
    value = str(value or "").strip().strip('"')
    if not value:
        return None
    return "block" if _STOPPED.match(value) else "allow"


def _event(
    category,
    text,
    type=None,
    severity=None,
    name=None,
    src=None,
    dst=None,
    dport=None,
    action=None,
    rule=None,
    account=None,
):
    """A security, VPN, sign-in, configuration or system message."""
    return {
        "kind": "event",
        "category": category,
        "text": str(text or name or category),
        "type": type,
        "severity": severity or "info",
        "name": _label(name, 160),
        "src": _ip(src),
        "dst": _ip(dst),
        "dport": _port(dport) or None,
        "action": action,
        "rule": _label(rule),
        "account": _label(account, 80),
    }


def _kv(text: str) -> dict:
    """key=value and key="quoted value" pairs (FortiGate, SonicWall, Sophos, Meraki)."""
    out = {}
    for key, quoted, bare in re.findall(
        r'([A-Za-z_][\w.-]{0,40})=(?:"([^"]*)"|(\S*))', text
    ):
        out.setdefault(key.lower(), quoted if quoted or bare == "" else bare)
    return out


# ------------------------------------------------------------------ parsers


def _filterlog(body: str):
    """pfSense / OPNsense filterlog CSV."""
    match = re.search(r"filterlog(?:\[\d+\])?:\s*(.*)$", body)
    if not match:
        return None
    f = match[1].split(",")
    if len(f) < 10:
        return None
    action, version = f[6], f[8]
    try:
        if version == "4" and len(f) >= 20:
            proto, src, dst = f[16], f[18], f[19]
            ports = f[20:22] if proto.lower() in ("tcp", "udp") and len(f) >= 22 else []
        elif version == "6" and len(f) >= 17:
            proto, src, dst = f[12], f[15], f[16]
            ports = f[17:19] if proto.lower() in ("tcp", "udp") and len(f) >= 19 else []
        else:
            return None
    except IndexError:
        return None
    return _traffic(
        action,
        proto,
        src,
        dst,
        ports[0] if ports else None,
        ports[1] if ports else None,
        rule=f[3] or f[0],
    )


_IPTABLES = re.compile(
    r"\bSRC=(\S+) DST=(\S+).*?\bPROTO=(\S+)(?:.*?\bSPT=(\d+) DPT=(\d+))?"
)
_MIKROTIK = re.compile(
    rf"proto (\w+)(?: \([^)]*\))?, ({_IP4}):?(\d+)?->({_IP4}):?(\d+)?"
)


def _kernel(body: str):
    """iptables / nftables kernel log (UniFi gateways, Linux), MikroTik RouterOS."""
    # One SRC= per kernel line: a hostile line full of them would make the lazy
    # pattern below quadratic while the intake transaction is open.
    match = _IPTABLES.search(body) if body.count("SRC=") <= 4 else None
    if match:
        prefix = body[: match.start()].upper()
        blocked = re.search(r"DROP|DENY|BLOCK|REJECT|-D\]|-R\]|\bD\]", prefix)
        return _traffic(
            "block" if blocked else "allow",
            match[3],
            match[1],
            match[2],
            match[4],
            match[5],
            rule=(re.search(r"\[([^\]]{1,60})\]", prefix) or [None, None])[1],
        )
    match = _MIKROTIK.search(body)
    if match and ("firewall" in body or "forward:" in body or "input:" in body):
        prefix = body[: match.start()].lower()
        blocked = re.search(r"drop|deny|block|reject", prefix)
        return _traffic(
            "block" if blocked else "allow",
            match[1],
            match[2],
            match[4],
            match[3],
            match[5],
        )
    return None


_ASA = re.compile(r"%(?:ASA|FTD)-\d-(\d{6}):\s*(.*)")
_ASA_ENDPOINT = rf"(?:\S+?[:/])?({_IP4})[/(](\d+)\)?"


def _asa(body: str):
    match = _ASA.search(body)
    if not match:
        return None
    code, text = match[1], match[2][:1024]  # ASA lines are short; bounds the regex work
    if code == "106023":  # Deny tcp src outside:1.2.3.4/1234 dst inside:10.0.0.5/22 ...
        m = re.search(
            rf"Deny (\w+) src {_ASA_ENDPOINT} dst {_ASA_ENDPOINT}(?:.*access-group \"([^\"]+)\")?",
            text,
        )
        if m:
            return _traffic("block", m[1], m[2], m[4], m[3], m[5], rule=m[6])
    if (
        code == "106100"
    ):  # access-list X permitted tcp in/1.2.3.4(1) -> out/5.6.7.8(443)
        m = re.search(
            rf"access-list (\S+) (permitted|denied|est-allowed) (\w+) {_ASA_ENDPOINT} -> {_ASA_ENDPOINT}",
            text,
        )
        if m:
            return _traffic(
                "block" if m[2] == "denied" else "allow",
                m[3],
                m[4],
                m[6],
                m[5],
                m[7],
                rule=m[1],
            )
    if code in ("302013", "302015"):  # Built inbound|outbound TCP connection ...
        m = re.search(
            rf"Built (inbound|outbound) (\w+) connection \S+ for {_ASA_ENDPOINT}.*? to {_ASA_ENDPOINT}",
            text,
        )
        if m:
            # "for" is the outside side; inbound means it started there.
            a, b = (m[3], m[4]), (m[5], m[6])
            src, dst = (a, b) if m[1] == "inbound" else (b, a)
            return _traffic("allow", m[2], src[0], dst[0], src[1], dst[1])
    if code in ("302014", "302016"):  # Teardown ... bytes N
        m = re.search(
            rf"Teardown (\w+) connection \S+ for {_ASA_ENDPOINT} to {_ASA_ENDPOINT}.*?bytes (\d+)",
            text,
        )
        if m:
            # Same orientation as the outbound "Built" line, so the bytes land on it.
            record = _traffic("allow", m[1], m[4], m[2], m[5], m[3], _bytes(m[6]))
            if record:
                record["teardown"] = True
            return record
    severity = "medium" if match[0][5] in "0123" else "info"
    who = re.search(r"(?:[Uu]ser(?:name)?\s*[=:]?\s*)['\"<]?([^\s'\",>]+)", text)
    source = re.search(rf"(?:from|IP\s*[=:]?|user IP\s*=)\s*<?({_IP4})", text)
    about = {"account": who and who[1], "src": source and source[1]}
    if code.startswith(("1130", "6050", "7160", "7220", "7370")):
        if code[:2] == "71" or code[:2] == "72" or code[:2] == "73":
            return _event("vpn", text, "vpn", severity, **about)
        failed = code in ("113005", "113006", "113015", "113021", "605004")
        return _event(
            "auth",
            text,
            "signin",
            "medium" if failed else severity,
            action="failed" if failed else "ok",
            **about,
        )
    if code in ("111008", "111010"):  # a user executed a command
        return _event("admin", text, "config", "info", "Command executed", **about)
    if code.startswith("7331"):  # threat detection: rates, scanning hosts, shuns
        return _event("threat", text, "anomaly", "medium", "Threat detection")
    if re.match(r"400[0-9]|4300", code):
        return _event("threat", text, "ips", "medium", **about)
    return None


def _paloalto(body: str):
    """PAN-OS TRAFFIC, THREAT, SYSTEM and CONFIG CSV (default syslog format)."""
    match = re.search(
        r"(?:^|\s)(\d),(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d),(\w+),(TRAFFIC|THREAT|SYSTEM|CONFIG|GLOBALPROTECT),",
        body,
    )
    if not match:
        return None
    f = body[match.start(1) :].split(",")
    kind = f[3] if len(f) > 3 else ""
    if kind == "TRAFFIC" and len(f) > 33:
        return _traffic(
            f[30],
            f[29],
            f[7],
            f[8],
            f[24],
            f[25],
            _bytes(f[31]),
            rule=f[11],
            app=f[14],
            sent=f[32],
        )
    if kind in ("THREAT", "SYSTEM"):
        # A URL or description may hold commas inside quotes.
        f = next(csv.reader([body[match.start(1) :]]))
    if kind == "THREAT" and len(f) > 34:
        sub = f[4].lower()
        name = f[33] if sub == "url" else re.sub(r"\(\d+\)$", "", f[32])
        return _event(
            "threat",
            f"{f[4]} {name} from {f[7]} to {f[8]} action {f[30]}"
            + (f" {f[31]}" if f[31] else ""),
            _PANOS_TYPES.get(sub, "ips"),
            _severity(f[34]),
            name,
            f[7],
            f[8],
            f[25],
            _outcome(f[30]),
            f[11],
            f[12],
        )
    if kind == "SYSTEM" and len(f) > 14:
        sub, words = f[4].lower(), f[14]
        if sub in ("vpn", "globalprotect"):
            return _event("vpn", words, "vpn", _severity(f[13]), f[8])
        who = re.search(r"[Uu]ser(?:name)?:?\s+'?([^\s',]+)", words)
        source = re.search(rf"[Ff]rom:?\s+({_IP})", words)
        if sub == "auth" or "logged in" in words or "login" in words.lower():
            failed = bool(re.search(r"fail|denied|invalid", words, re.IGNORECASE))
            return _event(
                "auth",
                words,
                "signin",
                "medium" if failed else _severity(f[13]),
                src=source and source[1],
                account=who and who[1],
                action="failed" if failed else "ok",
            )
        return _event(
            "system", words, "ha" if sub == "ha" else "system", _severity(f[13]), f[8]
        )
    if kind == "CONFIG" and len(f) > 13:
        # Host, virtual system, command, administrator, client, result, path. The
        # values before and after the change are left out: they may hold secrets.
        return _event(
            "admin",
            f"{f[9]} {f[13]} ({f[11]}, {f[12]})",
            "config",
            "info",
            f"Configuration {f[9]}",
            src=f[7],
            account=f[10],
            action="ok" if f[12].lower() in ("succeeded", "submitted") else "failed",
        )
    if kind == "GLOBALPROTECT":
        return _event("vpn", ",".join(f[3:12]), "vpn")
    return None


_PANOS_TYPES = {
    "url": "webfilter",
    "virus": "virus",
    "ml-virus": "virus",
    "wildfire": "virus",
    "wildfire-virus": "virus",
    "spyware": "botnet",
    "flood": "anomaly",
    "scan": "anomaly",
    "packet": "anomaly",
    "file": "file",
    "data": "file",
}


_WATCHGUARD = re.compile(
    rf"\b(Allow|Deny)\s+({_IP})\s+({_IP})\s+(\S+?)/(\w+)(?:\s+(\d+)\s+(\d+))?"
)


def _watchguard(body: str):
    """Fireware traffic log: disposition, source, destination, service/protocol,
    ports, interfaces, ..., (policy), then key="value" details."""
    match = _WATCHGUARD.search(body[:2048])
    if not match:
        return _watchguard_path(body) or _watchguard_scan(body)
    kv = _kv(body[match.end() :])
    policy = re.search(r"\(([^()]{1,80})\)", body[match.end() :])
    rule = policy[1] if policy else None
    if rule:
        rule = re.sub(r"-00$", "", rule)  # Fireware adds -00 to policy names
    service = match[4] if match[4].lower() not in ("tcp", "udp", "icmp") else None
    return _traffic(
        match[1],
        match[5],
        match[2],
        match[3],
        match[6],
        match[7],
        _bytes(kv.get("sent_bytes", 0), kv.get("rcvd_bytes", 0)),
        rule=rule,
        sent=kv.get("sent_bytes"),
        app=kv.get("app_name"),
        service=service,
    )


# Interfaces first, and the length, the protocol, the header length and the TTL before the
# addresses: Deny 0-External Firebox 52 tcp 20 127 <src> <dst> 62443 80 ...
_WATCHGUARD_PATH = re.compile(
    rf"\b(Allow|Deny)\s+[^()\"]{{1,100}}?\s\d+\s+([a-z]\w*)\s+\d+\s+\d+\s+({_IP})\s+({_IP})(?:\s+(\d+)\s+(\d+))?"
)


def _watchguard_path(body: str):
    match = _WATCHGUARD_PATH.search(body[:2048])
    if not match:
        return None
    rest = body[match.end() :]
    # Fireware's own reason, such as "blocked sites", or the policy.
    policy = re.search(r"\(([^()]{1,80})[()]", rest)
    kv = _kv(rest)
    ports = match[2] in ("tcp", "udp")  # else the type and code of ICMP
    return _traffic(
        match[1],
        match[2],
        match[3],
        match[4],
        match[5] if ports else None,
        match[6] if ports else None,
        _bytes(kv.get("sent_bytes", 0), kv.get("rcvd_bytes", 0)),
        rule=re.sub(r"-00$", "", policy[1].strip()) if policy else None,
        sent=kv.get("sent_bytes"),
        app=kv.get("app_name"),
    )


_WATCHGUARD_SCAN = re.compile(
    rf"\b(PORT|IP) scan attack against ({_IP}) from ({_IP}) detected", re.IGNORECASE
)


def _watchguard_scan(body: str):
    """Default threat protection noticed a scan. The line does not say with which protocol,
    and anybody can write a sender on UDP, so the name says so and Stratum Flare lists
    nobody for it alone: it counts the connections that were denied."""
    match = _WATCHGUARD_SCAN.search(body[:2048])
    if not match:
        return None
    name = "Port scan" if match[1].upper() == "PORT" else "Address scan"
    return _event("threat", match[0], "anomaly", "medium", f"{name} (TCP or UDP)", match[3], match[2])  # fmt: skip


_UNIFI = re.compile(
    r"CEF:\d\|Ubiquiti\|[^|]{1,60}\|[^|]{0,40}\|[^|]{0,20}\|([^|]{1,120})\|[^|]{0,12}\|(.*)$"
)


def _unifi(body: str):
    """UniFi Network 9.3 and later, Activity Logging to a SIEM server: CEF whose values may
    hold spaces. Blocked connections and threats; anything else is read like other lines."""
    match = _UNIFI.search(body)
    if not match:
        return None
    kv: dict[str, str] = {}
    for part in re.split(r"\s+(?=[A-Za-z]\w{0,40}=)", " " + match[2]):
        key, mark, value = part.partition("=")
        if mark:
            kv.setdefault(key.strip().lower(), value.strip())
    name = match[1].strip()
    # src and dst are missing where UniFi knows the client or its own device.
    src = kv.get("src") or kv.get("unifisrcclientip")
    dst = kv.get("dst") or kv.get("unifidstdeviceip") or kv.get("unifidstclientip")
    if re.fullmatch(r"(Blocked|Allowed) by Firewall", name, re.IGNORECASE):
        return _traffic(
            kv.get("act") or name.split()[0],
            kv.get("proto"),
            src,
            dst,
            kv.get("spt"),
            kv.get("dpt"),
            _bytes(kv.get("unifitotalbytes") or 0),
            rule=kv.get("unifipolicyname") or kv.get("unififirewallpolicy"),
            app=None if kv.get("app") == "Other" else kv.get("app"),
        )
    if not re.match(r"Threat Detected|Honeypot", name, re.IGNORECASE):
        return None
    signature = kv.get("unifiipssignature") or name
    severity = kv.get("unifirisk", "").lower()
    severity = severity if severity in ("low", "medium", "high", "critical") else "medium"  # fmt: skip
    if kv.get("unifidirection") == "outgoing" and severity in ("high", "critical"):
        # The sender can be the server that a client of the site went to.
        severity = "medium"
    scan = signature.upper().startswith("ET SCAN") and kv.get("proto", "").upper() == "TCP"  # fmt: skip
    return _event(
        "threat",
        kv.get("msg") or signature,
        "anomaly" if scan else "ips",
        severity,
        signature,
        src,
        dst,
        kv.get("dpt"),
        _outcome(kv.get("act") or ("blocked" if "Blocked" in name else None)),
        kv.get("unifipolicyname"),
    )


def _checkpoint(body: str):
    """Check Point Log Exporter, syslog format: [key:"value"; key:"value"; ...]."""
    kv = {k.lower(): v for k, v in re.findall(r'(\w+):"([^"]*)"', body)}
    if not kv.get("src") or not kv.get("dst"):
        return None
    return _traffic(
        kv.get("action") or "allow",
        kv.get("proto"),
        kv["src"],
        kv["dst"],
        kv.get("s_port"),
        kv.get("service"),
        _bytes(
            kv.get("bytes") or 0,
            0
            if kv.get("bytes")
            else kv.get("sent_bytes") or kv.get("client_outbound_bytes") or 0,
            0
            if kv.get("bytes")
            else kv.get("received_bytes") or kv.get("server_outbound_bytes") or 0,
        ),
        rule=kv.get("rule_name") or kv.get("rule"),
        app=kv.get("appi_name") or kv.get("app_desc"),
        service=kv.get("service_id"),
        sent=kv.get("sent_bytes") or kv.get("client_outbound_bytes"),
    )


_SRX_FLOW = re.compile(
    rf"RT_FLOW_SESSION_(CREATE|CLOSE|DENY)\S*:.*?({_IP4}|[0-9A-Fa-f:]{{3,39}})/(\d+)->"
    rf"({_IP4}|[0-9A-Fa-f:]{{3,39}})/(\d+)\s+(?:0x\S+\s+)?(\S+)"
)


def _srx(body: str):
    """Juniper SRX session logs (RT_FLOW), structured-data or plain format."""
    denied = "RT_FLOW_SESSION_DENY" in body
    if "source-address=" in body:
        kv = _kv(body)
        return _traffic(
            "block" if denied else "allow",
            kv.get("protocol-id"),
            kv.get("source-address"),
            kv.get("destination-address"),
            kv.get("source-port"),
            kv.get("destination-port"),
            _bytes(kv.get("bytes-from-client", 0), kv.get("bytes-from-server", 0)),
            rule=kv.get("policy-name"),
            app=None
            if kv.get("application") in (None, "UNKNOWN", "INCONCLUSIVE")
            else kv["application"],
            service=kv.get("service-name"),
            sent=kv.get("bytes-from-client"),
        )
    match = _SRX_FLOW.search(body)
    if not match:
        return None
    proto = re.search(r"\s(\d{1,3})\(\d+\)\s", body) or re.search(
        r"->\S+\s+(?:0x\S+\s+)?\S+\s+\S+\s+\S+\s+(\d{1,3})\s", body
    )
    return _traffic(
        "block" if denied else "allow",
        proto[1] if proto else None,
        match[2],
        match[4],
        match[3],
        match[5],
        service=None if match[6] in ("None", "junos-ip") else match[6],
    )


def _fortigate(kv: dict):
    kind = kv.get("type", "")
    sub = kv.get("subtype", "")
    if kind == "traffic" and kv.get("srcip") and kv.get("dstip"):
        # A long session is logged every two minutes with everything it has moved so far.
        # The delta fields have what is new. Without them only its last line counts.
        running = kv.get("logid", "")[-6:] == "000020"
        delta = "sentdelta" in kv or "rcvddelta" in kv
        size = "delta" if delta else "byte"
        sent, rcvd = kv.get("sent" + size, 0), kv.get("rcvd" + size, 0)
        if running and not delta:
            sent = rcvd = 0
        record = _traffic(
            kv.get("action"),
            kv.get("proto"),
            kv["srcip"],
            kv["dstip"],
            kv.get("srcport"),
            kv.get("dstport"),
            _bytes(sent, rcvd),
            rule=kv.get("policyname") or kv.get("policyid"),
            app=kv.get("app"),
            service=kv.get("service"),
            host=kv.get("hostname") or kv.get("dstinetsvc"),
            sent=sent,
        )
        if record and running:
            record["teardown"] = True  # the connection is counted when it ends
        return record
    if kind == "dns" or sub in ("dns", "dns-query", "dns-response"):
        name = _qname(kv.get("qname"))
        client = _ip(kv.get("srcip"))
        botnet = bool(kv.get("botnetdomain") or kv.get("botnetip"))
        # "redirect" answers with the address of the block page.
        action = kv.get("action", "pass").lower()
        blocked = action == "redirect" or _action(action) == "block"
        lookup = None
        if name and client:
            lookup = {
                "kind": "dns",
                "client": client,
                "name": name,
                "qtype": (kv.get("qtype") or "")[:10] or None,
                "blocked": blocked,
                # A question has no verdict yet. Its answer has the same number.
                "question": kv.get("eventtype") == "dns-query",
                "number": kv.get("xid"),
            }
        if botnet or blocked or _dangerous(kv):
            event = _forti_threat(kv, "botnet" if botnet else "dns")
            return dict(event, lookup=lookup) if lookup else event
        if lookup:
            return lookup
    if (
        kind == "event"
        and not kv.get("cfgpath")
        and ("dhcp" in (kv.get("logdesc", "") + kv.get("msg", "")).lower())
    ):
        return _lease(kv.get("ip"), kv.get("mac"), kv.get("hostname"), "ack")
    if kind == "utm" or sub in ("ips", "virus", "webfilter", "anomaly", "app-ctrl"):
        if (
            _outcome(kv.get("action")) == "block"
            or sub in ("ips", "virus", "anomaly")
            or _dangerous(kv)
        ):
            return _forti_threat(kv, _FORTI_TYPES.get(sub, "other"))
        return None
    if kind == "event":
        return _forti_event(kv, sub)
    return None


# FortiGuard categories 26, 61 and 86, and the application category of botnets: worth
# an event even when the profile only watches and lets the client through.
_DANGEROUS = ("malicious websites", "phishing", "spam urls")


def _dangerous(kv: dict) -> bool:
    return (
        kv.get("catdesc", "").strip().lower() in _DANGEROUS
        or kv.get("appcat", "").strip().lower() == "botnet"
    )


_FORTI_TYPES = {
    "ips": "ips",
    "anomaly": "anomaly",
    "virus": "virus",
    "webfilter": "webfilter",
    "app-ctrl": "app",
    "file-filter": "file",
    "dlp": "file",
    "emailfilter": "email",
    "waf": "waf",
    "ssl": "ssl",
    "ssh": "ssl",
}


def _forti_threat(kv: dict, kind: str):
    """A FortiGate security profile (UTM) that found or stopped something."""
    host = kv.get("hostname") or kv.get("qname") or ""
    name = {
        "virus": kv.get("virus") or kv.get("filename"),
        "webfilter": kv.get("catdesc") or "Blocked website",
        "dns": kv.get("catdesc") or "Blocked lookup",
        "app": kv.get("app"),
        "botnet": kv.get("botnetdomain") or kv.get("botnetip"),
        "file": kv.get("filename") or kv.get("filtername"),
    }.get(kind) or kv.get("attack")
    risk = _severity(kv.get("severity"), kv.get("crlevel"))
    if kind == "botnet":
        risk = "critical"
    elif kind == "virus":
        risk = risk or "high"
    elif kind == "app":
        risk = _severity(kv.get("apprisk")) or risk or "low"
    elif kind in ("webfilter", "dns"):
        risk = risk or "low"
    if _dangerous(kv) and risk not in ("critical", "high"):
        risk = "high"
    words = [name or kv.get("subtype") or "Threat"]
    if host and host != name:
        words.append(f"({host})")
    if kv.get("filename") and kv["filename"] != name:
        words.append(f"in {kv['filename']}")
    if kv.get("srcip"):
        words.append(f"from {kv['srcip']}")
    if kv.get("msg"):
        words.append(f"· {kv['msg']}")
    return _event(
        "threat",
        " ".join(words),
        kind,
        risk or _severity(kv.get("level")),
        name or kv.get("msg"),
        kv.get("srcip"),
        kv.get("dstip"),
        kv.get("dstport"),
        "block"
        if kv.get("action", "").lower() == "redirect"
        else _outcome(kv.get("action")),
        kv.get("policyname")
        or (f"Policy {kv['policyid']}" if kv.get("policyid", "0") != "0" else None),
        kv.get("user"),
    )


def _forti_event(kv: dict, sub: str):
    """A FortiGate event log line: VPN, sign-ins, configuration, HA and system."""
    title = kv.get("logdesc") or ""
    text = kv.get("msg") or title or f"{sub} event"
    level = _severity(kv.get("level"))
    if kv.get("action") in ("perf-stats", "tunnel-stats"):
        # Sent every few minutes, and nothing happened. The client VPN page still
        # learns from the tunnel ones that somebody is connected.
        return dict(_event("vpn", text), quiet=True)
    # An administrator's address is in srcip, or inside ui="https(192.0.2.5)".
    ui = re.search(rf"\(({_IP})\)", kv.get("ui", ""))
    about = {
        "src": kv.get("remip") or kv.get("srcip") or (ui and ui[1]),
        "account": kv.get("user"),
    }
    failed = (
        kv.get("status", "").lower() in ("failed", "failure")
        or "fail" in (title + kv.get("action", "")).lower()
    )
    outcome = "failed" if failed else "ok"
    if sub == "vpn":
        if about["account"] is None or about["account"].upper() == "N/A":
            about["account"] = kv.get("xauthuser")
        return _event(
            "vpn",
            text + (f" · {kv['reason']}" if kv.get("reason") else ""),
            "ssl-vpn" if "ssl" in kv.get("tunneltype", "").lower() else "ipsec",
            "medium" if failed else level,
            title,
            action="failed" if failed else None,
            rule=kv.get("vpntunnel"),
            **about,
        )
    if kv.get("cfgpath"):
        # Names of what changed only: the new values can hold passwords and keys.
        fields = re.findall(r"([\w-]{1,40})\[", kv.get("cfgattr", ""))
        where = " ".join(filter(None, [kv["cfgpath"], kv.get("cfgobj")]))
        return _event(
            "admin",
            f"{kv.get('action') or 'Changed'} {where}"
            + (f": {', '.join(fields[:12])}" if fields else ""),
            "config",
            level,
            f"{kv.get('action') or 'Changed'} {where}",
            **about,
        )
    if sub == "user" or title.lower().startswith("admin log"):
        return _event(
            "auth",
            text,
            "signin",
            "medium" if failed else level,
            title,
            action=outcome,
            **about,
        )
    kinds = {"ha": "ha", "router": "routing", "wireless": "wireless"}
    return _event("system", text, kinds.get(sub, "system"), level, title, **about)


def _sonicwall(kv: dict):
    def split(value):
        parts = str(value or "").split(":")
        return parts[0], (parts[1] if len(parts) > 1 else None)

    if "src" not in kv or "dst" not in kv:
        return None
    src, sport = split(kv["src"])
    dst, dport = split(kv["dst"])
    message = kv.get("msg", "").lower()
    proto = (kv.get("proto") or "").split("/")[0]
    if any(word in message for word in ("drop", "denied", "block")):
        action = "block"
    elif "connection" in message or kv.get("m") in ("97", "98", "537"):
        action = "allow"
    else:
        return None
    return _traffic(
        action,
        proto,
        src,
        dst,
        sport,
        dport,
        _bytes(kv.get("sent", 0), kv.get("rcvd", 0)),
        sent=kv.get("sent"),
    )


def _sophos_event(kv: dict):
    """IPS, antivirus, web filter and sign-in lines of a Sophos Firewall."""
    kind = kv.get("log_type", "").lower()
    if kind == "event":
        if "auth" not in kv.get("log_subtype", "").lower() and "auth" not in (
            kv.get("log_component", "").lower()
        ):
            return None
        failed = "fail" in kv.get("status", "").lower()
        return _event(
            "auth",
            kv.get("message") or "Sign-in",
            "signin",
            "medium" if failed else "info",
            src=kv.get("src_ip"),
            account=kv.get("user_name") or kv.get("user"),
            action="failed" if failed else "ok",
        )
    type_ = {
        "idp": "ips",
        "anti-virus": "virus",
        "content filtering": "webfilter",
        "atp": "botnet",
        "waf": "waf",
    }.get(kind)
    done = _outcome(kv.get("log_subtype"))
    if not type_ or type_ == "webfilter" and done != "block":
        return None
    name = (
        kv.get("signature_msg")
        or kv.get("virus")
        or kv.get("threatname")
        or kv.get("category")
    )
    place = kv.get("url") or kv.get("domainname") or ""
    return _event(
        "threat",
        f"{name or kind} from {kv.get('src_ip', '')} {place}".strip(),
        type_,
        {"virus": "high", "botnet": "critical", "webfilter": "low"}.get(type_)
        or _severity(kv.get("severity"))
        or "medium",
        name,
        kv.get("src_ip"),
        kv.get("dst_ip"),
        kv.get("dst_port"),
        done,
        kv.get("fw_rule_name") or kv.get("fw_rule_id"),
        kv.get("user_name"),
    )


def _sophos(kv: dict):
    if kv.get("log_type", "").lower() != "firewall":
        return _sophos_event(kv)
    if kv.get("log_type", "").lower() != "firewall" or not kv.get("src_ip"):
        return None
    return _traffic(
        kv.get("status") or kv.get("log_subtype"),
        kv.get("protocol"),
        kv["src_ip"],
        kv.get("dst_ip"),
        kv.get("src_port"),
        kv.get("dst_port"),
        _bytes(kv.get("sent_bytes", 0), kv.get("recv_bytes", 0)),
        rule=kv.get("fw_rule_name") or kv.get("fw_rule_id"),
        sent=kv.get("sent_bytes"),
    )


def _meraki(body: str, kv: dict):
    if "security_event" in body and "src" in kv:
        # security_event ids_alerted signature=1:2:3 priority=1 ... message: Name
        words = re.search(r"message: (.{1,300})", body)
        name = words[1] if words else kv.get("name") or kv.get("url")
        found = {s: kv.get(s, "").rpartition(":") for s in ("src", "dst")}
        malware = "security_filtering" in body
        return _event(
            "threat",
            name or "Security event",
            "virus" if malware else "ips",
            "high"
            if malware
            else {"1": "high", "2": "medium", "3": "low"}.get(kv.get("priority", "")),
            name,
            found["src"][0] or kv["src"],
            found["dst"][0] or kv.get("dst"),
            found["dst"][2] if found["dst"][0] else None,
            _outcome(kv.get("action") or kv.get("decision")),
        )
    if (
        re.search(
            r"\b(flows|firewall|ip_flow_start|cellular_firewall|vpn_firewall)\b", body
        )
        and kv.get("src")
        and kv.get("dst")
    ):
        pattern = re.search(r"pattern: (\w+)", body)
        action = pattern[1] if pattern else ("block" if "deny" in body else "allow")
        return _traffic(
            action,
            kv.get("protocol"),
            kv["src"],
            kv["dst"],
            kv.get("sport"),
            kv.get("dport"),
        )
    match = re.search(rf"dhcp lease of ip ({_IP4}) .*?client mac ({_MAC})", body)
    if match:
        return _lease(match[1], match[2], None, "ack")
    return None


def _dhcp(body: str):
    m = re.search(
        rf"DHCPACK (?:on|to) ({_IP4}) (?:to )?({_MAC})(?: \(([^)]+)\))?", body
    )
    if m:  # ISC dhcpd: DHCPACK on IP to MAC (host) via if
        return _lease(m[1], m[2], m[3], "ack")
    m = re.search(rf"DHCPRELEASE of ({_IP4}) from ({_MAC})(?: \(([^)]+)\))?", body)
    if m:
        return _lease(m[1], m[2], m[3], "release")
    m = re.search(
        rf"dnsmasq-dhcp(?:\[\d+\])?: (?:\d+ )?DHCP(ACK|RELEASE)\([^)]*\) ({_IP4}) ({_MAC})(?: (\S+))?",
        body,
    )
    if m:
        return _lease(m[2], m[3], m[4], m[1].lower())
    m = re.search(rf"DHCP4_LEASE_ALLOC.*?hwtype=1 ({_MAC})\].*?lease ({_IP4})", body)
    if m:  # Kea
        return _lease(m[2], m[1], None, "ack")
    m = re.search(
        rf"DHCP4_RELEASE.*?hwtype=1 ({_MAC})\].*?(?:address|lease) ({_IP4})", body
    )
    if m:
        return _lease(m[2], m[1], None, "release")
    return None


def _lease(ip, mac, hostname, event):
    ip, mac = _ip(ip), _mac(mac)
    if not ip or not mac:
        return None
    return {
        "kind": "dhcp",
        "ip": ip,
        "mac": mac,
        "hostname": _hostname(hostname),
        "event": event,
    }


def _dns(body: str):
    m = re.search(
        rf"dnsmasq(?:\[\d+\])?: (?:\d+ )?query\[(\w+)\] (\S+) from ({_IP})", body
    )
    if m:
        return {
            "kind": "dns",
            "client": _ip(m[3]),
            "name": _qname(m[2]),
            "qtype": m[1][:10],
            "blocked": False,
        }
    m = re.search(
        r"dnsmasq(?:\[\d+\])?: (?:\d+ )?(?:config|gravity blocked|regex blacklisted|exactly blacklisted) (\S+) is (?:0\.0\.0\.0|::|NXDOMAIN)",
        body,
    )
    if m:
        return {
            "kind": "dns",
            "client": None,
            "name": _qname(m[1]),
            "qtype": None,
            "blocked": True,
        }
    m = re.search(
        rf"unbound(?:\[[\d:]+\])?: \[[\d:]+\] (?:info|query): ({_IP}) (\S+) (\w+) IN(?: (\w+))?",
        body,
    )
    if m:
        return {
            "kind": "dns",
            "client": _ip(m[1]),
            "name": _qname(m[2]),
            "qtype": m[3][:10],
            "blocked": m[4] in ("REFUSED",) if m[4] else False,
            "reply": bool(m[4]),
        }
    return None


_EVENTS = (
    (
        "vpn",
        re.compile(
            r"\b(openvpn|ipsec|charon|wireguard|l2tp|sslvpn|globalprotect|iked|bovpn|mobile vpn)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "auth",
        re.compile(
            r"(authentication (?:failed|error)|login (?:failed|successful)|failed password|accepted password|webConfigurator)",
            re.IGNORECASE,
        ),
    ),
    (
        "threat",
        re.compile(
            r"\b(suricata|snort|ips|intrusion|malware|botnet|threat)\b", re.IGNORECASE
        ),
    ),
)


def parse(raw) -> dict | None:
    """One syslog line from a firewall as a record, or None when it says nothing
    useful. Never raises: a line no parser expected is skipped, not fatal."""
    try:
        record = _parse(raw)
    except (ValueError, IndexError, KeyError, TypeError, AttributeError):
        record = None
    if record is not None and record["kind"] != "event":
        return record
    text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw or "")
    body = _PRI.sub("", text[:8192], count=1)
    try:
        session = vpn_clients.from_log(body)
    except (ValueError, IndexError, KeyError, TypeError, AttributeError, csv.Error):
        session = None
    if session:
        # A user connected to the client VPN or left it (Network > Client VPN).
        record = record or _event("vpn", body, "vpn")
        record["session"] = session
    return record


# Web filter and connection logs that name the site, as key=value of several vendors.
_SITE = re.compile(
    r'(?:(?<![\w-])(?:hostname|dstname|domain|sni)="?|\bhttps?://)'
    r"([A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+)"
)
_CLIENT = re.compile(rf'(?<![\w-])(?:srcip|src_ip|src)="?({_IP4}|[0-9a-fA-F:]+)')
_SERVICE = re.compile(r'(?<![\w-])(?:dstport|dst_port)="?(\d+)')
_PANOS_URL = re.compile(r",THREAT,url,")


# The security profile that wrote a FortiGate line.
_PROFILE = re.compile(r'\btype="?utm"? .{0,40}?\bsubtype="?([a-z][a-z-]{1,20})')


def _visited(raw, parsed):
    """(client, site name, port) of a line about a visit to a website, or None. Also
    for lines that parse() leaves out, such as a web filter that let the visit pass."""
    line = raw[:8192]
    if _PANOS_URL.search(line):
        f = next(csv.reader([line[line.index(",THREAT,url,") :]]), [])
        # Counted from the kind of line: client, port, and the page without https://.
        if len(f) < 30:
            return None
        client, port = f[5], f[23]
        site = f[29].partition("/")[0].partition(":")[0]
    elif (found := _SITE.search(line)) and 'type="event"' not in line:
        source, service = _CLIENT.search(line), _SERVICE.search(line)
        site, client = found[1], source[1] if source else parsed.get("src")
        port = service[1] if service else parsed.get("dport")
    else:
        return None
    client, site = _ip(client), _qname(site)
    if not client or not site or "." not in site:
        return None
    return client, site, _port(port) or 443


_PANOS_LINE = re.compile(
    r",\d{4}/\d\d/\d\d [\d:]{8},\w+,(?:SYSTEM|CONFIG|GLOBALPROTECT),"
)


def _plain_event(category, body, text):
    """A line no parser knows in full: read what it plainly says."""
    pri = re.match(r"<(\d{1,3})>", text)
    level = int(pri[1]) & 7 if pri else 6
    severity = "critical" if level <= 2 else {3: "high", 4: "medium"}.get(level)
    source = re.search(rf"\bfrom:? ({_IP})", body)
    who = re.search(r"\bfor (?:invalid user )?'?([\w.@\\-]{1,64})'? from", body)
    action = None
    if category == "auth":
        failed = re.search(r"fail|error|denied|invalid", body, re.IGNORECASE)
        action = "failed" if failed else "ok"
        severity = "medium" if failed else severity
    return _event(
        category,
        body,
        {"auth": "signin", "threat": "ips"}.get(category, category),
        severity,
        src=source and source[1],
        account=who and who[1],
        action=action,
    )


def _parse(raw) -> dict | None:
    text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw or "")
    text = text[:8192]
    body = _PRI.sub("", text, count=1)
    record = None
    if "filterlog" in body:
        record = _filterlog(body)
    elif "%ASA-" in body or "%FTD-" in body:
        record = _asa(body)
    elif ",TRAFFIC," in body or ",THREAT," in body or _PANOS_LINE.search(body):
        record = _paloalto(body)
    elif 'msg_id="3000-' in body or 'msg_id="3001-' in body:
        record = _watchguard(body)
    elif "|Ubiquiti|" in body and "CEF:" in body:
        record = _unifi(body)
    elif "RT_FLOW_SESSION_" in body:
        record = _srx(body)
    elif 'product:"' in body and 'src:"' in body:
        record = _checkpoint(body)
    elif "dnsmasq" in body or "unbound" in body:
        record = _dns(body) or _dhcp(body)
    elif "DHCP" in body or "dhcp lease of ip" in body:
        record = _dhcp(body) or _meraki(body, {})
    elif "SRC=" in body or "->" in body:
        record = _kernel(body)
    if record is None and "=" in body:
        kv = _kv(body)
        if (
            "devid" in kv
            or "logid" in kv
            or kv.get("type") in ("traffic", "dns", "utm", "event")
        ):
            return _fortigate(kv)  # known in full: None says nothing useful
        elif "log_type" in kv:
            record = _sophos(kv)
        elif kv.get("id") == "firewall" or "sn" in kv and "fw" in kv:
            record = _sonicwall(kv)
        else:
            record = _meraki(body, kv)
    if record is None:
        for category, pattern in _EVENTS:
            if category == "threat" and "|Ubiquiti|" in body:
                continue  # _unifi knows its threats; a setting can have that name
            if pattern.search(body):
                record = _plain_event(category, body, text)
                break
    if record is not None and record["kind"] == "dns" and not record.get("name"):
        return None
    return record


# ------------------------------------------------------------------ registry


def addresses(c, tenant, site) -> list[str]:
    """Registered firewall addresses at a site, as /32 networks for the connector."""
    try:
        rows = run(
            c,
            """SELECT address FROM firewalls WHERE tenant=:t AND site=:s AND cloud=0
            ORDER BY address""",
            t=tenant,
            s=site,
        ).all()
    except Exception:  # noqa: BLE001 - before migration 055 there is no table
        return []
    return [f"{r.address}/32" for r in rows]


class Firewall(BaseModel):
    site: str = Field(min_length=1, max_length=80)
    name: str = Field(min_length=1, max_length=64, pattern=r"^[\w .()/-]{1,64}$")
    address: str = Field(min_length=7, max_length=15)
    vendor: str = Field(default="auto", pattern="^(" + "|".join(VENDORS) + ")$")


def _scope(user, site):
    if user["scope"] and site and site != user["scope"]:
        raise HTTPException(403, "Site unavailable")


def add(user, data: Firewall):
    from drivers import permitted
    from tenancy import audit, require_admin

    require_admin(user)
    _scope(user, data.site)
    address = _ip(data.address)
    if not address or ":" in address:
        raise HTTPException(422, "Enter the firewall's IPv4 address.")
    with db.engine.begin() as c:
        site = run(
            c,
            """SELECT s.networks,o.networks AS parent FROM sites s JOIN organizations o ON o.id=s.tenant
            WHERE s.tenant=:t AND s.name=:s""",
            t=user["tenant"],
            s=data.site,
        ).first()
        if not site:
            raise HTTPException(404, "Site unavailable")
        if not (
            site.networks
            and permitted(address, site.networks)
            and permitted(address, site.parent or site.networks)
        ):
            raise HTTPException(
                422,
                "The firewall must send from an address inside this site's management "
                "networks. Add its address (or a /32 for it) to the site first.",
            )
        if run(
            c,
            "SELECT 1 FROM firewalls WHERE tenant=:t AND site=:s AND address=:a",
            t=user["tenant"],
            s=data.site,
            a=address,
        ).first():
            raise HTTPException(409, "This firewall is already added.")
        uid = secrets.token_hex(12)
        run(
            c,
            """INSERT INTO firewalls(id,tenant,site,name,address,vendor,created,actor)
            VALUES(:i,:t,:s,:n,:a,:v,:now,:actor)""",
            i=uid,
            t=user["tenant"],
            s=data.site,
            n=data.name.strip(),
            a=address,
            v=data.vendor,
            now=now(),
            actor=user["name"],
        )
        audit(c, user, "add firewall", f"{data.name} {address}", data.site)
    return {"id": uid}


def _erase(c, uid):
    for table in (
        "firewall_flows",
        "firewall_dns",
        "firewall_apps",
        "firewall_names",
        "firewall_leases",
        "firewall_events",
    ):
        run(c, f"DELETE FROM {table} WHERE firewall=:i", i=uid)
    vpn_clients.forget(c, uid)
    run(c, "DELETE FROM firewalls WHERE id=:i", i=uid)


def forget_device(c, device):
    """Its Meraki MX was removed. An entry that receives syslog stays, like any other."""
    for (uid,) in run(
        c, "SELECT id FROM firewalls WHERE device=:d AND cloud=1", d=device
    ).all():
        _erase(c, uid)
    run(c, "UPDATE firewalls SET device=NULL WHERE device=:d", d=device)


def remove(user, uid):
    from tenancy import audit, require_admin

    require_admin(user)
    with db.engine.begin() as c:
        row = run(
            c,
            """SELECT id,site,name,address,device FROM firewalls WHERE id=:i AND tenant=:t
            AND (:scope='' OR site=:scope)""",
            i=uid,
            t=user["tenant"],
            scope=user["scope"] or "",
        ).first()
        if not row:
            raise HTTPException(404, "Firewall unavailable")
        if row.device:
            raise HTTPException(
                409,
                "Stratum reads this firewall from the Meraki dashboard. To stop, remove "
                "its Meraki network on Devices.",
            )
        _erase(c, uid)
        audit(c, user, "remove firewall", f"{row.name} {row.address}", row.site)
    return True


# ------------------------------------------------------------------ intake


def split(c, remote, records):
    """Take a connector's syslog records apart: firewall lines go here, the rest
    back to the switch syslog store. Returns the records that are not a firewall's."""
    try:
        rows = run(
            c,
            "SELECT id,address FROM firewalls WHERE tenant=:t AND site=:s AND cloud=0",
            t=remote["tenant"],
            s=remote["site"],
        ).all()
    except Exception:  # noqa: BLE001 - before migration 055
        return records
    if not rows:
        return records
    by_address = {r.address: r.id for r in rows}
    mine: dict[str, list] = defaultdict(list)
    rest = []
    for record in records:
        source = _ip(record.get("source"))
        firewall = by_address.get(source or "")
        if firewall and isinstance(record.get("raw"), str):
            mine[firewall].append(record)
        else:
            rest.append(record)
    for firewall, lines in mine.items():
        ingest(c, remote["tenant"], remote["site"], firewall, lines)
    return rest


_EVENT_COLUMNS = (
    "type",
    "severity",
    "name",
    "src",
    "dst",
    "dport",
    "action",
    "rule",
    "account",
)


def ingest(c, tenant, site, firewall, records):
    """Parse, fold into buckets and store one firewall's lines."""
    from syslog_intake import sanitize

    t = now()
    flows: Counter = Counter()
    sizes: Counter = Counter()
    sent: Counter = Counter()
    queries: Counter = Counter()
    apps: Counter = Counter()
    app_sizes: Counter = Counter()
    names: dict[str, str] = {}
    leases: dict[str, dict] = {}
    labels: dict[tuple, dict] = {}  # the rule and application last seen on a flow
    found: dict[tuple, dict] = {}
    kept: Counter = Counter()
    sessions: list[dict] = []
    counts: Counter = Counter()
    reports: Counter = Counter()  # lines per security profile, and those not read
    reported: dict[str, int] = {}
    asked: list[tuple] = []  # FortiGate's questions, until their answer is seen
    answered: set[tuple] = set()
    seen = intrusion_logs.Seen()
    for record in records:
        parsed = parse(record.get("raw"))
        stamp = log_spool.arrived(record, t)
        lookup = parsed.get("lookup") if parsed else None
        seen.line(lookup or parsed, _visited(record.get("raw"), parsed or {}), stamp)
        counts["messages"] += 1
        profile = _PROFILE.search(record["raw"][:2048])
        if profile or parsed is None:
            name = profile[1] if profile else "unread"
            reports[name] += 1
            reported[name] = max(stamp, reported.get(name, 0))
        if parsed is None:
            continue
        bucket = stamp - stamp % BUCKET
        if lookup:
            _count_lookup(lookup, bucket, queries, asked, answered)
        kind = parsed["kind"]
        counts[kind] += 1
        if parsed.get("session"):
            sessions.append(dict(parsed["session"], stamp=stamp))
        if kind == "traffic":
            key = (
                bucket,
                parsed["src"],
                parsed["dst"],
                parsed["dport"] or 0,
                parsed["proto"],
                parsed["action"],
            )
            # A teardown only adds the byte count to the connection already counted.
            flows[key] += 0 if parsed.get("teardown") else 1
            sizes[key] += parsed["bytes"]
            sent[key] += parsed["sent"]
            label = labels.setdefault(key, {"rule": None, "app": None})
            label["rule"] = parsed["rule"] or label["rule"]
            label["app"] = parsed["app"] or label["app"]
            if parsed.get("app") and parsed["action"] == "allow":
                used = (bucket, parsed["app"], parsed["app_source"])
                apps[used] += 0 if parsed.get("teardown") else 1
                app_sizes[used] += parsed["bytes"]
            if parsed.get("host") and len(names) < 2000:
                names[parsed["dst"]] = parsed["host"]
        elif kind == "dns":
            if parsed.get("reply"):
                continue  # Unbound logs the query and the reply: count one
            _count_lookup(parsed, bucket, queries, asked, answered)
        elif kind == "dhcp":
            leases[parsed["mac"]] = dict(parsed, stamp=stamp)
        elif kind == "event" and not parsed.get("quiet"):
            text = sanitize(parsed["text"])[:512]
            event = {k: parsed[k] for k in _EVENT_COLUMNS}
            # The same threat between the same two addresses is one row with a count.
            same = (parsed["category"], *event.values())
            same += (text,) if parsed["category"] != "threat" else ()
            if same in found:
                found[same]["hits"] += 1
                found[same]["stamp"] = max(found[same]["stamp"], stamp)
            elif kept[parsed["category"]] < EVENT_LIMIT:
                kept[parsed["category"]] += 1
                found[same] = dict(
                    event,
                    category=parsed["category"],
                    message=text,
                    stamp=stamp,
                    hits=1,
                )
    for turn, key in asked:
        if turn not in answered:
            queries[key] += 1
    for key, hits in flows.items():
        bucket, src, dst, dport, proto, action = key
        _upsert(
            c,
            "firewall_flows",
            {
                "firewall": firewall,
                "bucket": bucket,
                "src": src,
                "dst": dst,
                "dport": dport,
                "proto": proto,
                "action": action,
            },
            {"hits": hits, "bytes": sizes[key], "sent": sent[key]},
            tenant,
            site,
            labels[key],
        )
    for key, hits in apps.items():
        bucket, app, source = key
        _upsert(
            c,
            "firewall_apps",
            {"firewall": firewall, "bucket": bucket, "app": app, "source": source},
            {"hits": hits, "bytes": app_sizes[key]},
            tenant,
            site,
        )
    for address, name in names.items():
        if not run(
            c,
            """UPDATE firewall_names SET name=:n,last_seen=:s,firewall=:f
            WHERE tenant=:t AND site=:site AND address=:a""",
            n=name,
            s=t,
            f=firewall,
            t=tenant,
            site=site,
            a=address,
        ).rowcount:
            run(
                c,
                """INSERT INTO firewall_names(tenant,site,address,name,firewall,last_seen)
                VALUES(:t,:site,:a,:n,:f,:s)""",
                n=name,
                s=t,
                f=firewall,
                t=tenant,
                site=site,
                a=address,
            )
    for key, hits in queries.items():
        bucket, client, name, qtype, blocked = key
        _upsert(
            c,
            "firewall_dns",
            {
                "firewall": firewall,
                "bucket": bucket,
                "client": client,
                "name": name,
                "qtype": qtype,
                "blocked": blocked,
            },
            {"hits": hits},
            tenant,
            site,
        )
    for mac, lease in leases.items():
        if (
            records[0].get("late")
            and run(
                c,
                """SELECT 1 FROM firewall_leases WHERE tenant=:t AND site=:site AND mac=:m
            AND last_seen>:s""",
                t=tenant,
                site=site,
                m=mac,
                s=lease["stamp"],
            ).first()
        ):
            continue  # from an outage, and a newer lease is known
        if not run(
            c,
            """UPDATE firewall_leases SET ip=:ip,hostname=COALESCE(:h,hostname),last_seen=:s,
            state=:e,firewall=:f WHERE tenant=:t AND site=:site AND mac=:m""",
            ip=lease["ip"],
            h=lease["hostname"],
            s=lease["stamp"],
            e=lease["event"],
            f=firewall,
            t=tenant,
            site=site,
            m=mac,
        ).rowcount:
            run(
                c,
                """INSERT INTO firewall_leases(tenant,site,mac,ip,hostname,first_seen,last_seen,state,firewall)
                VALUES(:t,:site,:m,:ip,:h,:s,:s,:e,:f)""",
                t=tenant,
                site=site,
                m=mac,
                ip=lease["ip"],
                h=lease["hostname"],
                s=lease["stamp"],
                e=lease["event"],
                f=firewall,
            )
    if sessions:
        try:
            with c.begin_nested():
                vpn_clients.log(c, tenant, site, firewall, sessions, t)
        except Exception:  # noqa: BLE001 - client VPN must not cost the other lines
            logging.getLogger(__name__).warning("Client VPN sessions skipped")
    try:
        with c.begin_nested():
            intrusion.logs(c, {"t": tenant, "s": site}, seen)
    except Exception:
        logging.getLogger(__name__).exception("Log lines not compared with the rules")
    for event in found.values():
        run(
            c,
            """INSERT INTO firewall_events(id,tenant,site,firewall,stamp,category,message,
            type,severity,name,src,dst,dport,action,rule,account,hits)
            VALUES(:id,:tenant,:site,:firewall,:stamp,:category,:message,
            :type,:severity,:name,:src,:dst,:dport,:action,:rule,:account,:hits)""",
            id=secrets.token_hex(10),
            tenant=tenant,
            site=site,
            firewall=firewall,
            **event,
        )
    run(
        c,
        """UPDATE firewalls SET last_seen=:t,messages=messages+:n,traffic=traffic+:tr,
        dns=dns+:d,dhcp=dhcp+:h,events=events+:e WHERE id=:i""",
        t=t,
        n=counts["messages"],
        tr=counts["traffic"],
        d=counts["dns"],
        h=counts["dhcp"],
        e=counts["event"],
        i=firewall,
    )
    _note_profiles(c, firewall, reports, reported)
    if secrets.randbelow(300) == 0:
        prune(c)
    return dict(counts)


def _dashboard_event(raw):
    """(stamp, event) of one Meraki dashboard security event, or None."""
    try:
        at = datetime.fromisoformat(str(raw.get("ts")))
    except ValueError:
        return None
    kind = str(raw.get("eventType") or "")
    ends = {}
    for side in ("srcIp", "destIp"):
        value = str(raw.get(side) or "")
        host, _, port = value.rpartition(":")
        ends[side] = (host, port) if value.count(":") == 1 else (value, None)
    blocked = raw.get("blocked")
    if isinstance(blocked, bool):
        action = "block" if blocked else "allow"
    else:
        action = _outcome(raw.get("action"))
    name = raw.get("message")
    type_, severity = (
        "ips",
        {"1": "high", "2": "medium", "3": "low"}.get(str(raw.get("priority") or "")),
    )
    if kind == "File Scanned":
        disposition = str(raw.get("disposition") or "")
        if disposition.lower() == "clean":
            return None
        type_ = "virus"
        severity = "high" if disposition.lower() == "malicious" else "low"
        name = raw.get("canonicalName") or f"{disposition or 'Scanned'} file"
    elif kind == "TLS Decrypt Alert":
        type_, severity = "ssl", "info"
    name = name or kind or "Security event"
    return int(at.timestamp()), _event(
        "threat",
        name,
        type_,
        severity,
        name,
        ends["srcIp"][0],
        ends["destIp"][0],
        ends["destIp"][1] or raw.get("destinationPort"),
        action,
    )


def dashboard(c, tenant, site, firewall, rows, t):
    """Keep the security events the Meraki dashboard lists for one MX.

    Reads overlap, so each event is counted by the hour under an id made from what it
    says: reading it again changes nothing. An event the MX also sent by syslog is
    already here and is left out."""
    from syslog_intake import sanitize

    found: dict[str, dict] = {}
    for raw in rows:
        read = _dashboard_event(raw)
        if not read or read[0] < t - days() * 86400:
            continue
        stamp, parsed = read
        event = {k: parsed[k] for k in _EVENT_COLUMNS}
        hour = stamp - stamp % 3600
        mark = json.dumps([firewall, hour, list(event.values())])
        uid = "mk" + hashlib.sha256(mark.encode()).hexdigest()[:18]
        held = found.setdefault(
            uid,
            dict(
                event,
                stamp=stamp,
                hour=hour,
                hits=0,
                message=sanitize(parsed["text"])[:512],
            ),
        )
        held["hits"] += 1
        held["stamp"] = max(held["stamp"], stamp)
    new = 0
    for uid, event in list(found.items())[:EVENT_LIMIT]:
        hour = event.pop("hour")
        prior = run(c, "SELECT hits FROM firewall_events WHERE id=:i", i=uid).scalar()
        if prior is not None:
            if event["hits"] > prior:
                new += event["hits"] - prior
                run(
                    c,
                    "UPDATE firewall_events SET hits=:h,stamp=:s WHERE id=:i",
                    h=event["hits"],
                    s=event["stamp"],
                    i=uid,
                )
            continue
        if run(
            c,
            """SELECT 1 FROM firewall_events WHERE firewall=:f AND category='threat'
            AND id NOT LIKE 'mk%' AND src=:src AND dst=:dst AND stamp BETWEEN :a AND :b""",
            f=firewall,
            src=event["src"],
            dst=event["dst"],
            a=hour - 120,
            b=hour + 3720,
        ).first():
            continue
        new += event["hits"]
        run(
            c,
            """INSERT INTO firewall_events(id,tenant,site,firewall,stamp,category,message,
            type,severity,name,src,dst,dport,action,rule,account,hits)
            VALUES(:id,:tenant,:site,:firewall,:stamp,'threat',:message,
            :type,:severity,:name,:src,:dst,:dport,:action,:rule,:account,:hits)""",
            id=uid,
            tenant=tenant,
            site=site,
            firewall=firewall,
            **event,
        )
    run(
        c,
        "UPDATE firewalls SET cloud_read=:t,events=events+:n WHERE id=:i",
        t=t,
        n=new,
        i=firewall,
    )
    return new


def _count_lookup(lookup, bucket, queries, asked, answered):
    """Count one DNS lookup. A FortiGate that logs every lookup writes the question and
    the answer: the answer counts, because it says whether the name was blocked."""
    client, name = lookup.get("client") or "", lookup["name"]
    qtype = lookup.get("qtype") or ""
    key = (bucket, client, name, qtype, int(lookup["blocked"]))
    turn = (client, name, qtype, lookup.get("number"))
    if lookup.get("question"):
        asked.append((turn, key))
        return
    answered.add(turn)
    queries[key] += 1


def _profiles(text) -> dict | None:
    try:
        found = json.loads(text) if text else None
    except ValueError:
        return None
    return found if isinstance(found, dict) else None


def _note_profiles(c, firewall, reports, reported):
    """Add to what the firewall's security profiles sent. After the counts above, so
    that this row is held and two sensors do not overwrite each other."""
    held = run(c, "SELECT profiles FROM firewalls WHERE id=:i", i=firewall).scalar()
    kept = _profiles(held) or {}
    for name, lines in reports.items():
        if name in kept or len(kept) < 30:
            before = kept.get(name, [0, 0])
            kept[name] = [before[0] + lines, max(before[1], reported[name])]
    text = json.dumps(kept, sort_keys=True)
    if text != held:
        run(c, "UPDATE firewalls SET profiles=:p WHERE id=:i", p=text, i=firewall)


def _upsert(c, table, key, add, tenant, site, label=None):
    """Add to a row's counts. A label is replaced when the new lines carry one."""
    label = label or {}
    where = " AND ".join(f"{k}=:{k}" for k in key)
    sets = ",".join(
        [f"{k}={k}+:{k}_add" for k in add]
        + [f"{k}=COALESCE(:{k}_new,{k})" for k in label]
    )
    extra = {f"{k}_add": v for k, v in add.items()}
    extra |= {f"{k}_new": v for k, v in label.items()}
    if run(c, f"UPDATE {table} SET {sets} WHERE {where}", **key, **extra).rowcount:
        return
    columns = ["tenant", "site", *key, *add, *label]
    values = {"tenant": tenant, "site": site, **key, **add, **label}
    run(
        c,
        f"INSERT INTO {table}({','.join(columns)}) VALUES({','.join(':' + k for k in columns)})",
        **values,
    )


def days() -> int:
    """Settings > History, else STRATUM_FIREWALL_DAYS."""
    return int(history.days("firewall"))


def prune(c):
    cut = now() - days() * 86400
    for table, column in (
        ("firewall_flows", "bucket"),
        ("firewall_dns", "bucket"),
        ("firewall_apps", "bucket"),
        ("firewall_names", "last_seen"),
        ("firewall_events", "stamp"),
    ):
        run(c, f"DELETE FROM {table} WHERE {column}<:cut", cut=cut)
    run(c, "DELETE FROM firewall_leases WHERE last_seen<:cut", cut=now() - 30 * 86400)


# ------------------------------------------------------------------ console


def _where(user, site, alias):
    _scope(user, site)
    return (
        f"{alias}.tenant=:tenant AND (:scope='' OR {alias}.site=:scope) AND (:site='' OR {alias}.site=:site)",
        {"tenant": user["tenant"], "scope": user["scope"] or "", "site": site or ""},
    )


def listing(user, site=""):
    where, params = _where(user, site, "f")
    with db.engine.connect() as c:
        rows = run(
            c,
            f"""SELECT f.id,f.site,f.name,f.address,f.vendor,f.created,f.last_seen,f.messages,
            f.traffic,f.dns,f.dhcp,f.events,f.profiles,f.device,f.cloud,f.cloud_read FROM firewalls f WHERE {where} ORDER BY f.site,f.name""",
            **params,
        ).mappings()
        out = [dict(r) for r in rows]
        connected = {
            r.site
            for r in run(
                c,
                """SELECT DISTINCT site FROM site_connectors WHERE tenant=:t AND revoked IS NULL
                AND certificate IS NOT NULL""",
                t=user["tenant"],
            )
        }
    for item in out:
        item["connector"] = item["site"] in connected
        item["profiles"] = _profiles(item["profiles"])
    return {"firewalls": out, "vendors": VENDORS, "days": days()}


def summary(user, site="", hours=24, firewall=""):
    """Top talkers, destinations, ports, blocked traffic, DNS and DHCP for the window."""
    hours = max(1, min(int(hours), 24 * days()))
    since = now() - hours * 3600
    since -= since % BUCKET
    limit = 15
    out: dict = {"hours": hours}
    with db.engine.connect() as c:
        where, params = _where(user, site, "f")
        params.update(since=since, fw=firewall or "", limit=limit)
        scope = f"{where} AND f.bucket>=:since AND (:fw='' OR f.firewall=:fw)"

        def rows(sql):
            return [dict(r) for r in run(c, sql, **params).mappings()]

        out["totals"] = rows(
            f"""SELECT f.action,SUM(f.hits) AS hits,SUM(f.bytes) AS bytes,COUNT(DISTINCT f.src) AS sources
            FROM firewall_flows f WHERE {scope} GROUP BY f.action"""
        )
        out["clients"] = rows(
            f"""SELECT f.src AS address,SUM(f.hits) AS hits,SUM(f.bytes) AS bytes,
            SUM(CASE WHEN f.action='block' THEN f.hits ELSE 0 END) AS blocked,
            COUNT(DISTINCT f.dst) AS destinations
            FROM firewall_flows f WHERE {scope} GROUP BY f.src ORDER BY SUM(f.hits) DESC LIMIT :limit"""
        )
        out["destinations"] = rows(
            f"""SELECT f.dst AS address,SUM(f.hits) AS hits,SUM(f.bytes) AS bytes,COUNT(DISTINCT f.src) AS clients
            FROM firewall_flows f WHERE {scope} AND f.action='allow' GROUP BY f.dst
            ORDER BY SUM(f.hits) DESC LIMIT :limit"""
        )
        # By volume, for the Network-wide page. Bytes are 0 where the firewall logs
        # no session sizes, so connections break the tie.
        out["talkers"] = rows(
            f"""SELECT f.src AS address,SUM(f.hits) AS hits,SUM(f.bytes) AS bytes,
            COUNT(DISTINCT f.dst) AS destinations
            FROM firewall_flows f WHERE {scope} AND f.action='allow' GROUP BY f.src
            ORDER BY SUM(f.bytes) DESC,SUM(f.hits) DESC LIMIT :limit"""
        )
        out["top_destinations"] = rows(
            f"""SELECT f.dst AS address,SUM(f.hits) AS hits,SUM(f.bytes) AS bytes,
            COUNT(DISTINCT f.src) AS clients
            FROM firewall_flows f WHERE {scope} AND f.action='allow' GROUP BY f.dst
            ORDER BY SUM(f.bytes) DESC,SUM(f.hits) DESC LIMIT :limit"""
        )
        where_a, _ = _where(user, site, "a")
        out["applications"] = rows(
            f"""SELECT a.app AS name,MIN(a.source) AS source,SUM(a.hits) AS hits,SUM(a.bytes) AS bytes
            FROM firewall_apps a WHERE {where_a} AND a.bucket>=:since
            AND (:fw='' OR a.firewall=:fw) GROUP BY a.app
            ORDER BY SUM(a.bytes) DESC,SUM(a.hits) DESC LIMIT :limit"""
        )
        where_n, _ = _where(user, site, "n")
        shown = {r["address"] for r in out["destinations"] + out["top_destinations"]}
        out["destination_names"] = {
            r.address: r.name
            for r in run(
                c,
                f"SELECT n.address,n.name FROM firewall_names n WHERE {where_n}",
                **{
                    k: v for k, v in params.items() if k not in ("since", "fw", "limit")
                },
            )
            if r.address in shown
        }
        out["ports"] = rows(
            f"""SELECT f.proto,f.dport AS port,SUM(f.hits) AS hits,SUM(f.bytes) AS bytes
            FROM firewall_flows f WHERE {scope} AND f.action='allow' GROUP BY f.proto,f.dport
            ORDER BY SUM(f.hits) DESC LIMIT :limit"""
        )
        out["blocked"] = rows(
            f"""SELECT f.src,f.dst,f.proto,f.dport AS port,SUM(f.hits) AS hits
            FROM firewall_flows f WHERE {scope} AND f.action='block' GROUP BY f.src,f.dst,f.proto,f.dport
            ORDER BY SUM(f.hits) DESC LIMIT :limit"""
        )
        out["rules"] = rows(
            f"""SELECT f.rule AS name,SUM(f.hits) AS hits,SUM(f.bytes) AS bytes,
            SUM(CASE WHEN f.action='block' THEN f.hits ELSE 0 END) AS blocked
            FROM firewall_flows f WHERE {scope} AND f.rule IS NOT NULL GROUP BY f.rule
            ORDER BY SUM(f.hits) DESC LIMIT :limit"""
        )
        out["timeline"] = rows(
            f"""SELECT f.bucket,f.action,SUM(f.hits) AS hits FROM firewall_flows f WHERE {scope}
            GROUP BY f.bucket,f.action ORDER BY f.bucket"""
        )
        where_q, _ = _where(user, site, "q")
        dns = f"{where_q} AND q.bucket>=:since AND (:fw='' OR q.firewall=:fw)"
        out["domains"] = rows(
            f"""SELECT q.name,SUM(q.hits) AS hits,COUNT(DISTINCT q.client) AS clients,MAX(q.blocked) AS blocked
            FROM firewall_dns q WHERE {dns} GROUP BY q.name ORDER BY SUM(q.hits) DESC LIMIT :limit"""
        )
        out["blocked_domains"] = rows(
            f"""SELECT q.name,SUM(q.hits) AS hits,COUNT(DISTINCT q.client) AS clients
            FROM firewall_dns q WHERE {dns} AND q.blocked=1 GROUP BY q.name ORDER BY SUM(q.hits) DESC LIMIT :limit"""
        )
        out["dns_clients"] = rows(
            f"""SELECT q.client AS address,SUM(q.hits) AS hits,COUNT(DISTINCT q.name) AS names
            FROM firewall_dns q WHERE {dns} AND q.client<>'' GROUP BY q.client ORDER BY SUM(q.hits) DESC LIMIT :limit"""
        )
        where_l, _ = _where(user, site, "l")
        out["leases"] = rows(
            f"""SELECT l.site,l.mac,l.ip,l.hostname,l.first_seen,l.last_seen,l.state FROM firewall_leases l
            WHERE {where_l} AND (:fw='' OR l.firewall=:fw) ORDER BY l.last_seen DESC LIMIT 500"""
        )
        where_e, _ = _where(user, site, "e")
        out["events"] = rows(
            f"""SELECT e.stamp,e.site,e.category,e.message FROM firewall_events e
            WHERE {where_e} AND e.stamp>=:since AND (:fw='' OR e.firewall=:fw)
            ORDER BY e.stamp DESC LIMIT 200"""
        )
        out["security"] = rows(
            f"""SELECT COALESCE(e.severity,'info') AS severity,SUM(e.hits) AS hits
            FROM firewall_events e WHERE {where_e} AND e.category='threat'
            AND e.stamp>=:since AND (:fw='' OR e.firewall=:fw)
            GROUP BY COALESCE(e.severity,'info')"""
        )
        out["clients_named"] = _names(c, user, site)
    if user["role"] != "admin":
        from syslog_intake import mask_users

        for event in out["events"]:
            event["message"] = mask_users(event["message"])
        for lease in out["leases"]:
            lease["mac"] = _masked_mac(lease["mac"])
    if user.get("monitor_only"):
        # Monitor-only access shows traffic totals but no client details
        # (tenancy.require_clients), as on every other client view.
        for key in ("clients", "talkers", "dns_clients", "leases", "blocked", "events"):
            out[key] = []
        out["clients_named"] = {}
    return out


def _window(user, site, alias, hours, firewall):
    """Site, firewall and time of a log tab as SQL, for people who may see clients."""
    from tenancy import require_clients

    require_clients(user)
    where, params = _where(user, site, alias)
    hours = max(1, min(int(hours), 24 * days()))
    params.update(since=now() - hours * 3600, fw=firewall or "")
    return f"{where} AND (:fw='' OR {alias}.firewall=:fw)", params


def _like(text) -> str:
    text = str(text).strip().lower()[:120]
    return "%" + re.sub(r"([!%_])", r"!\1", text) + "%"


def _paged(c, sql, columns, order, params, offset):
    """One page of rows, how many match (counted up to COUNTED) and the next offset."""
    offset = max(0, min(int(offset), COUNTED))
    total = run(
        c, f"SELECT COUNT(*) FROM (SELECT 1 AS one {sql} LIMIT {COUNTED}) x", **params
    ).scalar()
    rows = [
        dict(r)
        for r in run(
            c,
            f"SELECT {columns} {sql} ORDER BY {order} LIMIT {PAGE + 1} OFFSET {offset}",
            **params,
        ).mappings()
    ]
    return {
        "rows": rows[:PAGE],
        "total": total,
        "capped": total >= COUNTED,
        "next": offset + PAGE if len(rows) > PAGE else None,
    }


def _addresses_named(c, user, site, params):
    """The addresses whose host name holds the words, as SQL parameters. Looked up
    once, so a search does not go through the leases for every connection."""
    where, scope = _where(user, site, "n")
    found = set()
    for table, column, name in (
        ("firewall_leases", "ip", "hostname"),
        ("firewall_names", "address", "name"),
    ):
        found |= {
            r.address
            for r in run(
                c,
                f"""SELECT DISTINCT n.{column} AS address FROM {table} n WHERE {where}
                AND n.{column} IS NOT NULL AND LOWER(n.{name}) LIKE :words ESCAPE '!'
                LIMIT 200""",
                words=params["words"],
                **scope,
            )
        }
    named = {f"n{i}": address for i, address in enumerate(sorted(found))}
    params.update(named)
    return ",".join(f":{k}" for k in named) or "NULL"


def _label_addresses(c, user, site, out):
    """Host names of the addresses on a page: from DHCP, else as the firewall named them."""
    shown = {r[k] for r in out["rows"] for k in ("src", "dst") if r.get(k)}
    where, params = _where(user, site, "n")
    names = {}
    if shown:
        marks = ",".join(f":a{i}" for i in range(len(shown)))
        params.update({f"a{i}": a for i, a in enumerate(sorted(shown))})
        for r in run(
            c,
            f"SELECT n.address,n.name FROM firewall_names n WHERE {where} AND n.address IN ({marks})",
            **params,
        ):
            names[r.address] = r.name
    names |= {ip: name for ip, name in _names(c, user, site).items() if ip in shown}
    out["names"] = names
    return out


def traffic(user, site="", hours=24, firewall="", action="", q="", offset=0, until=0):
    """The traffic log: connections between two addresses, per ten minutes, newest first."""
    where, params = _window(user, site, "f", hours, firewall)
    params["since"] -= params["since"] % BUCKET
    params["until"] = int(until) or now()
    sql = (
        f"FROM firewall_flows f WHERE {where} AND f.bucket>=:since AND f.bucket<=:until"
    )
    if action:
        sql += " AND f.action=:action"
        params["action"] = action
    if q.strip():
        params["words"] = _like(q)
        with db.engine.connect() as c:
            owned = _addresses_named(c, user, site, params)
        sql += f""" AND (f.src LIKE :words ESCAPE '!' OR f.dst LIKE :words ESCAPE '!'
            OR LOWER(f.rule) LIKE :words ESCAPE '!' OR LOWER(f.app) LIKE :words ESCAPE '!'
            OR f.proto LIKE :words ESCAPE '!' OR f.src IN ({owned}) OR f.dst IN ({owned})"""
        if q.strip().isdecimal() and int(q) <= 65535:
            sql += " OR f.dport=:port"
            params["port"] = int(q)
        sql += ")"
    with db.engine.connect() as c:
        out = _paged(
            c,
            sql,
            "f.bucket,f.site,f.firewall,f.src,f.dst,f.dport,f.proto,f.action,f.rule,f.app,f.hits,f.bytes",
            "f.bucket DESC,f.hits DESC,f.firewall,f.src,f.dst,f.dport,f.proto,f.action",
            params,
            offset,
        )
        out["until"] = params["until"]
        return _label_addresses(c, user, site, out)


def events(
    user,
    group,
    site="",
    hours=24,
    firewall="",
    type="",
    severity="",
    action="",
    q="",
    offset=0,
    until=0,
):
    """Security events, VPN, or sign-ins, changes and system messages, newest first."""
    from syslog_intake import mask_users

    if group not in GROUPS:
        raise HTTPException(404, "There is no such log.")
    where, params = _window(user, site, "e", hours, firewall)
    params["until"] = int(until) or now()
    kinds = ",".join(f"'{k}'" for k in GROUPS[group])
    # Events from before migration 129 have no type: their category stands in.
    kind = (
        "COALESCE(e.type,CASE WHEN e.category='auth' THEN 'signin' ELSE e.category END)"
    )
    level = "COALESCE(e.severity,'info')"
    scope = (
        f"FROM firewall_events e WHERE {where} AND e.category IN ({kinds}) "
        "AND e.stamp>=:since AND e.stamp<=:until"
    )
    sql, chosen = scope, dict(params)
    for column, value, name in (
        (kind, type, "type"),
        (level, severity, "severity"),
        ("e.action", action, "action"),
    ):
        if value:
            sql += f" AND {column}=:{name}"
            chosen[name] = value
    full = user["role"] == "admin"
    if q.strip():
        chosen["words"] = _like(q)
        # Viewers do not see user names, so they cannot search for them either.
        columns = ["e.name", "e.src", "e.dst", "e.rule"]
        columns += ["e.message", "e.account"] if full else []
        words = " OR ".join(f"LOWER({c}) LIKE :words ESCAPE '!'" for c in columns)
        with db.engine.connect() as c:
            owned = _addresses_named(c, user, site, chosen)
        sql += f" AND ({words} OR e.src IN ({owned}) OR e.dst IN ({owned}))"
    with db.engine.connect() as c:

        def count(column, extra="", limit=20):
            return [
                dict(r)
                for r in run(
                    c,
                    f"""SELECT {column} AS name,SUM(e.hits) AS hits,
                    SUM(CASE WHEN e.action='block' THEN e.hits ELSE 0 END) AS blocked,
                    SUM(CASE WHEN e.action='failed' THEN e.hits ELSE 0 END) AS failed
                    {scope} {extra} GROUP BY {column} ORDER BY SUM(e.hits) DESC LIMIT {limit}""",
                    **params,
                ).mappings()
            ]

        out = _paged(
            c,
            sql,
            f"""e.id,e.stamp,e.site,e.firewall,e.category,{kind} AS type,{level} AS severity,
            e.name,e.src,e.dst,e.dport,e.action,e.rule,e.account,e.hits,e.message""",
            "e.stamp DESC,e.id",
            chosen,
            offset,
        )
        out["until"] = params["until"]
        out["types"], out["severities"] = count(kind), count(level)
        if group == "security":
            out["top"] = count("e.name", "AND e.name IS NOT NULL", 8)
            out["sources"] = count("e.src", "AND e.src IS NOT NULL", 8)
        _label_addresses(c, user, site, out)
        if out.get("sources"):
            leases_ = _names(c, user, site)
            for r in out["sources"]:
                if r["name"] in leases_:
                    out["names"][r["name"]] = leases_[r["name"]]
    if not full:
        for row in out["rows"]:
            if row["account"]:
                row["message"] = row["message"].replace(row["account"], "***")
                row["account"] = "***"
            row["message"] = mask_users(row["message"])
    return out


def _masked_mac(mac):
    return "••:••:••:" + mac[-8:] if mac else mac


def _names(c, user, site):
    """IP -> host name from DHCP leases, to label talkers."""
    where, params = _where(user, site, "l")
    return {
        r.ip: r.hostname
        for r in run(
            c,
            f"SELECT l.ip,l.hostname FROM firewall_leases l WHERE {where} AND l.hostname IS NOT NULL",
            **params,
        )
    }


def leases(user, site=""):
    """DHCP leases seen from firewalls: for the Clients page (MAC, IP, host name)."""
    from tenancy import require_clients

    require_clients(user)
    where, params = _where(user, site, "l")
    with db.engine.connect() as c:
        out = {
            "leases": [
                dict(r)
                for r in run(
                    c,
                    f"""SELECT l.site,l.mac,l.ip,l.hostname,l.last_seen FROM firewall_leases l
                    WHERE {where} ORDER BY l.last_seen DESC LIMIT 5000""",
                    **params,
                ).mappings()
            ]
        }
    if user["role"] != "admin":
        for lease in out["leases"]:
            lease["mac"] = _masked_mac(lease["mac"])
    return out
