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
- ``event``: threats, VPN and administrator sign-ins, kept as short sanitized text.

Lines are folded into ten-minute buckets before they are written, so a busy
firewall costs a few rows per client and destination instead of one per line.
Raw lines are never stored. Formats (auto-detected per line):

| Firewall | Traffic | DHCP | DNS |
|---|---|---|---|
| pfSense, OPNsense | filterlog CSV | dhcpd, Kea, dnsmasq | Unbound, dnsmasq |
| UniFi gateways, Linux, MikroTik | iptables/nftables, RouterOS firewall | dnsmasq | dnsmasq |
| FortiGate | type=traffic key=value | DHCP event log | type=dns |
| Palo Alto | TRAFFIC CSV | (DHCP lines when logged) | — |
| Cisco ASA / FTD | 106023, 106100, 302013-302016 | — | — |
| WatchGuard Firebox | Fireware traffic log (msg_id 3000-xxxx) | dhcpd lines | — |
| SonicWall, Sophos, Meraki MX | key=value logs | Meraki DHCP events | — |
"""

from __future__ import annotations

import csv
import ipaddress
import logging
import re
import secrets
from collections import Counter, defaultdict

from fastapi import HTTPException
from pydantic import BaseModel, Field

import db
import history
import vpn_clients
from db import now, run

BUCKET = 600
EVENT_LIMIT = 200  # event rows kept per batch, at most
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
        "rule": str(rule)[:60] if rule else None,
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
    if code.startswith(("1130", "6050", "7160", "7220", "7370")):
        return {
            "kind": "event",
            "category": "vpn" if code[:2] in ("71", "72", "73") else "auth",
            "text": text,
        }
    if code.startswith(
        (
            "4000",
            "4001",
            "4002",
            "4003",
            "4004",
            "4005",
            "4006",
            "4007",
            "4008",
            "4009",
            "4300",
        )
    ):
        return {"kind": "event", "category": "threat", "text": text}
    return None


def _paloalto(body: str):
    """PAN-OS TRAFFIC and THREAT CSV (default syslog format)."""
    match = re.search(
        r"(?:^|\s)(\d),(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d),(\w+),(TRAFFIC|THREAT|SYSTEM|GLOBALPROTECT),",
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
        )
    if kind == "THREAT" and len(f) > 32:
        return {
            "kind": "event",
            "category": "threat",
            "text": f"{f[4]} {f[32] if len(f) > 32 else ''} from {f[7]} to {f[8]} action {f[30]}",
        }
    if kind == "GLOBALPROTECT":
        return {"kind": "event", "category": "vpn", "text": ",".join(f[3:12])}
    return None


_WATCHGUARD = re.compile(
    rf"\b(Allow|Deny)\s+({_IP})\s+({_IP})\s+(\S+?)/(\w+)(?:\s+(\d+)\s+(\d+))?"
)


def _watchguard(body: str):
    """Fireware traffic log: disposition, source, destination, service/protocol,
    ports, interfaces, ..., (policy), then key="value" details."""
    match = _WATCHGUARD.search(body[:2048])
    if not match:
        return None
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
        app=kv.get("app_name"),
        service=service,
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
        return _traffic(
            kv.get("action"),
            kv.get("proto"),
            kv["srcip"],
            kv["dstip"],
            kv.get("srcport"),
            kv.get("dstport"),
            _bytes(kv.get("sentbyte", 0), kv.get("rcvdbyte", 0)),
            rule=kv.get("policyname") or kv.get("policyid"),
            app=kv.get("app"),
            service=kv.get("service"),
            host=kv.get("hostname") or kv.get("dstinetsvc"),
        )
    if kind == "dns" or sub in ("dns", "dns-query", "dns-response"):
        name = _qname(kv.get("qname"))
        client = _ip(kv.get("srcip"))
        if name and client:
            return {
                "kind": "dns",
                "client": client,
                "name": name,
                "qtype": (kv.get("qtype") or "")[:10] or None,
                "blocked": _action(kv.get("action", "pass")) == "block",
            }
    if kind == "event" and (
        "dhcp" in (kv.get("logdesc", "") + kv.get("msg", "")).lower()
    ):
        return _lease(kv.get("ip"), kv.get("mac"), kv.get("hostname"), "ack")
    if (
        kind == "utm" or sub in ("ips", "virus", "webfilter", "anomaly", "app-ctrl")
    ) and (_action(kv.get("action")) == "block" or sub in ("ips", "virus", "anomaly")):
        return {
            "kind": "event",
            "category": "threat",
            "text": " ".join(
                filter(
                    None,
                    [
                        sub,
                        kv.get("attack") or kv.get("virus") or kv.get("hostname"),
                        "from",
                        kv.get("srcip"),
                        "action",
                        kv.get("action"),
                    ],
                )
            ),
        }
    if kind == "event" and sub == "vpn":
        return {
            "kind": "event",
            "category": "vpn",
            "text": kv.get("msg") or kv.get("logdesc") or "VPN event",
        }
    if kind == "event" and kv.get("logdesc", "").lower().startswith("admin login"):
        return {
            "kind": "event",
            "category": "auth",
            "text": kv.get("msg") or kv["logdesc"],
        }
    return None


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
    )


def _sophos(kv: dict):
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
    )


def _meraki(body: str, kv: dict):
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
        record = record or {"kind": "event", "category": "vpn", "text": body}
        record["session"] = session
    return record


def _parse(raw) -> dict | None:
    text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw or "")
    text = text[:8192]
    body = _PRI.sub("", text, count=1)
    record = None
    if "filterlog" in body:
        record = _filterlog(body)
    elif "%ASA-" in body or "%FTD-" in body:
        record = _asa(body)
    elif ",TRAFFIC," in body or ",THREAT," in body or ",GLOBALPROTECT," in body:
        record = _paloalto(body)
    elif 'msg_id="3000-' in body or 'msg_id="3001-' in body:
        record = _watchguard(body)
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
            record = _fortigate(kv)
        elif "log_type" in kv:
            record = _sophos(kv)
        elif kv.get("id") == "firewall" or "sn" in kv and "fw" in kv:
            record = _sonicwall(kv)
        else:
            record = _meraki(body, kv)
    if record is None:
        for category, pattern in _EVENTS:
            if pattern.search(body):
                record = {"kind": "event", "category": category, "text": body}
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
            "SELECT address FROM firewalls WHERE tenant=:t AND site=:s ORDER BY address",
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


def remove(user, uid):
    from tenancy import audit, require_admin

    require_admin(user)
    with db.engine.begin() as c:
        row = run(
            c,
            """SELECT id,site,name,address FROM firewalls WHERE id=:i AND tenant=:t
            AND (:scope='' OR site=:scope)""",
            i=uid,
            t=user["tenant"],
            scope=user["scope"] or "",
        ).first()
        if not row:
            raise HTTPException(404, "Firewall unavailable")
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
        audit(c, user, "remove firewall", f"{row.name} {row.address}", row.site)
    return True


# ------------------------------------------------------------------ intake


def split(c, remote, records):
    """Take a connector's syslog records apart: firewall lines go here, the rest
    back to the switch syslog store. Returns the records that are not a firewall's."""
    try:
        rows = run(
            c,
            "SELECT id,address FROM firewalls WHERE tenant=:t AND site=:s",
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


def _stamp(record, t):
    received = record.get("received")
    if isinstance(received, (int, float)) and abs(received - t) < 86400:
        return int(received)
    return t


def ingest(c, tenant, site, firewall, records):
    """Parse, fold into buckets and store one firewall's lines."""
    from syslog_intake import sanitize

    t = now()
    flows: Counter = Counter()
    sizes: Counter = Counter()
    queries: Counter = Counter()
    apps: Counter = Counter()
    app_sizes: Counter = Counter()
    names: dict[str, str] = {}
    leases: dict[str, dict] = {}
    found: list[dict] = []
    sessions: list[dict] = []
    counts: Counter = Counter()
    for record in records:
        parsed = parse(record.get("raw"))
        counts["messages"] += 1
        if parsed is None:
            continue
        stamp = _stamp(record, t)
        bucket = stamp - stamp % BUCKET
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
            if parsed.get("app") and parsed["action"] == "allow":
                used = (bucket, parsed["app"], parsed["app_source"])
                apps[used] += 0 if parsed.get("teardown") else 1
                app_sizes[used] += parsed["bytes"]
            if parsed.get("host") and len(names) < 2000:
                names[parsed["dst"]] = parsed["host"]
        elif kind == "dns":
            if parsed.get("reply"):
                continue  # Unbound logs the query and the reply: count one
            key = (
                bucket,
                parsed.get("client") or "",
                parsed["name"],
                parsed.get("qtype") or "",
                int(parsed["blocked"]),
            )
            queries[key] += 1
        elif kind == "dhcp":
            leases[parsed["mac"]] = dict(parsed, stamp=stamp)
        elif kind == "event" and len(found) < EVENT_LIMIT:
            found.append(
                {
                    "category": parsed["category"],
                    "text": sanitize(parsed["text"])[:512],
                    "stamp": stamp,
                }
            )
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
            {"hits": hits, "bytes": sizes[key]},
            tenant,
            site,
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
    for event in found:
        run(
            c,
            """INSERT INTO firewall_events(id,tenant,site,firewall,stamp,category,message)
            VALUES(:i,:t,:s,:f,:stamp,:k,:m)""",
            i=secrets.token_hex(10),
            t=tenant,
            s=site,
            f=firewall,
            stamp=event["stamp"],
            k=event["category"],
            m=event["text"],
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
    if secrets.randbelow(300) == 0:
        prune(c)
    return dict(counts)


def _upsert(c, table, key, add, tenant, site):
    where = " AND ".join(f"{k}=:{k}" for k in key)
    sets = ",".join(f"{k}={k}+:{k}_add" for k in add)
    extra = {f"{k}_add": v for k, v in add.items()}
    if run(c, f"UPDATE {table} SET {sets} WHERE {where}", **key, **extra).rowcount:
        return
    columns = ["tenant", "site", *key, *add]
    values = {"tenant": tenant, "site": site, **key, **add}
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
            f.traffic,f.dns,f.dhcp,f.events FROM firewalls f WHERE {where} ORDER BY f.site,f.name""",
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
        for key in ("clients", "talkers", "dns_clients", "leases", "blocked"):
            out[key] = []
        out["clients_named"] = {}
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
