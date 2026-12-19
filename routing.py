"""Fixed read profiles and bounded normalization. Never retain command output."""

import ipaddress
import os
import re

# Release references and transport requirements are in docs/routing.md.
TABLES = {"IPv4": "show ip route", "IPv6": "show ipv6 route"}
NX = {
    **TABLES,
    "BGP": "show bgp summary",
    "OSPF": "show ip ospf neighbors",
    "OSPFv3": "show ospfv3 neighbors",
    "IS-IS": "show isis adjacency",
    "EIGRP": "show ip eigrp neighbor detail",
    "RIP": "show ip rip neighbor",
    "PIM": "show ip pim neighbor",
}
XE = {
    **TABLES,
    "BGP": "show ip bgp summary",
    "OSPF": "show ip ospf neighbor",
    "OSPFv3": "show ospfv3 neighbor",
    "EIGRP": "show ip eigrp neighbors",
    # IS-IS paths are available from the route tables.
    "PIM": "show ip pim neighbor",
}
EOS = {
    **TABLES,
    "BGP": "show ip bgp summary",
    "OSPF": "show ip ospf neighbor",
    "IS-IS": "show isis neighbors",
    "PIM": "show ip pim neighbor",
}
# Firewalls are read over SNMP in their poll (drivers.SnmpFirewall.routing), not by
# show commands: these name the MIB tables instead.
FIREWALL = {
    "IPv4": "SNMP IP-FORWARD-MIB inetCidrRouteTable (or ipCidrRouteTable, ipRouteTable)",
    "IPv6": "SNMP IP-FORWARD-MIB inetCidrRouteTable",
    "BGP": "SNMP BGP4-MIB bgpPeerTable",
    "OSPF": "SNMP OSPF-MIB ospfNbrTable",
}
FIREWALLS = (
    "fortigate",
    "asa",
    "ftd",
    "panos",
    "watchguard",
    "sonicwall",
    "sophos",
    "pfsense",
    "opnsense",
    "checkpoint",
    "srx",
    "mikrotik",
    "barracuda",
    "firewall",
)
MAX_ROWS = 4096


def enabled():
    """Routing reads are on unless the operator sets STRATUM_ROUTING=0.

    They are fixed show commands over the monitoring login, so they follow the
    monitoring-only default. The server decides for its connector sites too.
    """
    return os.getenv("STRATUM_ROUTING", "1").strip().lower() not in (
        "0",
        "false",
        "off",
    )


def host_key(c, uid):
    """The confirmed SSH host key for routing reads: the one trusted on the Routing
    page, otherwise the one trusted in the device page's Terminal setup."""
    from sqlalchemy import text

    row = c.execute(
        text(
            """SELECT d.ssh_key, a.host_key FROM devices d
            LEFT JOIN console_access a ON a.device=d.id WHERE d.id=:i"""
        ),
        {"i": uid},
    ).first()
    return (row[0] or row[1]) if row else None


def profile(platform, release):
    version = str(release or "")
    if platform in FIREWALLS:
        return FIREWALL
    if platform == "nxos" and re.match(r"^(?:9\.3|10\.[1-5])\(", version):
        return NX
    # 26.1 and 26.2 follow 17.18 and keep its exec output (drivers.XE_TABLES matches too).
    if platform == "iosxe" and re.match(
        r"^(?:16\.12|17\.(?:[3-9]|1[0-8])|26\.[12])(?:\.|$)", version
    ):
        return XE
    if platform == "ios" and version.startswith("15.2"):
        return {"IPv4": TABLES["IPv4"]}
    if platform == "eos" and re.match(r"^4\.(?:2[0-9]|3[0-5])\.", version):
        return EOS
    if platform == "sonic":
        return {**TABLES, "BGP": "show ip bgp summary"}
    return {}


def address(value):
    try:
        return str(ipaddress.ip_address(value.strip(",[]")))
    except ValueError:
        return None


IFACE = re.compile(
    r"(?:eth(?:ernet)?|gi(?:gabitethernet)?|te(?:ngigabitethernet)?|fa(?:stethernet)?|hu(?:ndredgige)?|po(?:rt-channel)?|vl(?:an)?|lo(?:opback)?|null|mgmt|tunnel|bond|swp)[0-9][0-9/.:_-]{0,30}",
    re.IGNORECASE,
)
CODES = {
    "S": "Static",
    "C": "Connected",
    "L": "Local",
    "B": "BGP",
    "O": "OSPF",
    "D": "EIGRP",
    "I": "IS-IS",
    "R": "RIP",
    "K": "Kernel",
    "A": "Aggregate",
}
SOURCES = {
    "static": "Static",
    "direct": "Connected",
    "connected": "Connected",
    "local": "Local",
    "bgp": "BGP",
    "ospf": "OSPF",
    "ospfv3": "OSPFv3",
    "isis": "IS-IS",
    "eigrp": "EIGRP",
    "rip": "RIP",
}


def routes(output, family):
    vrf = "default"
    rows = []
    prefix = proto = None
    recognized = False
    for line in output.splitlines():
        s = line.strip()
        if not s:
            continue
        head = re.search(
            r'(?i)(?:routing table:|route table for VRF|vrf:)\s*["\']?([\w.-]{1,64})', s
        )
        if head:
            vrf = head[1]
            prefix = None
            continue
        if re.search(r"(?i)\b(?:no routes|0 entries|0 routes)\b", s):
            recognized = True
        # NX-OS has a prefix line followed by one or more selected paths.
        dest = re.match(r"^([0-9a-fA-F:.]+/\d+),\s*ubest/mbest:", s)
        if dest:
            proto = None
            prefix = str(ipaddress.ip_network(dest[1], strict=False))
            continue
        match = re.match(
            r"^([SCBLDOiIRKA])(?:[>*+% ]|IA|E[12]|EX|E|I|N[12]|[12]|L[12])*\s+([0-9a-fA-F:.]+(?:/\d+)?)(?=[, \t]|$)(.*)$",
            s,
        )
        if match:
            code, network, s = match.groups()
            if "/" not in network:
                # Don't guess a classful mask from an abbreviated IOS display.
                prefix = None
                continue
            prefix = str(ipaddress.ip_network(network, strict=False))
            proto = CODES.get(code.upper())
        if not prefix:
            continue
        if not match and not re.match(
            r"^(?:\*+|[>+])?\s*(?:\[[0-9/]+\]\s*)?via\b", s, re.IGNORECASE
        ):
            continue
        if family != ("IPv6" if ":" in prefix else "IPv4"):
            continue
        via = re.search(r"\bvia\s+([^\s,]+)", s, re.IGNORECASE)
        hop = address(via[1].split("%")[0]) if via else None
        interface = next(
            (v for v in re.split(r"[,\s]+", s) if IFACE.fullmatch(v)), None
        )
        if not hop and not interface:
            continue
        distance = re.search(r"\[(\d+)/(\d+)\]", s)
        source = proto
        if not source:
            for part in s.split(",")[1:]:
                tag = part.strip().lower().split("-")[0]
                if tag in SOURCES:
                    source = SOURCES[tag]
                    break
        if source == "OSPF" and family == "IPv6":
            source = "OSPFv3"
        rows.append(
            {
                "vrf": vrf,
                "prefix": prefix,
                "next_hop": hop,
                "interface": interface,
                "protocol": source,
                "distance": int(distance[1]) if distance else None,
                "metric": int(distance[2]) if distance else None,
            }
        )
        if len(rows) > MAX_ROWS:
            return None
    return rows if rows or recognized else None


def neighbors(output, protocol):
    rows = []
    header = False
    vrf = "default"
    for line in output.splitlines():
        s = line.strip()
        vrf_id = re.search(r"(?i)\bvrf\s*[: ]\s*[\"']?([\w.-]{1,64})", s)
        if vrf_id:
            vrf = vrf_id[1]
        if re.search(
            r"(?i)neighbor\s+(?:id|v\b|address|interface)|system id\s+|address\s+interface|no (?:\w+ )?neighbors|total number of neighbors\s*[: ]\s*0",
            s,
        ):
            header = True
        fields = s.split()
        if len(fields) < 2:
            continue
        peer = address(fields[0])
        iface = next((v for v in fields if IFACE.fullmatch(v)), None)
        state = None
        prefixes = asn = None
        if protocol == "BGP" and peer and len(fields) >= 9 and fields[1] in ("4", "6"):
            asn = (
                fields[2]
                if re.fullmatch(r"\d{1,10}(?:\.\d{1,5})?", fields[2])
                else None
            )
            if not asn:
                continue
            # EOS lists state before received/accepted counts. Never treat
            # zero prefixes on an explicitly idle peer as an established session.
            states = {
                "idle",
                "active",
                "connect",
                "established",
                "estab",
                "opensent",
                "openconfirm",
                "admin",
                "shutdown",
            }
            state = next(
                (
                    v.split("(")[0]
                    for v in fields[8:]
                    if v.lower().split("(")[0] in states
                ),
                None,
            )
            status = fields[9] if len(fields) > 9 else fields[-1]
            if state and state.lower() in ("estab", "established"):
                state = "Established"
                if len(fields) > 10 and fields[10].isdigit() and not status.isdigit():
                    prefixes = int(fields[10])
            if status.isdigit() and state in (None, "Established"):
                prefixes = int(status)
                state = "Established"
        elif protocol in ("OSPF", "OSPFv3") and peer:
            status_match = re.search(
                r"\b(FULL|2WAY|2-WAY|INIT|DOWN|EXSTART|EXCHANGE|LOADING|ATTEMPT)\b",
                s,
                re.IGNORECASE,
            )
            if status_match:
                state = status_match[1].upper()
                # Prefer the peer interface address to the router ID when present.
                if protocol == "OSPF":
                    peer = next((a for v in fields[1:] if (a := address(v))), peer)
        elif protocol == "IS-IS" and iface and re.fullmatch(r"[\w.-]{1,64}", fields[0]):
            peer = fields[0]
            state = next(
                (
                    v.upper()
                    for v in fields
                    if v.lower() in ("up", "down", "init", "failed")
                ),
                None,
            )
        elif protocol == "EIGRP" and fields[0].isdigit() and iface:
            peer = address(fields[1])
            state = "Present"
        elif protocol in ("PIM", "RIP") and peer and iface:
            state = "Present"
        if not peer or not state:
            continue
        rows.append(
            {
                "vrf": vrf,
                "protocol": protocol,
                "peer": peer,
                "state": state,
                "interface": iface,
                "asn": asn,
                "prefixes": prefixes,
            }
        )
        if len(rows) > MAX_ROWS:
            return None
    return rows if rows or header else None


def normalize(key, output):
    if not isinstance(output, str) or not output.strip() or len(output) > 4194304:
        return None
    if re.search(
        r"(?im)^%|--More--|invalid command|permission denied|authorization failed|not enabled|incomplete command",
        output,
    ):
        return None
    try:
        return routes(output, key) if key in TABLES else neighbors(output, key)
    except (ValueError, IndexError, OverflowError):
        return None
