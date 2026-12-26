"""Reference configuration for wizards that Stratum plans but never deploys.

Each function validates the wizard fields and returns the CLI an operator applies by hand
in a maintenance window. Nothing here reaches a device: these plans carry no ChangeGuard
lines, so the apply path stays limited to the kinds in wizard_commands. Syntax follows
the vendor references named in CHANGELOG-AGENTS.md for this change.
"""

import re
from ipaddress import IPv4Address, IPv4Interface, IPv4Network

import platforms
from wizard_commands import InvalidPlan, require, token

# Kinds planned here. Their device plans keep `lines` empty so ChangeGuard refuses to apply them.
KINDS = ("vxlan", "edge", "static", "management", "setup")

# One locally administered MAC for every anycast gateway this wizard writes.
ANYCAST = "02:00:00:00:01:01"
LOOPBACK = {
    "nxos": "loopback1",
    "eos": "Loopback1",
    "iosxe": "Loopback1",
    "os10": "loopback1",
    "aoscx": "loopback 1",
    "sonic": "Loopback1",
    "junos": "lo0.0",
}
NAMES = platforms.NAMES


def cisco_mac(mac):
    raw = mac.replace(":", "")
    return ".".join(raw[i : i + 4] for i in range(0, 12, 4))


def integer(fields, key, low, high, label):
    value = fields.get(key, "").strip()
    require(
        value.isdecimal() and low <= int(value) <= high,
        f"{label} must be {low}–{high}.",
    )
    return int(value)


def unicast(ip, label):
    require(
        not (
            ip.is_multicast
            or ip.is_loopback
            or ip.is_unspecified
            or ip.is_reserved
            or ip.is_link_local
        ),
        f"Use a usable unicast {label}.",
    )
    return ip


def address(value, label):
    try:
        return unicast(IPv4Address(value.strip()), label)
    except ValueError:
        raise InvalidPlan(f"Enter {label} as an IPv4 address.") from None


def host_interface(value, label):
    try:
        iface = IPv4Interface(value.strip())
    except ValueError:
        raise InvalidPlan(f"Enter {label} as IPv4/prefix.") from None
    require(
        "/" in value and iface.network.prefixlen <= 30,
        f"{label} needs a /30 or wider prefix.",
    )
    unicast(iface.ip, label)
    require(
        iface.ip
        not in (iface.network.network_address, iface.network.broadcast_address),
        f"{label} must be a host address, not the network or broadcast address.",
    )
    return iface


def port_name(name):
    require(
        re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9/._:-]{0,39}", name),
        "Unrecognized interface name.",
    )
    return name


# VXLAN / EVPN ---------------------------------------------------------------------------


def vxlan_intent(fields, count):
    """Validate the segment once for the whole plan. Switches take VTEP addresses in plan order."""
    new = fields.get("stage") == "New fabric"
    require(
        fields.get("stage") in ("New fabric", "Add segment"),
        "Choose New fabric or Add segment.",
    )
    vlan = integer(fields, "vlan", 1, 4094, "VLAN ID")
    vni = integer(fields, "vni", 1, 16777214, "VNI")
    asn = integer(fields, "asn", 1, 4294967294, "AS number")
    require(asn not in (23456, 65535), "Use a valid AS number.")
    name = token(fields["name"]) if fields.get("name") else ""
    vrf = token(fields["vrf"]) if fields.get("vrf") else ""
    l3vni = l3vlan = 0
    gateway = None
    if vrf:
        l3vni = integer(fields, "l3vni", 1, 16777214, "L3 VNI")
        l3vlan = integer(fields, "l3vlan", 1, 4094, "L3 VNI VLAN")
        require(l3vni != vni, "Use different VNIs for the segment and the VRF.")
        require(l3vlan != vlan, "Use a different VLAN for the L3 VNI.")
    else:
        require(
            not (fields.get("l3vni") or fields.get("l3vlan")),
            "Name the tenant VRF to use an L3 VNI.",
        )
    if fields.get("gateway"):
        require(vrf, "An anycast gateway needs a tenant VRF and L3 VNI.")
        gateway = host_interface(fields["gateway"], "Anycast gateway")
    # Route targets are ASN:VNI. A 4-byte AS leaves two bytes for the number.
    require(
        asn <= 65535 or max(vni, l3vni) <= 65535,
        "With a 4-byte AS number, keep each VNI at 65535 or below.",
    )
    try:
        block = IPv4Network(fields.get("loopbacks", "").strip())
    except ValueError:
        raise InvalidPlan(
            "Enter the VTEP loopback range as an IPv4 network, such as 10.255.0.0/24."
        ) from None
    hosts = list(block.hosts()) if block.prefixlen < 31 else list(block)
    require(
        len(hosts) >= count, "The VTEP loopback range is too small for these switches."
    )
    loops = [unicast(ip, "VTEP loopback") for ip in hosts[:count]]
    peers = []
    if new:
        for item in (fields.get("peers") or "").split(","):
            if item.strip():
                peers.append(address(item, "overlay peer"))
        require(
            0 < len(peers) <= 4 and len(set(peers)) == len(peers),
            "Enter one to four overlay peer addresses.",
        )
        require(
            not set(peers) & set(loops),
            "Overlay peers are the route reflectors or spines, not the selected VTEPs.",
        )
    elif fields.get("peers"):
        raise InvalidPlan(
            "Overlay peers are set when the fabric is built. Clear them to add a segment."
        )
    return {
        "new": new,
        "vlan": vlan,
        "vni": vni,
        "asn": asn,
        "name": name,
        "vrf": vrf,
        "l3vni": l3vni,
        "l3vlan": l3vlan,
        "gateway": gateway,
        "loops": loops,
        "peers": peers,
    }


def vxlan_summary(p, index):
    text = (
        f"VLAN {p['vlan']} ↔ VNI {p['vni']} · VTEP {p['loops'][index]} · AS {p['asn']}"
    )
    if p["vrf"]:
        text += f"\nVRF {p['vrf']} · L3 VNI {p['l3vni']}"
    if p["gateway"]:
        text += f" · anycast gateway {p['gateway']}"
    if p["new"]:
        text += "\nOverlay iBGP EVPN to " + ", ".join(map(str, p["peers"]))
    return text


def vxlan(platform, p, index):
    """Return (lines, notes) for one VTEP, or ([], notes) when the platform has no EVPN."""
    build = {
        "nxos": _nxos,
        "eos": _eos,
        "iosxe": _iosxe,
        "junos": _junos,
        "os10": _os10,
        "aoscx": _aoscx,
        "sonic": _sonic,
    }.get(platform)
    if not build:
        return [], [
            f"{NAMES.get(platform, platform)} does not run VXLAN EVPN. Leave it out of the fabric or carry the VLAN to it on a trunk from a VTEP."
        ]
    loop = str(p["loops"][index])
    lines, notes = build(p, loop)
    notes.append(
        "Underlay first: every VTEP loopback must already be reachable through OSPF, IS-IS or eBGP, with jumbo frames (9216) on fabric links."
    )
    if not p["new"]:
        notes.append(
            f"Add segment assumes {LOOPBACK[platform]} at {loop} is already this switch's VTEP source. Correct the range if not."
        )
    return lines, notes


def _nxos(p, loop):
    v, vni, asn, new = p["vlan"], p["vni"], p["asn"], p["new"]
    out, notes = [], []
    if new:
        out += [
            "nv overlay evpn",
            "feature bgp",
            "feature nv overlay",
            "feature vn-segment-vlan-based",
        ]
    if p["vrf"]:
        out.append("feature interface-vlan")
    if p["gateway"]:
        out.append("feature fabric forwarding")
        if new:
            out.append("fabric forwarding anycast-gateway-mac " + cisco_mac(ANYCAST))
        else:
            notes.append("The SVI uses the fabric's existing anycast-gateway-mac.")
    if new:
        out += ["interface loopback1", f" ip address {loop}/32"]
    out += (
        [f"vlan {v}"]
        + ([f" name {p['name']}"] if p["name"] else [])
        + [f" vn-segment {vni}"]
    )
    if p["vrf"]:
        out += [
            f"vlan {p['l3vlan']}",
            f" vn-segment {p['l3vni']}",
            f"vrf context {p['vrf']}",
            f" vni {p['l3vni']}",
            " rd auto",
            " address-family ipv4 unicast",
            "  route-target both auto",
            "  route-target both auto evpn",
            f"interface Vlan{p['l3vlan']}",
            " no shutdown",
            f" vrf member {p['vrf']}",
            " ip forward",
        ]
    if p["gateway"]:
        out += [
            f"interface Vlan{v}",
            " no shutdown",
            f" vrf member {p['vrf']}",
            f" ip address {p['gateway']}",
            " fabric forwarding mode anycast-gateway",
        ]
    out.append("interface nve1")
    if new:
        out += [
            " no shutdown",
            " host-reachability protocol bgp",
            " source-interface loopback1",
        ]
    out += [f" member vni {vni}", "  ingress-replication protocol bgp"]
    if p["vrf"]:
        out.append(f" member vni {p['l3vni']} associate-vrf")
    out.append(f"router bgp {asn}")
    if new:
        out.append(f" router-id {loop}")
        for peer in p["peers"]:
            out += [
                f" neighbor {peer}",
                f"  remote-as {asn}",
                "  update-source loopback1",
                "  address-family l2vpn evpn",
                "   send-community",
                "   send-community extended",
            ]
    if p["vrf"]:
        out += [
            f" vrf {p['vrf']}",
            "  address-family ipv4 unicast",
            "   advertise l2vpn evpn",
        ]
    out += [
        "evpn",
        f" vni {vni} l2",
        "  rd auto",
        "  route-target import auto",
        "  route-target export auto",
    ]
    return out, notes


def _eos(p, loop):
    v, vni, asn, new = p["vlan"], p["vni"], p["asn"], p["new"]
    out, notes = [], []
    if new:
        notes.append(
            "EOS runs EVPN only with service routing protocols model multi-agent. Setting it takes a reload."
        )
        out += ["interface Loopback1", f" ip address {loop}/32"]
    out += [f"vlan {v}"] + ([f" name {p['name']}"] if p["name"] else [])
    if p["vrf"]:
        out += [f"vrf instance {p['vrf']}", f"ip routing vrf {p['vrf']}"]
    if p["gateway"]:
        if new:
            out.append("ip virtual-router mac-address " + ANYCAST)
        else:
            notes.append(
                "The SVI uses the fabric's existing ip virtual-router mac-address."
            )
        out += [
            f"interface Vlan{v}",
            f" vrf {p['vrf']}",
            f" ip address virtual {p['gateway']}",
        ]
    out.append("interface Vxlan1")
    if new:
        out += [" vxlan source-interface Loopback1", " vxlan udp-port 4789"]
    out.append(f" vxlan vlan {v} vni {vni}")
    if p["vrf"]:
        out.append(f" vxlan vrf {p['vrf']} vni {p['l3vni']}")
    out.append(f"router bgp {asn}")
    if new:
        out.append(f" router-id {loop}")
        for peer in p["peers"]:
            out += [
                f" neighbor {peer} remote-as {asn}",
                f" neighbor {peer} update-source Loopback1",
                f" neighbor {peer} send-community extended",
            ]
        out.append(" address-family evpn")
        out += [f"  neighbor {peer} activate" for peer in p["peers"]]
        out.append(" exit")
    out += [
        f" vlan {v}",
        f"  rd {loop}:{v}",
        f"  route-target both {asn}:{vni}",
        "  redistribute learned",
    ]
    if p["vrf"]:
        out += [
            f" vrf {p['vrf']}",
            f"  rd {loop}:{p['l3vlan']}",
            f"  route-target import evpn {asn}:{p['l3vni']}",
            f"  route-target export evpn {asn}:{p['l3vni']}",
            "  redistribute connected",
        ]
    return out, notes


def _iosxe(p, loop):
    v, vni, asn, new = p["vlan"], p["vni"], p["asn"], p["new"]
    out, notes = [], []
    if new:
        out += [
            "interface Loopback1",
            f" ip address {loop} 255.255.255.255",
            "l2vpn evpn",
            " replication-type ingress",
            " router-id Loopback1",
        ]
    out += [f"l2vpn evpn instance {v} vlan-based", " encapsulation vxlan"]
    out += [f"vlan {v}"] + ([f" name {p['name']}"] if p["name"] else [])
    out += [f"vlan configuration {v}", f" member evpn-instance {v} vni {vni}"]
    if p["vrf"]:
        rt = f"{asn}:{p['l3vni']}"
        out += [
            f"vrf definition {p['vrf']}",
            f" rd {loop}:{p['l3vlan']}",
            " address-family ipv4",
            f"  route-target export {rt}",
            f"  route-target import {rt}",
            f"  route-target export {rt} stitching",
            f"  route-target import {rt} stitching",
            " exit-address-family",
            f"vlan {p['l3vlan']}",
            f"vlan configuration {p['l3vlan']}",
            f" member vni {p['l3vni']}",
            f"interface Vlan{p['l3vlan']}",
            f" vrf forwarding {p['vrf']}",
            " ip unnumbered Loopback1",
            " no autostate",
            " no shutdown",
        ]
    if p["gateway"]:
        g = p["gateway"]
        notes.append(
            f"Every VTEP must use the same SVI MAC {cisco_mac(ANYCAST)} for this gateway."
        )
        out += [
            f"interface Vlan{v}",
            f" mac-address {cisco_mac(ANYCAST)}",
            f" vrf forwarding {p['vrf']}",
            f" ip address {g.ip} {g.netmask}",
            " no shutdown",
        ]
    out.append("interface nve1")
    if new:
        out += [
            " no ip address",
            " source-interface Loopback1",
            " host-reachability protocol bgp",
        ]
    out.append(f" member vni {vni} ingress-replication")
    if p["vrf"]:
        out.append(f" member vni {p['l3vni']} vrf {p['vrf']}")
    if new:
        out.append(" no shutdown")
    out.append(f"router bgp {asn}")
    if new:
        out.append(f" bgp router-id {loop}")
        for peer in p["peers"]:
            out += [
                f" neighbor {peer} remote-as {asn}",
                f" neighbor {peer} update-source Loopback1",
            ]
        out.append(" address-family l2vpn evpn")
        for peer in p["peers"]:
            out += [
                f"  neighbor {peer} activate",
                f"  neighbor {peer} send-community both",
            ]
        out.append(" exit-address-family")
    if p["vrf"]:
        out += [
            f" address-family ipv4 vrf {p['vrf']}",
            "  advertise l2vpn evpn",
            " exit-address-family",
        ]
    if not new:
        notes.append(
            "Add segment assumes l2vpn evpn already sets replication-type ingress."
        )
    return out, notes


def _junos(p, loop):
    v, vni, asn, new = p["vlan"], p["vni"], p["asn"], p["new"]
    vname = p["name"] or f"VNI_{vni}"
    out, notes = [], []
    if new:
        out += [
            f"set interfaces lo0 unit 0 family inet address {loop}/32",
            f"set routing-options router-id {loop}",
            f"set routing-options autonomous-system {asn}",
            "set protocols bgp group EVPN-OVERLAY type internal",
            f"set protocols bgp group EVPN-OVERLAY local-address {loop}",
            "set protocols bgp group EVPN-OVERLAY family evpn signaling",
        ]
        out += [
            f"set protocols bgp group EVPN-OVERLAY neighbor {peer}"
            for peer in p["peers"]
        ]
        out += [
            "set protocols evpn encapsulation vxlan",
            "set switch-options vtep-source-interface lo0.0",
            f"set switch-options route-distinguisher {loop}:1",
            f"set switch-options vrf-target target:{asn}:1",
            "set switch-options vrf-target auto",
        ]
    out += [
        f"set vlans {vname} vlan-id {v}",
        f"set vlans {vname} vxlan vni {vni}",
        f"set protocols evpn extended-vni-list {vni}",
    ]
    if p["gateway"]:
        out += [
            f"set interfaces irb unit {v} family inet address {p['gateway']}",
            f"set interfaces irb unit {v} mac {ANYCAST}",
            f"set vlans {vname} l3-interface irb.{v}",
        ]
    if p["vrf"]:
        r = f"set routing-instances {p['vrf']}"
        out += [f"{r} instance-type vrf"]
        if p["gateway"]:
            out.append(f"{r} interface irb.{v}")
        out += [
            f"{r} route-distinguisher {loop}:{p['l3vlan']}",
            f"{r} vrf-target target:{asn}:{p['l3vni']}",
            f"{r} protocols evpn ip-prefix-routes advertise direct-nexthop",
            f"{r} protocols evpn ip-prefix-routes encapsulation vxlan",
            f"{r} protocols evpn ip-prefix-routes vni {p['l3vni']}",
        ]
    notes.append(
        "Enter these in configuration mode, then run commit check and commit confirmed 5."
    )
    return out, notes


def _os10(p, loop):
    v, vni, asn, new = p["vlan"], p["vni"], p["asn"], p["new"]
    out, notes = [], []
    if new:
        out += [
            "interface loopback1",
            f" ip address {loop}/32",
            " no shutdown",
            "nve",
            " source-interface loopback1",
            "evpn",
            " auto-evi",
        ]
    else:
        notes.append(
            "Add segment assumes evpn auto-evi. With manual EVIs, add an evi for this VNI with rd auto and route-target auto."
        )
    out += [f"virtual-network {v}", f" vxlan-vni {vni}", f"interface vlan{v}"]
    out += ([f" description {p['name']}"] if p["name"] else []) + [
        f" virtual-network {v}"
    ]
    if p["vrf"]:
        out += [
            f"ip vrf {p['vrf']}",
            "evpn",
            f" vrf {p['vrf']}",
            f"  vni {p['l3vni']}",
            "  route-target auto",
        ]
    if p["gateway"]:
        if new:
            out.append("ip virtual-router mac-address " + ANYCAST)
        out += [
            f"interface virtual-network {v}",
            f" ip vrf forwarding {p['vrf']}",
            f" ip virtual-router address {p['gateway'].ip}",
            " no shutdown",
        ]
        notes.append(
            f"OS10 also needs a unique ip address in {p['gateway'].network} on interface virtual-network {v} of each VTEP. Add it before the virtual-router address."
        )
    if new:
        out += [f"router bgp {asn}", f" router-id {loop}"]
        for peer in p["peers"]:
            out += [
                f" neighbor {peer}",
                f"  remote-as {asn}",
                "  update-source loopback1",
                "  send-community extended",
                "  no shutdown",
                "  address-family l2vpn evpn",
                "   activate",
            ]
    return out, notes


def _aoscx(p, loop):
    v, vni, asn, new = p["vlan"], p["vni"], p["asn"], p["new"]
    out, notes = [], []
    if new:
        out += ["interface loopback 1", f"    ip address {loop}/32"]
    out += [f"vlan {v}"] + ([f"    name {p['name']}"] if p["name"] else [])
    if p["vrf"]:
        rt = f"{asn}:{p['l3vni']}"
        out += [
            f"vrf {p['vrf']}",
            f"    rd {loop}:{p['l3vlan']}",
            f"    route-target export {rt} evpn",
            f"    route-target import {rt} evpn",
        ]
    out.append("interface vxlan 1")
    if new:
        out += [f"    source ip {loop}", "    no shutdown"]
    out += [f"    vni {vni}", f"        vlan {v}"]
    if p["vrf"]:
        out += [f"    vni {p['l3vni']}", "        routing", f"        vrf {p['vrf']}"]
    out += [
        "evpn",
        f"    vlan {v}",
        "        rd auto",
        "        route-target export auto",
        "        route-target import auto",
        "        redistribute host-route",
    ]
    if p["gateway"]:
        out += [
            f"interface vlan {v}",
            f"    vrf attach {p['vrf']}",
            f"    active-gateway ip mac {ANYCAST}",
            f"    active-gateway ip {p['gateway'].ip}",
        ]
        notes.append(
            f"AOS-CX also needs a unique ip address in {p['gateway'].network} on interface vlan {v} of each VTEP, entered after vrf attach."
        )
    if new:
        out += [f"router bgp {asn}", f"    bgp router-id {loop}"]
        for peer in p["peers"]:
            out += [
                f"    neighbor {peer} remote-as {asn}",
                f"    neighbor {peer} update-source loopback 1",
            ]
        out.append("    address-family l2vpn evpn")
        for peer in p["peers"]:
            out += [
                f"        neighbor {peer} activate",
                f"        neighbor {peer} send-community extended",
            ]
        out.append("    exit-address-family")
    if p["vrf"]:
        notes.append(
            f"Advertise the VRF's subnets with redistribute connected under router bgp vrf {p['vrf']} if other sites need them."
        )
    return out, notes


def _sonic(p, loop):
    v, vni, asn, new = p["vlan"], p["vni"], p["asn"], p["new"]
    out, notes = [], []
    if new:
        out += [
            "sudo config loopback add Loopback1",
            f"sudo config interface ip add Loopback1 {loop}/32",
            f"sudo config vxlan add vtep {loop}",
            "sudo config vxlan evpn_nvo add nvo vtep",
        ]
    out += [f"sudo config vlan add {v}", f"sudo config vxlan map add vtep {v} {vni}"]
    if new:
        out += [
            "vtysh",
            "configure terminal",
            f"router bgp {asn}",
            f" bgp router-id {loop}",
        ]
        for peer in p["peers"]:
            out += [
                f" neighbor {peer} remote-as {asn}",
                f" neighbor {peer} update-source Loopback1",
            ]
        out.append(" address-family l2vpn evpn")
        out += [f"  neighbor {peer} activate" for peer in p["peers"]]
        out += [
            "  advertise-all-vni",
            " exit-address-family",
            "end",
            "write memory",
            "exit",
        ]
    out.append("sudo config save -y")
    if p["vrf"] or p["gateway"]:
        notes.append(
            "The L3 VNI and anycast gateway depend on the SONiC build. Add them from your vendor's guide. This plan covers the Layer 2 segment."
        )
    notes.append(
        "Add segment assumes the VXLAN tunnel is named vtep, as a new fabric from this wizard names it."
        if not new
        else "SONiC allows one VXLAN tunnel, named vtep here."
    )
    return out, notes


# Edge-port protection -------------------------------------------------------------------


def edge(platform, ports, guard):
    """BPDU guard and edge mode on access ports. Returns (lines, notes)."""
    require(
        guard in ("BPDU guard and edge port", "Edge port only"),
        "Choose a protection level.",
    )
    bpdu = guard == "BPDU guard and edge port"
    ports = [port_name(n) for n in ports]
    out, notes = [], []
    if platform in ("iosxe", "ios", "eos", "nxos", "os10"):
        edge_line = (
            " spanning-tree port type edge"
            if platform in ("nxos", "os10")
            else " spanning-tree portfast"
        )
        for n in ports:
            out += [f"interface {n}", edge_line] + (
                [" spanning-tree bpduguard enable"] if bpdu else []
            )
        if bpdu and platform in ("iosxe", "ios"):
            notes.append(
                "A port that hears a BPDU goes err-disabled. errdisable recovery cause bpduguard brings it back on a timer."
            )
    elif platform == "aoscx":
        for n in ports:
            out += [f"interface {n}", "    spanning-tree port-type admin-edge"] + (
                ["    spanning-tree bpdu-guard"] if bpdu else []
            )
    elif platform == "aoss":
        joined = ",".join(ports)
        out.append(f"spanning-tree {joined} admin-edge-port")
        if bpdu:
            out.append(f"spanning-tree {joined} bpdu-protection")
    elif platform == "junos":
        out += [f"set protocols rstp interface {n} edge" for n in ports]
        if bpdu:
            out.append("set protocols rstp bpdu-block-on-edge")
        notes.append(
            "Written for RSTP. Under MSTP or VSTP use the same statements under that protocol."
        )
    else:
        notes.append(
            f"{NAMES.get(platform, platform)} is not covered by this wizard. Use the switch's own port settings."
        )
    if out:
        notes.append(
            "Only for ports facing end hosts. Never on uplinks or ports to other switches."
        )
    return out, notes


# Static route ---------------------------------------------------------------------------


def route_intent(fields):
    try:
        prefix = IPv4Network(fields.get("prefix", "").strip())
    except ValueError:
        raise InvalidPlan(
            "Enter the destination as an IPv4 network, such as 10.40.0.0/16."
        ) from None
    hop = address(fields.get("nexthop", ""), "next hop")
    require(
        hop not in prefix or prefix.prefixlen == 0,
        "The next hop cannot sit inside the destination.",
    )
    vrf = token(fields["vrf"]) if fields.get("vrf") else ""
    label = fields.get("label", "").strip()
    if label:
        require(
            re.fullmatch(r"[A-Za-z0-9_.-]{1,32}", label),
            "Use a short route name without spaces.",
        )
    return {"prefix": prefix, "hop": hop, "vrf": vrf, "label": label}


def static(platform, r):
    n, hop, vrf, label = r["prefix"], r["hop"], r["vrf"], r["label"]
    out, notes = [], []
    named = f" name {label}" if label else ""
    if platform in ("iosxe", "ios"):
        out.append(
            f"ip route{' vrf ' + vrf if vrf else ''} {n.network_address} {n.netmask} {hop}{named}"
        )
    elif platform == "nxos":
        line = f"ip route {n} {hop}{named}"
        out += [f"vrf context {vrf}", " " + line] if vrf else [line]
    elif platform == "eos":
        out.append(f"ip route{' vrf ' + vrf if vrf else ''} {n} {hop}{named}")
    elif platform == "os10":
        out.append(f"ip route{' vrf ' + vrf if vrf else ''} {n} {hop}")
    elif platform == "aoscx":
        out.append(f"ip route {n} {hop}{' vrf ' + vrf if vrf else ''}")
    elif platform == "aoss":
        require(not vrf, "AOS-S has no VRFs. Clear the VRF field.")
        out.append(f"ip route {n} {hop}")
    elif platform == "junos":
        base = (
            f"set routing-instances {vrf} routing-options"
            if vrf
            else "set routing-options"
        )
        out.append(f"{base} static route {n} next-hop {hop}")
    elif platform == "sonic":
        # The VRF belongs to the prefix. "nexthop vrf" would put the route in the
        # default table and only resolve the next hop in the VRF (a route leak).
        out.append(
            f"sudo config route add prefix{' vrf ' + vrf if vrf else ''} {n} nexthop {hop}"
        )
        out.append("sudo config save -y")
    else:
        notes.append(
            f"{NAMES.get(platform, platform)} routes on its gateway. Add the route there."
        )
    if out and n.prefixlen == 0:
        notes.append(
            "This replaces how the switch reaches everything off-site. Keep a console or out-of-band path open."
        )
    return out, notes


# NTP and syslog -------------------------------------------------------------------------


def management_intent(fields, ports=None):
    """ports are the site connectors' own, by address (receiver_ports.by_address)."""
    servers = [
        address(s, "NTP server")
        for s in (fields.get("ntp") or "").split(",")
        if s.strip()
    ]
    require(
        0 < len(servers) <= 3 and len(set(servers)) == len(servers),
        "Enter one to three NTP servers.",
    )
    log = address(fields["syslog"], "syslog server") if fields.get("syslog") else None
    vrf = token(fields["vrf"]) if fields.get("vrf") else ""
    port = (ports or {}).get(str(log), {}).get("syslog", 514)
    return {"ntp": servers, "syslog": log, "vrf": vrf, "port": port}


def management(platform, m):
    servers, log, vrf = m["ntp"], m["syslog"], m["vrf"]
    # The standard port needs no keyword, so nothing changes for most sites.
    port = m.get("port") or 514
    other = port != 514
    out, notes = [], []
    if log:
        notes.append(
            f"Syslog goes to UDP {port} at severity informational, so link and adjacency changes are included. TLS on 6514 needs a device certificate and trustpoint first."
        )
    if platform in ("iosxe", "ios"):
        out += [f"ntp server{' vrf ' + vrf if vrf else ''} {s}" for s in servers]
        if log:
            out += [
                f"logging host {log}{' vrf ' + vrf if vrf else ''}"
                + (f" transport udp port {port}" if other else ""),
                "logging trap informational",
                "service timestamps log datetime msec localtime show-timezone",
            ]
    elif platform == "nxos":
        use = f" use-vrf {vrf}" if vrf else ""
        out += [f"ntp server {s}{use}" for s in servers]
        if log:
            at = f" port {port}" if other else ""
            out += [f"logging server {log} 6{at}{use}", "logging origin-id hostname"]
            if other:
                notes.append(
                    "The port keyword of logging server needs NX-OS 9.3(3) or later on Nexus 9000 and 3000. Without it, the switch can only send to UDP 514."
                )
    elif platform == "eos":
        out += [f"ntp server{' vrf ' + vrf if vrf else ''} {s}" for s in servers]
        if log:
            out += [
                f"logging{' vrf ' + vrf if vrf else ''} host {log}"
                + (f" {port} protocol udp" if other else ""),
                "logging trap informational",
            ]
    elif platform == "os10":
        out += [f"ntp server {s}" for s in servers]
        if log:
            # OS10 sends only log-notice and above unless told otherwise. Its logging
            # server command takes only the management VRF.
            where = " vrf management" if vrf == "management" else ""
            if other:
                out.append(f"logging server {log} udp {port} severity log-info{where}")
                notes.append(
                    "The port on OS10's logging server command needs release 10.5.0 or later."
                )
            else:
                out.append(f"logging server {log}{where} severity log-info")
        if vrf and vrf != "management":
            notes.append(
                "OS10 picks the management VRF from its own settings. Check ntp and logging with show running-config."
            )
    elif platform == "aoscx":
        if servers:
            out += [f"ntp server {s} iburst" for s in servers] + ["ntp enable"]
            if vrf:
                out.append(f"ntp vrf {vrf}")
        if log:
            at = f" udp {port}" if other else ""
            out.append(f"logging {log}{at}{' vrf ' + vrf if vrf else ''}")
    elif platform == "aoss":
        if servers:
            out += (
                ["timesync ntp", "ntp unicast"]
                + [f"ntp server {s} iburst" for s in servers]
                + ["ntp enable"]
            )
        if log:
            out.append(f"logging {log}" + (f" udp {port}" if other else ""))
    elif platform == "junos":
        out += [f"set system ntp server {s}" for s in servers]
        if log:
            out.append(f"set system syslog host {log} any info")
            if other:
                out.append(f"set system syslog host {log} port {port}")
        if vrf:
            notes.append(
                "To source these from the management instance, add routing-instance mgmt_junos where your release supports it."
            )
    elif platform == "sonic":
        out += [f"sudo config ntp add {s}" for s in servers]
        if log:
            out.append(
                f"sudo config syslog add {log}"
                + (f" --port {port}" if other else "")
                + (f" --vrf {vrf}" if vrf else "")
            )
        out.append("sudo config save -y")
    else:
        notes.append(
            f"Set NTP and syslog for {NAMES.get(platform, platform)} in its controller."
        )
    return out, notes


# Switch setup for Stratum ----------------------------------------------------------------


def setup_intent(fields, collectors, ports=None):
    """collectors are the LAN addresses the site's connectors reported, preferred
    first, and ports what each receives on (receiver_ports.by_address)."""
    require(collectors, "No Stratum Sensor address is known for this site.")
    collector = address(collectors[0], "Stratum Sensor address")
    ntp = management_intent({"ntp": fields["ntp"]})["ntp"] if fields.get("ntp") else []
    require(
        fields.get("protocols") in ("LLDP and CDP", "LLDP only"),
        "Choose which neighbor protocols to run.",
    )
    require(
        fields.get("snmp") in ("SNMPv3 read-only", "Skip SNMP"),
        "Choose whether to add SNMP.",
    )
    vrf = token(fields["vrf"]) if fields.get("vrf") else ""
    ports = (ports or {}).get(str(collector), {})
    return {
        "collector": collector,
        "port": ports.get("syslog", 514),
        "traps": ports.get("traps", 162),
        "standby": [
            str(address(a, "standby Stratum Sensor address")) for a in collectors[1:]
        ],
        "ntp": ntp,
        "vrf": vrf,
        "cdp": fields["protocols"] == "LLDP and CDP",
        "snmp": fields["snmp"] == "SNMPv3 read-only",
    }


# Plans keep placeholders so approvals and history never hold secrets. An administrator's
# review fills them from GET /sites/{site}/snmp.
AUTH, PRIV = "<AUTH-SECRET>", "<PRIV-SECRET>"


def setup(platform, s):
    """Everything Stratum reads from a switch: its API, neighbors, time, logs and SNMP."""
    out, notes = [], []
    vrf, cdp = s["vrf"], s["cdp"]
    if platform in ("iosxe", "ios"):
        if platform == "iosxe":
            out += ["ip http secure-server", "ip http authentication local", "restconf"]
        else:
            out.append("ip ssh version 2")
            notes.append(
                "Classic IOS is read over SSH. The switch needs a domain name and an RSA key (crypto key generate rsa modulus 2048) before SSH answers."
            )
        out.append("lldp run")
        out.append("cdp run" if cdp else "no cdp run")
    elif platform == "nxos":
        out += ["feature nxapi", "feature lldp"]
        out.append("cdp enable" if cdp else "no cdp enable")
    elif platform == "eos":
        out += [
            "management api http-commands",
            " protocol https",
            " no shutdown",
            " exit",
            "lldp run",
        ]
        if vrf:
            notes.append(
                f"If eAPI should answer in VRF {vrf}, add vrf {vrf} with no shutdown under management api http-commands."
            )
    elif platform == "junos":
        out += [
            "set system services rest https port 3443",
            "set protocols lldp interface all",
            "set protocols lldp-med interface all",
        ]
        notes.append(
            "The REST API also needs set system services rest https server-certificate with a local certificate that Stratum trusts through DEVICE_CA."
        )
    elif platform == "os10":
        out += ["rest api restconf", "lldp enable"]
        notes.append(
            "OS10 serves RESTCONF with its HTTPS certificate. Trust it through DEVICE_CA. SSH stays on for the LLDP, MAC and ARP tables."
        )
    elif platform == "aoscx":
        out += [
            f"https-server vrf {vrf or 'mgmt'}",
            "https-server rest access-mode read-only",
            "lldp",
        ]
    elif platform == "aoss":
        out += ["web-management ssl", "rest-interface", "lldp run"]
    elif platform == "sonic":
        out += ["sudo config feature state lldp enabled"]
        notes.append(
            "SONiC is read through the management framework's RESTCONF and SSH. Both are on in standard images."
        )
    else:
        return [], [
            f"{NAMES.get(platform, platform)} is managed through its UniFi console. Adopt the console in Stratum instead."
        ]
    if cdp and platform not in ("iosxe", "ios", "nxos"):
        notes.append("CDP is Cisco only. This switch runs LLDP.")
    if platform == "aoscx":
        # The REST API and SNMP default to the mgmt VRF, so logs, time and traps
        # must leave the same way or they would take the default VRF instead.
        vrf = vrf or "mgmt"
        if not s["vrf"]:
            notes.append(
                "With no VRF entered, AOS-CX uses the mgmt VRF (the out-of-band port) for the API, SNMP, syslog and NTP. Enter default to use in-band ports."
            )
    logs, more = management(
        platform,
        {
            "ntp": s["ntp"],
            "syslog": s["collector"],
            "vrf": vrf,
            "port": s.get("port"),
        },
    )
    # management() saves SONiC itself. Keep a single save at the end.
    out += [line for line in logs if line != "sudo config save -y"]
    notes += more
    if s["snmp"]:
        out += _snmp(platform, s["collector"], vrf, notes, s.get("traps") or 162)
        notes.append(
            "Stratum created this site's SNMPv3 user and delivers it to the Stratum Sensor at its next check-in. Administrators see the secrets in place of the placeholders."
        )
    if platform == "sonic":
        out.append("sudo config save -y")
    notes.append(
        "Clients come from the MAC and ARP tables Stratum already reads, matched to ports through LLDP. DHCP snooping is left off because a wrong trusted port stops DHCP."
    )
    if s["standby"]:
        notes.append(
            "The standby Stratum Sensor at "
            + ", ".join(s["standby"])
            + " also holds the SNMP user. Add it as a second syslog and trap host if you want logs during failover."
        )
    notes.append(
        f"Syslog and SNMP go only to the Stratum Sensor at {s['collector']}. Allow UDP {s.get('port') or 514}, UDP 161 and UDP {s.get('traps') or 162} between the switch and the Stratum Sensor, never to the Stratum hub. The Stratum Sensor reaches the hub over its outbound TLS link."
    )
    notes.append(
        "Use a read-only account for Stratum and save the configuration once the dashboard shows the switch online."
    )
    return out, notes


def _snmp(platform, collector, vrf, notes, port=162):
    at = f" udp-port {port}" if port != 162 else ""
    if platform in ("iosxe", "ios"):
        return [
            "ip access-list standard STRATUM-SNMP",
            f" permit host {collector}",
            "snmp-server group STRATUM v3 priv access STRATUM-SNMP",
            f"snmp-server user stratum STRATUM v3 auth sha {AUTH} priv aes 128 {PRIV}",
            "snmp-server enable traps snmp linkdown linkup coldstart warmstart",
            f"snmp-server host {collector}{' vrf ' + vrf if vrf else ''} version 3 priv stratum{at}",
        ]
    if platform == "nxos":
        return [
            f"snmp-server user stratum network-operator auth sha {AUTH} priv aes-128 {PRIV}",
            f"snmp-server host {collector} traps version 3 priv stratum{at}",
        ] + ([f"snmp-server host {collector} use-vrf {vrf}{at}"] if vrf else [])
    if platform == "eos":
        return [
            "snmp-server group STRATUM v3 priv",
            f"snmp-server user stratum STRATUM v3 auth sha {AUTH} priv aes {PRIV}",
            f"snmp-server host {collector}{' vrf ' + vrf if vrf else ''} version 3 priv stratum{at}",
            "snmp-server enable traps",
        ] + ([f"snmp-server vrf {vrf}"] if vrf else [])
    if platform == "junos":
        u = "set snmp v3 usm local-engine user stratum"
        return [
            f"{u} authentication-sha authentication-password {AUTH}",
            f"{u} privacy-aes128 privacy-password {PRIV}",
            "set snmp v3 vacm security-to-group security-model usm security-name stratum group STRATUM",
            "set snmp v3 vacm access group STRATUM default-context-prefix security-model usm security-level privacy read-view all",
            "set snmp view all oid .1 include",
            f"set snmp v3 target-address STRATUM address {collector}",
            *([f"set snmp v3 target-address STRATUM port {port}"] if at else []),
            "set snmp v3 target-address STRATUM tag-list stratum",
            "set snmp v3 target-address STRATUM target-parameters STRATUM",
            "set snmp v3 target-parameters STRATUM parameters message-processing-model v3 security-model usm security-level privacy security-name stratum",
            "set snmp v3 notify STRATUM type trap tag stratum",
        ]
    if platform == "os10":
        return [
            "snmp-server view ALL 1.3.6.1 included",
            "snmp-server group STRATUM 3 priv read ALL",
            f"snmp-server user stratum STRATUM 3 auth sha {AUTH} priv aes {PRIV}",
            f"snmp-server host {collector} traps version 3 priv stratum{at}",
        ]
    if platform in ("aoss", "sonic"):
        notes.append(
            f"This plan adds SNMP polling for the Stratum Sensor only. Add an SNMPv3 trap host for {collector} on UDP {port} from the switch's own guide."
        )
    if platform == "aoscx":
        return [
            f"snmp-server vrf {vrf or 'mgmt'}",
            f"snmpv3 user stratum auth sha auth-pass plaintext {AUTH} priv aes priv-pass plaintext {PRIV}",
            f"snmp-server host {collector} trap version v3 user stratum"
            + (f" port {port}" if at else "")
            + f" vrf {vrf or 'mgmt'}",
        ]
    if platform == "aoss":
        notes.append(
            "snmpv3 enable asks for an initial user. Answer n to the prompts, then run the user and group lines."
        )
        return [
            "snmpv3 enable",
            f"snmpv3 user stratum auth sha {AUTH} priv aes {PRIV}",
            "snmpv3 group operatorauth user stratum sec-model ver3",
        ]
    if platform == "sonic":
        return [f"sudo config snmp user add stratum priv ro sha {AUTH} aes {PRIV}"]
    return []
