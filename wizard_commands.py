"""Compile validated intent, never user-supplied commands. Each item targets one device."""

import re
from ipaddress import IPv4Address, IPv4Interface


class InvalidPlan(ValueError):
    pass


def require(ok, why):
    if not ok:
        raise InvalidPlan(why)


def token(value):
    require(
        re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,30}", value),
        "Use a policy or VLAN name starting with a letter, up to 31 characters.",
    )
    return value


def bgp(fields, targets, index):
    external = fields.get("mode") == "External peer"
    require(
        fields.get("mode") in ("External peer", "Two switches")
        and len(targets) == (1 if external else 2),
        "Select one switch for an external peer or two for a managed pair.",
    )
    try:
        a = IPv4Interface(fields["local"])
        b = IPv4Address(fields["peer"])
        require(
            "/" in fields["local"]
            and a.network.prefixlen >= 8
            and a.ip != b
            and b in a.network,
            "Supply two different addresses on one directly connected IPv4 subnet.",
        )
        for ip in (a.ip, b):
            require(
                not (
                    ip.is_multicast
                    or ip.is_loopback
                    or ip.is_unspecified
                    or ip.is_reserved
                    or ip.is_link_local
                )
                and (
                    a.network.prefixlen == 31
                    or ip
                    not in (a.network.network_address, a.network.broadcast_address)
                ),
                "Use usable unicast peer addresses.",
            )
        numbers = [int(fields[s]) for s in ("asn", "remote_as")]
        require(
            all(0 < n < 4294967295 and n not in (23456, 65535) for n in numbers),
            "Enter valid AS numbers in decimal notation.",
        )
    except (ValueError, KeyError) as exc:
        raise InvalidPlan(
            "Enter the switch IP/prefix, peer IP and both AS numbers."
        ) from exc
    ips = [str(a.ip), str(b)]
    prefix = "second_" if index else ""
    incoming = token(fields.get(prefix + "import", ""))
    outgoing = token(fields.get(prefix + "export", ""))
    other = (
        fields.get("label", "External peer")
        if external
        else list(targets.values())[1 - index].name
    )
    return {
        "source": ips[index],
        "neighbor": ips[1 - index],
        "asn": numbers[index],
        "remote_as": numbers[1 - index],
        "mask": str(a.netmask),
        "prefix": a.network.prefixlen,
        "in": incoming,
        "out": outgoing,
        "external": external,
        "label": other,
    }


def routing_text(p):
    kind = "iBGP" if p["asn"] == p["remote_as"] else "eBGP"
    return (
        f"{kind} · IPv4 unicast · AS {p['asn']} · {p['source']}/{p['prefix']}\n"
        f"Peer {p['label']} · {p['neighbor']} · AS {p['remote_as']}\n"
        f"Import {p['in']} · Export {p['out']}"
    )


def supported(platform, release, model):
    return bool(
        (
            platform == "iosxe"
            and re.match(r"^17\.12(?:\.|$)", release)
            and model.startswith("C9300")
        )
        or (
            platform == "nxos"
            and re.match(r"^10\.3\(", release)
            and model.startswith("N9K-")
        )
    )


def compile_lines(k, platform, f, ports, p):
    nx = platform == "nxos"
    lines = []

    def one(name):
        require(
            re.fullmatch(
                r"(?:Eth(?:ernet)?|Gi(?:gabitEthernet)?|Te(?:nGigabitEthernet)?|Twe(?:ntyFiveGigE)?|Fo(?:rtyGigabitEthernet)?|Hu(?:ndredGigE)?|Po(?:rt-channel)?)[0-9]+(?:/[0-9]+){0,3}",
                name,
                re.IGNORECASE,
            ),
            "Unrecognized interface name.",
        )
        return "interface " + name

    if k == "routing":
        peer = p["neighbor"]
        group = "ST" + peer.replace(".", "_")
        if nx:
            return [
                "feature bgp",
                f"router bgp {p['asn']}",
                f" neighbor {peer} remote-as {p['remote_as']}",
                "  address-family ipv4 unicast",
                f"   route-map {p['in']} in",
                f"   route-map {p['out']} out",
            ]
        # Attach the member last, after both policies are associated with its peer group.
        return [
            f"router bgp {p['asn']}",
            f" neighbor {group} peer-group",
            f" neighbor {group} remote-as {p['remote_as']}",
            f" neighbor {group} route-map {p['in']} in",
            f" neighbor {group} route-map {p['out']} out",
            f" neighbor {peer} peer-group {group}",
        ]
    if k == "neighbors":
        cdp = f["protocols"] == "LLDP and CDP"
        lines.append("feature lldp" if nx else "lldp run")
        if cdp:
            lines.append("cdp enable" if nx else "cdp run")
        for name in ports:
            lines.extend([one(name), " lldp transmit", " lldp receive"])
            if cdp:
                lines.append(" cdp enable")
    elif k == "vlan":
        vlan = int(f["vlan"])
        lines.append(f"vlan {vlan}")
        if f.get("name"):
            lines.append(" name " + token(f["name"]))
        for name in ports:
            lines.extend([one(name), f" switchport trunk allowed vlan add {vlan}"])
        if p:
            addr = IPv4Interface(f["svi"])
            require(
                not (
                    addr.ip.is_multicast
                    or addr.ip.is_unspecified
                    or addr.ip.is_loopback
                    or addr.ip
                    in (addr.network.network_address, addr.network.broadcast_address)
                ),
                "Use a valid gateway host address.",
            )
            if nx:
                lines.append("feature interface-vlan")
            lines.extend(
                [
                    f"interface Vlan{vlan}",
                    " ip address " + (str(addr) if nx else f"{addr.ip} {addr.netmask}"),
                    " no shutdown",
                ]
            )
    elif k == "description":
        value = f.get("description", "")
        require(
            len(ports) == 1
            and set(f) == {"description"}
            and value == value.strip()
            and re.fullmatch(r"[A-Za-z0-9_. :/()-]{1,64}", value),
            "Use one reported port and a plain description of 1–64 characters.",
        )
        name = ports[0]
        if nx:
            # Match Nexus configuration sections, even if the interface poll used short names.
            name = re.sub(r"^Eth(?=\d)", "Ethernet", name, flags=re.IGNORECASE)
            name = re.sub(r"^Po(?=\d)", "port-channel", name, flags=re.IGNORECASE)
        return [one(name), " description " + value]
    elif k == "profile":
        require(f["mode"] in ("Access", "Voice"), "Unknown port mode.")
        if nx and f["mode"] == "Voice":
            return []
        description = f.get("description")
        if description:
            require(
                re.fullmatch(r"[a-zA-Z0-9_. /()-]{1,64}", description),
                "Use a short plain-text port description.",
            )
        for name in ports:
            lines.append(one(name))
            if f["mode"] == "Access":
                lines.append(" switchport mode access")
            lines.append(f" switchport {f['mode'].lower()} vlan {int(f['vlan'])}")
            if description:
                lines.append(" description " + description)
            if f["fast"] == "Enable":
                lines.append(
                    " spanning-tree port type edge" if nx else " spanning-tree portfast"
                )
    elif k == "lacp":
        # NX-OS numbers port channels 1-4096; Catalyst 9300 on 17.12 only 1-128.
        require(nx or int(f["channel"]) <= 128, "Catalyst port channels are 1-128.")
        if nx:
            lines.append("feature lacp")
        for name in ports:
            lines.extend([one(name), f" channel-group {int(f['channel'])} mode active"])
    return lines
