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


def port_numbers(value, limit=4094):
    require(
        isinstance(value, str) and len(value) <= 128, "Use a short list of VLAN IDs."
    )
    values = value.split(",") if value else []
    require(
        len(values) <= 24
        and len(set(values)) == len(values)
        and all(
            re.fullmatch(r"[1-9][0-9]{0,7}", v) and int(v) <= limit for v in values
        ),
        f"Use distinct IDs between 1 and {limit}.",
    )
    return values


def port_policy(kind, platform, fields, ports):
    require(
        len(ports) == 1 and platform in ("nxos", "iosxe"),
        "Choose one supported switch port.",
    )
    mode = fields.get("mode")
    require(mode in ("access", "trunk", "new-trunk"), "Choose the port mode.")
    overlay = kind == "port_vxlan"
    if overlay:
        require(
            platform == "nxos"
            and set(fields) == {"mode", "vlan", "vni"}
            and mode != "new-trunk",
            "Choose an existing Nexus VXLAN leaf and attachment type.",
        )
        require(
            len(port_numbers(fields["vni"], 16777215)) == 1, "Enter one layer 2 VNI."
        )
    elif mode == "access":
        require(set(fields) == {"mode", "vlan"}, "Use one untagged VLAN.")
    else:
        require(set(fields) == {"mode", "native", "tagged"}, "Check the trunk fields.")
    if overlay or mode == "access":
        require(len(port_numbers(fields["vlan"])) == 1, "Enter one VLAN.")
    if overlay:
        require(fields["vlan"] != "1", "Use a non-default VLAN for VXLAN.")
    name = ports[0]
    if platform == "nxos":
        name = re.sub(r"^Eth(?=\d)", "Ethernet", name, flags=re.IGNORECASE)
        name = re.sub(r"^Po(?=\d)", "port-channel", name, flags=re.IGNORECASE)
    lines = (
        [f"vlan {fields['vlan']}", f" vn-segment {fields['vni']}"] if overlay else []
    )
    lines.append("interface " + name)
    if mode == "access":
        return [
            *lines,
            " switchport mode access",
            f" switchport access vlan {fields['vlan']}",
        ]
    native = port_numbers(fields.get("native", ""))
    tagged = port_numbers(fields["vlan"] if overlay else fields["tagged"])
    require(
        len(native) <= 1 and (native or tagged) and set(native).isdisjoint(tagged),
        "Use a single native VLAN, separate from the tagged VLANs.",
    )
    new = mode == "new-trunk"
    require(not new or native, "Choose the native VLAN for the new trunk.")
    # Allow native traffic as well. Keep an existing trunk's other permissions.
    lines.append(
        " switchport trunk allowed vlan "
        + ("" if new else "add ")
        + ",".join(native + tagged)
    )
    if native:
        lines.append(" switchport trunk native vlan " + native[0])
    if new:
        lines.append(" switchport mode trunk")
    return lines


MAC = re.compile(
    r"(?:[0-9A-Fa-f]{2}([:-])(?:[0-9A-Fa-f]{2}\1){4}[0-9A-Fa-f]{2}|[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}|[0-9A-Fa-f]{12})"
)


def secure_mac(value):
    """A unicast, non-zero MAC in colon form, from colon, dash, dotted or bare hex."""
    digits = re.sub(r"[.:-]", "", value or "").lower()
    require(
        MAC.fullmatch(value or "") and int(digits, 16) and not int(digits[:2], 16) & 1,
        "Enter one unicast MAC address, such as 00:11:22:33:44:55 or 0011.2233.4455.",
    )
    return ":".join(digits[i : i + 2] for i in range(0, 12, 2))


def port_security_lines(platform, port, action, mac, source="static", voice=False):
    """Fixed secure-address lines for one interface (IOS XE and NX-OS).

    IOS XE: switchport port-security mac-address [sticky] H.H.H [vlan voice]
    NX-OS:  switchport port-security mac-address [sticky] E.E.E
    The address is bound to the port's access VLAN unless voice is set (IOS XE only).
    """
    require(
        platform in ("iosxe", "nxos"), "Port security plans cover IOS XE and NX-OS."
    )
    require(action in ("add", "remove"), "Choose add or remove.")
    require(
        source in ("static", "sticky"),
        "Only static and sticky addresses can be removed.",
    )
    require(action == "remove" or source == "static", "New addresses are static.")
    require(
        platform == "iosxe" or not (voice or source == "sticky"),
        "Voice VLAN and sticky addresses are planned on IOS XE only.",
    )
    digits = secure_mac(mac).replace(":", "")
    dotted = ".".join(digits[i : i + 4] for i in range(0, 12, 4))
    name = port
    if platform == "nxos":
        name = re.sub(r"^Eth(?=\d)", "Ethernet", name, flags=re.IGNORECASE)
    line = (
        ("no " if action == "remove" else "")
        + "switchport port-security mac-address "
        + ("sticky " if source == "sticky" else "")
        + dotted
        + (" vlan voice" if voice else "")
    )
    return [name, " " + line]


LOCK_ACTIONS = ("lock", "sticky", "unlock")
VIOLATIONS = ("shutdown", "restrict", "protect")


def port_lock_lines(
    platform, port, action, maximum=1, violation="shutdown", access=False
):
    """Turn port security on (lock), on with sticky learning (sticky) or off (unlock)
    on one access port. Returns (lines before the interface, interface name, lines).

    lock:    the port learns up to `maximum` addresses and forgets them when it goes down.
    sticky:  the same, and the addresses it learns are written into the configuration,
             so they survive a restart once the configuration is saved.
    unlock:  port security off; sticky learning off.
    """
    require(
        platform in ("iosxe", "nxos"), "Port security plans cover IOS XE and NX-OS."
    )
    require(action in LOCK_ACTIONS, "Choose lock, sticky lock or unlock.")
    name = port
    before = []
    if platform == "nxos":
        name = re.sub(r"^Eth(?=\d)", "Ethernet", name, flags=re.IGNORECASE)
        before = ["feature port-security"]
    if action == "unlock":
        return (
            [],
            name,
            [
                " no switchport port-security mac-address sticky",
                " no switchport port-security",
            ],
        )
    require(
        isinstance(maximum, int) and 1 <= maximum <= 1024,
        "Allow between 1 and 1024 addresses.",
    )
    require(violation in VIOLATIONS, "Choose shutdown, restrict or protect.")
    lines = []
    if access and platform == "iosxe":
        # IOS XE refuses port security on a port left in dynamic mode.
        lines.append(" switchport mode access")
    lines += [
        f" switchport port-security maximum {maximum}",
        f" switchport port-security violation {violation}",
        (" " if action == "sticky" else " no ")
        + "switchport port-security mac-address sticky",
        " switchport port-security",
    ]
    return before, name, lines


def interface_name(name):
    """A physical or port-channel interface that wizard lines may configure."""
    return bool(
        re.fullmatch(
            r"(?:Eth(?:ernet)?|Gi(?:gabitEthernet)?|Te(?:nGigabitEthernet)?|Twe(?:ntyFiveGigE)?|Tw(?:oGigabitEthernet)?|Fi(?:veGigabitEthernet)?|Fo(?:rtyGigabitEthernet)?|Hu(?:ndredGigE)?|Po(?:rt-channel)?)[0-9]+(?:/[0-9]+){0,3}",
            str(name),
            re.IGNORECASE,
        )
    )


def compile_lines(k, platform, f, ports, p):
    nx = platform == "nxos"
    lines = []

    def one(name):
        require(interface_name(name), "Unrecognized interface name.")
        return "interface " + name

    if k in ("port_vlan", "port_vxlan"):
        lines = port_policy(k, platform, f, ports)
        one(ports[0])
        return lines
    if k == "port_security":
        require(len(ports) == 1, "Choose one switch port.")
        if f.get("action") in LOCK_ACTIONS:
            # Several lines with no single line to verify: applied from the console
            # after a review, never by ChangeGuard.
            return []
        # Compiled from the fields alone so a site connector reproduces the same lines.
        require(
            set(f) <= {"action", "mac", "voice", "source"}
            and f.get("voice", "") in ("", "yes")
            and f.get("source", "static") in ("static", "sticky"),
            "Check the port security fields.",
        )
        head, line = port_security_lines(
            platform,
            ports[0],
            f.get("action", ""),
            f.get("mac", ""),
            f.get("source", "static"),
            f.get("voice") == "yes",
        )
        if nx and f.get("action") == "remove":
            # NX-OS deploys a full candidate file; ChangeGuard verifies added lines only.
            return []
        return [one(head), line]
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
