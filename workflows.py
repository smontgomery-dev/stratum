"""Shared immutable previews for rehearsals and ChangeGuard deployments."""

import hashlib
import json
import os
import uuid
from ipaddress import ip_interface
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, Field, ValidationError

import acl as acls
import backups
import connector_address
import db
import platforms
import receiver_ports
import wizard_commands as commands
import wizard_reference as reference
from db import now, run, vault
from tenancy import Site, audit, check_site, require_admin, save_site, scope


class Intent(BaseModel, extra="forbid"):
    kind: Literal[
        "vlan",
        "wireless",
        "profile",
        "description",
        "port_vlan",
        "port_vxlan",
        "neighbors",
        "lacp",
        "firmware",
        "bootstrap",
        "routing",
        "restart",
        "poe",
        "vxlan",
        "edge",
        "static",
        "management",
        "setup",
        "acl",
        "port_security",
    ]
    site: str = Field(min_length=1, max_length=80)
    members: dict[str, list[str]] = Field(default_factory=dict, max_length=512)
    # Site-wide VLAN: switches left out of the plan. Every other switch is included.
    exclude: list[str] = Field(default_factory=list, max_length=512)
    fields: dict[str, str] = Field(max_length=12)
    approve: str = ""


# Planned here, applied by hand: the plan carries reference configuration and no lines.
MANUAL = (*reference.KINDS, "acl")
# Compiled to exact lines on every Cisco IOS, IOS XE and NX-OS switch. Where
# ChangeGuard does not drive the model or release, the plan carries them as
# reference and the remote console applies them after a confirmation.
CONSOLE_KINDS = ("vlan", "profile", "description", "neighbors", "lacp")
CONSOLE_NOTE = (
    "Choose Apply to switch: Stratum runs these lines in a console session you can watch, "
    "saves the configuration and polls the switch. It stops at the first line the switch refuses. "
    "There is no automatic rollback here; Stratum ChangeGuard's timed rollback covers Catalyst 9300 17.12 and Nexus 9000 10.3."
)
# Fields that take more than one line of text, with their limits.
LONG_FIELDS = {("acl", "rules"): 12000}


def eligible(kind, platform):
    """Which enrolled devices a wizard can plan for, from the platform registry."""
    if kind in ("firmware", "restart"):
        return True
    if kind == "wireless":
        return platforms.has(platform, platforms.WIRELESS_PLAN)
    if kind == "acl":
        return platforms.has(
            platform, platforms.ACL_PLAN
        ) and not platforms.is_controller(platform)
    return not platforms.is_controller(platform)


def check(ok, reason):
    if not ok:
        raise HTTPException(422, reason)


def preview(c, user, x):
    try:
        return build_preview(c, user, x)
    except commands.InvalidPlan as exc:
        raise HTTPException(422, str(exc)) from None


def build_preview(c, user, x):
    k, f = x.kind, x.fields
    if user["scope"] and user["scope"] != x.site:
        raise HTTPException(404, "Site unavailable")
    check(not x.exclude or k == "vlan", "Only the site-wide VLAN leaves switches out")
    allowed = {
        "routing": "mode label local asn peer remote_as import export second_import second_export",
        "vlan": "vlan name gateway svi",
        "wireless": "ssid vlan group",
        "profile": "vlan mode description fast",
        "description": "description",
        "port_vlan": "mode vlan native tagged",
        "port_vxlan": "mode vlan vni",
        "neighbors": "protocols",
        "lacp": "channel",
        "firmware": "version batch",
        "bootstrap": "location networks",
        "restart": "reason",
        "poe": "reason",
        "vxlan": "stage vlan vni name vrf l3vni l3vlan gateway asn loopbacks peers",
        "edge": "guard",
        "static": "prefix nexthop vrf label",
        "management": "ntp syslog vrf",
        "setup": "ntp vrf protocols snmp",
        "acl": "name family rules direction",
        "port_security": "action mac voice source maximum violation access",
    }[k].split()
    check(
        all(
            key in allowed
            and len(v) <= LONG_FIELDS.get((k, key), 160)
            and (
                not v
                or v.isprintable()
                or (
                    (k, key) in LONG_FIELDS
                    and v.replace("\n", "").replace("\r", "").isprintable()
                )
            )
            for key, v in f.items()
        ),
        "Check form values",
    )

    def need(key):
        value = f.get(key, "").strip()
        check(value, "Enter " + key)
        return value

    def number(key, limit):
        v = need(key)
        check(v.isdecimal() and 0 < int(v) <= limit, f"{key} must be 1–{limit}")
        return int(v)

    risks = {
        "routing": "Use existing directly connected interfaces and reviewed import and export route maps. Route exchange may change forwarding. Confirm only after the session is established.",
        "vlan": "Trunk changes can extend a broadcast domain. Check both ends and the allowed list.",
        "wireless": "Check RF coverage, security policy and the upstream VLAN before advertising.",
        "port_vlan": "Confirm the peer uses the same native VLAN. Changing untagged traffic can disconnect management. New trunks allow only the selected VLANs.",
        "port_vxlan": "The VLAN to VNI mapping affects the entire leaf. Verify the tenant, existing L2 VNI, NVE membership and EVPN fabric before approval.",
        "description": "Changes only the interface description. Check for automation that uses interface labels.",
        "profile": "Users may disconnect. PortFast is for endpoint ports only.",
        "neighbors": "Global discovery can advertise management details on untrusted links.",
        "lacp": "Wrong cabling or mismatched members can interrupt both switches.",
        "firmware": "Reboots interrupt forwarding. Verify the image, free space, redundancy and recovery access before each wave.",
        "bootstrap": "Creates a site in this organization. Pairing, discovery and adoption require separate operator actions.",
        "restart": "A restart interrupts forwarding and every client behind the device. Schedule it and check recovery access.",
        "poe": "Powered devices on these ports lose power and reboot, such as access points, cameras and phones.",
        "vxlan": "A wrong VNI, route target or VTEP address can bridge or leak tenants. Build the underlay first and add one VTEP at a time.",
        "edge": "A port with BPDU guard shuts down if it hears a switch. Apply only to ports facing end hosts.",
        "static": "A static route overrides learned paths for its prefix. Check for a more specific route and a reachable next hop.",
        "setup": "Turning on an API, LLDP or SNMP exposes management details. Use a management VRF or ACL and read-only accounts.",
        "management": "Clock changes can shift log and certificate times. Check that the servers are reachable from each switch.",
        "port_security": "A port with port security turned on accepts only its secure addresses up to its maximum. Turning it on, lowering the maximum, removing an address or adding one past the maximum can block or shut down a device on this port.",
        "acl": "An ACL drops everything it does not permit. Permit management and routing protocols first, attach to one port, then widen. Apply from the console or an out-of-band session.",
    }
    plans = []
    if k == "port_security":
        # Secure addresses come from the private client report, which only administrators read.
        require_admin(user)
    if k == "bootstrap":
        require_admin(user, organization=True)
        check(
            x.site == x.site.strip()
            and x.site
            and not run(
                c,
                "SELECT 1 FROM sites WHERE tenant=:t AND name=:s",
                t=user["tenant"],
                s=x.site,
            ).first(),
            "Choose an unused site name",
        )
        try:
            site = Site(name=x.site, **f)
        except ValidationError:
            raise HTTPException(422, "Check site name and CIDR ranges") from None
        # Run the same checks as creation now, so an overlapping or out-of-range
        # subnet is refused at validation rather than at the final approval.
        check_site(c, user, site)
        plans.append(
            {
                "name": x.site,
                "before": "No site",
                "after": f"Create site · {site.location} · {site.networks or 'No subnets'}",
                "rollback": "Remove the empty site before pairing or adoption.",
            }
        )
    else:
        rows = run(
            c,
            "SELECT id,name,platform,latest,address,collector FROM devices WHERE tenant=:t AND site=:s ORDER BY name",
            t=user["tenant"],
            s=x.site,
        )
        # A UniFi console plans Wi-Fi like a controller. Its switches plan like switches.
        targets = {r.id: r for r in rows if eligible(k, r.platform)}
        if k != "vlan":
            check(
                x.members and x.members.keys() <= targets.keys(),
                "Choose devices at this site",
            )
            targets = {i: r for i, r in targets.items() if i in x.members}
        else:
            check(
                set(x.exclude) <= targets.keys()
                and len(set(x.exclude)) == len(x.exclude),
                "The switches at this site changed. Choose them again.",
            )
            targets = {i: r for i, r in targets.items() if i not in x.exclude}
            check(targets, "Include at least one switch")
        check(targets, "No matching devices")
        if k == "lacp":
            check(
                len(targets) == 2 and len({len(v) for v in x.members.values()}) == 1,
                "Choose two switches with equal member counts",
            )
        if k == "vlan" and f.get("svi"):
            check(need("gateway") in targets, "Select one SVI owner")
            try:
                check(
                    "/" in f["svi"] and ip_interface(f["svi"]).version == 4,
                    "Use IPv4/prefix",
                )
            except ValueError:
                raise HTTPException(422, "Use IPv4/prefix") from None
        collectors = []
        if k == "setup":
            # Syslog and SNMP stay on the site network. The hub opens no extra ports.
            check(
                run(
                    c,
                    "SELECT 1 FROM remote_sites WHERE tenant=:t AND site=:s",
                    t=user["tenant"],
                    s=x.site,
                ).first(),
                "Switch setup points syslog and SNMP at this site's Stratum Relay. Pair a Stratum Relay here first.",
            )
            # The address comes from the connector itself, never from the form.
            collectors = connector_address.collectors(c, user["tenant"], x.site)
            check(
                collectors,
                "No Stratum Relay at this site has reported its LAN address yet. Update it to this release and let it reconnect.",
            )
            if f.get("snmp") == "SNMPv3 read-only":
                # Created once per site; the syslog intake delivers it to the connectors.
                cred = connector_address.snmp(c, user["tenant"], x.site)
                # A user entered by hand on the Syslog page may differ from what this wizard writes.
                check(
                    not cred
                    or (cred["username"], cred["auth"], cred["priv"])
                    == ("stratum", "sha", "aes"),
                    "This site's SNMP user was entered by hand with other settings. Switch setup writes user stratum with SHA and AES-128. Change it on the Syslog page or choose Skip SNMP.",
                )
        # Logs and traps go to the ports each connector really receives on.
        ports = (
            receiver_ports.by_address(c, user["tenant"], x.site)
            if k in ("setup", "management")
            else {}
        )
        speeds: set[str] = set()
        shared = {
            "vxlan": lambda: reference.vxlan_intent(f, len(targets)),
            "static": lambda: reference.route_intent(f),
            "management": lambda: reference.management_intent(f, ports),
            "setup": lambda: reference.setup_intent(f, collectors, ports),
            "acl": lambda: acl_intent(f),
        }.get(k, dict)()
        for index, (uid, r) in enumerate(targets.items()):
            d = json.loads(r.latest or "{}")
            check(
                # A UniFi console is partial when one of its devices is down. It still answers.
                (
                    d.get("status") == "online"
                    or (r.platform == "unifi" and d.get("status") == "partial")
                )
                and now() - d.get("stamp", 0)
                <= max(300, int(os.getenv("INTERVAL", "120")) * 2),
                r.name + ": refresh the poll first",
            )
            ports = {p["port"]: p for p in d.get("ports") or []}
            selected = x.members.get(uid, [])
            check(
                len(set(selected)) == len(selected) and set(selected) <= ports.keys(),
                r.name + ": port inventory changed",
            )

            def uplink(p):
                return (
                    str(p.get("vlan")).lower() == "trunk"
                    or p.get("mode") == "trunk"
                    or p.get("uplink")
                )

            def describe(p):
                return f"{p['port']} · VLAN {p.get('vlan') or '?'} · {p.get('description') or '—'}"

            before = (
                "\n".join(describe(ports[n]) for n in selected)
                or "Current configuration unavailable"
            )
            undo = "Restore the pre-change configuration and verify link state."
            unifi = r.platform.startswith("unifi")
            if k in ("vlan", "wireless", "profile"):
                vlan = number("vlan", 4094)
            peer = {}
            secure: dict = {}
            notes: list[str] = []
            text: list[str] = []
            if k in MANUAL:
                if k == "acl":
                    text, notes, before, after, undo = acl_device(
                        c, user, r, d, shared, selected
                    )
                elif k == "edge":
                    check(
                        selected and all(not uplink(ports[n]) for n in selected),
                        "Choose non-trunk ports on every switch",
                    )
                    text, notes = reference.edge(r.platform, selected, need("guard"))
                    after = f"{', '.join(selected)} · {f['guard']}"
                    undo = "Remove the edge and BPDU guard statements from these ports."
                elif k == "vxlan":
                    text, notes = reference.vxlan(r.platform, shared, index)
                    before = f"{d.get('model')} · {d.get('release')} · current overlay not read"
                    after = reference.vxlan_summary(shared, index)
                    undo = "Remove the VNI mapping, EVPN instance and gateway in reverse order. Keep the underlay."
                elif k == "static":
                    text, notes = reference.static(r.platform, shared)
                    before = f"{d.get('model')} · current routes not read"
                    after = f"Route {shared['prefix']} via {shared['hop']}" + (
                        f" · VRF {shared['vrf']}" if shared["vrf"] else ""
                    )
                    undo = "Remove the static route and confirm the previous path in the routing table."
                elif k == "setup":
                    text, notes = reference.setup(r.platform, shared)
                    before = f"{d.get('model')} · {d.get('release')} · {len(d.get('neighbors') or [])} reported neighbors"
                    after = (
                        (
                            "LLDP and CDP"
                            if shared["cdp"] and r.platform in ("iosxe", "ios", "nxos")
                            else "LLDP"
                        )
                        + f" · API on · syslog to {shared['collector']}"
                        + (" · SNMPv3 read-only" if shared["snmp"] else "")
                        + (
                            " · NTP " + ", ".join(map(str, shared["ntp"]))
                            if shared["ntp"]
                            else ""
                        )
                    )
                    undo = "Remove the added lines. Stratum polling stops working if the API is turned off."
                else:
                    text, notes = reference.management(r.platform, shared)
                    before = f"{d.get('model')} · current NTP and syslog not read"
                    after = (
                        "NTP "
                        + ", ".join(map(str, shared["ntp"]))
                        + (f" · syslog {shared['syslog']}" if shared["syslog"] else "")
                    )
                    undo = "Remove the added servers. Leave existing servers in place."
                if not text:
                    after += "\nNo configuration generated for this platform"
            elif k == "routing":
                peer = commands.bgp(f, targets, index)
                before = f"{d.get('model')} · {d.get('release')} · new peer only"
                after = commands.routing_text(peer)
                undo = "Return to the original BGP configuration and verify the previous routing table."
            elif k == "vlan":
                # Internal ports such as AppGigabitEthernet are trunks too; leave them alone.
                trunk = [
                    p
                    for p in ports.values()
                    if (uplink(p) or p["port"] in selected)
                    and commands.interface_name(p["port"])
                ]
                selected = [p["port"] for p in trunk]
                before = "\n".join(map(describe, trunk)) or "No confirmed trunks"
                after = f"Ensure VLAN {vlan} {f.get('name', '')}\nAllow on " + (
                    ", ".join(p["port"] for p in trunk)
                    or "no known trunks · verify uplinks"
                )
                if f.get("gateway") == uid and f.get("svi"):
                    after += f"\nSVI {vlan} · {f['svi']}"
                undo = "Revert only new trunk allowances and SVI changes. Remove the VLAN only if newly created."
                if unifi:
                    # UniFi networks are site-wide. Ports on the Allow All profile carry them.
                    before = "UniFi networks are defined once per UniFi site"
                    after = (
                        f"Ensure UniFi network {f.get('name') or 'VLAN ' + str(vlan)} · VLAN {vlan}"
                        + (f" · gateway {f['svi']}" if f.get("svi") else "")
                        + "\nCarried on ports that allow all VLANs. Check custom port profiles."
                    )
                    undo = "Remove the network only if it was newly created and no clients use it."
            elif k == "wireless":
                check(len(need("ssid").encode()) <= 32, "SSID exceeds 32 bytes")
                before = f"{d.get('model')} · current WLAN policy unknown"
                after = f"SSID {need('ssid')} → VLAN {vlan} · AP group {need('group')}"
                undo = "Detach the new policy and restore the original AP tags."
                if unifi:
                    after = f"UniFi Wi-Fi broadcast {f['ssid']} → network VLAN {vlan} · AP group {f['group']}"
                    undo = "Disable or delete the new Wi-Fi broadcast."
            elif k in ("port_vlan", "port_vxlan"):
                check(
                    len(targets) == 1 and len(selected) == 1,
                    "Select one switch and one port.",
                )
                check(
                    commands.supported(
                        r.platform, d.get("release") or "", d.get("model") or ""
                    ),
                    "Unsupported model or release.",
                )
                commands.compile_lines(k, r.platform, f, selected, {})
                port = ports[selected[0]]
                check(
                    not port.get("security_locked"),
                    "Resolve port security before changing VLANs.",
                )
                mode = f["mode"]
                check(
                    mode == "trunk" or not uplink(port),
                    "Use the existing trunk option for this uplink.",
                )
                check(
                    mode != "trunk" or not str(port.get("vlan") or "").isdecimal(),
                    "This port reports an access VLAN. Choose New trunk to convert it.",
                )
                overlay = k == "port_vxlan"
                if mode == "access":
                    after = "Untagged access VLAN " + f["vlan"]
                elif overlay:
                    after = "Add tagged VLAN " + f["vlan"]
                else:
                    after = (
                        ("New trunk" if mode == "new-trunk" else "Existing trunk")
                        + " · native "
                        + (f["native"] or "unchanged")
                        + " · tagged "
                        + (
                            f["tagged"]
                            or ("none" if mode == "new-trunk" else "unchanged")
                        )
                    )
                if overlay:
                    after += " · L2 VNI " + f["vni"]
                after = selected[0] + " · " + after
                undo = "Restore the verified baseline, then check native VLAN, allowed list and peer reachability."
            elif k == "description":
                check(
                    len(targets) == 1 and len(selected) == 1,
                    "Choose one switch and one port",
                )
                check(
                    commands.supported(
                        r.platform, d.get("release") or "", d.get("model") or ""
                    ),
                    "Description changes require a supported Stratum ChangeGuard switch.",
                )
                value = need("description")
                previous = ports[selected[0]].get("description") or ""
                check(value != previous, "Enter a different description")
                before = f"{selected[0]} · {previous or 'No description'}"
                after = f"{selected[0]} · {value}"
                undo = "Restore the previous interface description using the pre-change configuration."
            elif k == "port_security":
                secure, before, after, undo, notes = port_security_plan(
                    c, r, d, ports, selected, targets, f
                )
            elif k in ("profile", "lacp"):
                check(
                    selected and all(not uplink(ports[n]) for n in selected),
                    "Choose non-trunk ports on every switch",
                )
                if k == "profile":
                    check(
                        need("mode") in ("Access", "Voice")
                        and need("fast") in ("Enable", "Leave unchanged"),
                        "Check profile options",
                    )
                    after = f"{', '.join(selected)} · {f['mode']} VLAN {vlan} · PortFast {f['fast']} · {f.get('description') or 'Keep description'}"
                    if unifi:
                        after = f"{', '.join(selected)} · UniFi port profile with native VLAN {vlan} · {f['mode']}"
                        undo = "Return the ports to their previous port profile."
                else:
                    speeds.update(str(ports[n].get("speed")) for n in selected)
                    check(
                        len(speeds) == 1
                        and not speeds.intersection({"None", "", "unknown"}),
                        "Verify matching member speeds",
                    )
                    after = f"LACP active · channel {number('channel', 4096)} · {', '.join(selected)}"
                    undo = "Isolate members, restore both peers and verify spanning tree before reconnecting."
            elif k == "restart":
                check(d.get("model"), r.name + ": missing inventory")
                before = (
                    f"{d['model']} · {d.get('release') or 'release unknown'} · online"
                )
                after = f"Restart {r.name} · {need('reason')}\nConfirm it returns online and its links recover"
                undo = "A restart cannot be undone. If it does not return, check power and the uplink."
            elif k == "poe":
                powered = [
                    n for n in selected if (ports[n].get("poe") or {}).get("enabled")
                ]
                check(
                    selected and powered == selected,
                    r.name + ": choose ports that deliver PoE",
                )
                before = "\n".join(
                    f"{n} · PoE {ports[n]['poe'].get('state') or 'unknown'}"
                    for n in selected
                )
                after = f"Power-cycle {', '.join(selected)} · {need('reason')}"
                undo = "Power returns on its own. If a device stays down, check its port and power budget."
            elif k == "neighbors":
                check(
                    need("protocols") in ("LLDP", "LLDP and CDP")
                    and str(d.get("release", "")).startswith(
                        {"nxos": "10.3", "iosxe": "17.12"}.get(
                            r.platform, "unsupported-release"
                        )
                    ),
                    "Requires Nexus 10.3 or Catalyst 17.12",
                )
                before = f"{len(d.get('neighbors') or [])} reported neighbors"
                after = f"Enable {f['protocols']} globally · " + (
                    ", ".join(selected) or "all default ports"
                )
                undo = "Restore previous global and interface discovery settings."
            else:
                check(
                    d.get("release") and d.get("model"), r.name + ": missing inventory"
                )
                before = f"{d['model']} · {d['release']}"
                after = f"Wave {index // number('batch', 100) + 1} · {need('version')} · validate reachability and neighbors before continuing"
                undo = f"Stop the rollout and boot the verified {d['release']} image."
            release = d.get("release") or ""
            model = d.get("model") or ""
            # Reference kinds are applied by hand. Empty lines keep ChangeGuard from deploying them.
            lines = (
                []
                if k in MANUAL
                else commands.compile_lines(
                    k,
                    r.platform,
                    f,
                    selected,
                    peer or (f.get("gateway") == uid and f.get("svi")),
                )
                if commands.supported(r.platform, release, model)
                else []
            )
            if (
                k in CONSOLE_KINDS
                and not lines
                and not unifi
                and r.platform in ("iosxe", "ios", "nxos")
            ):
                # ChangeGuard does not drive this model or release (or this site):
                # give the exact lines, which the console applies after a confirmation.
                text = commands.compile_lines(
                    k,
                    r.platform,
                    f,
                    selected,
                    f.get("gateway") == uid and f.get("svi"),
                )
                if text:
                    notes.append(CONSOLE_NOTE)
                if k == "vlan" and not selected:
                    notes.append(
                        "No trunk ports were read from this switch, so only the VLAN is created. "
                        "Add it to the uplink trunks by hand: switchport trunk allowed vlan add "
                        + str(vlan)
                        + "."
                    )
            if k == "port_security" and not lines:
                # Not a ChangeGuard release, or a Nexus removal: plan the lines to apply by hand.
                text = (
                    [*secure["top"], "interface " + secure["head"], *secure["lines"]]
                    if "lines" in secure
                    else ["interface " + secure["head"], secure["line"]]
                )
                notes.append(CONSOLE_NOTE)
            plans.append(
                {
                    "id": uid,
                    "address": r.address,
                    "collector": r.collector,
                    "model": model,
                    "release": release,
                    "serial": d.get("serial"),
                    "lines": lines,
                    "ports": selected,
                    "bgp": peer,
                    "name": r.name,
                    "platform": r.platform,
                    "stamp": d["stamp"],
                    "before": before,
                    "after": after,
                    "rollback": undo,
                    **(
                        {"reference": text, "notes": notes}
                        if k in MANUAL
                        or (
                            k in ("port_security", *CONSOLE_KINDS)
                            and not lines
                            and text
                        )
                        else {"notes": notes}
                        if notes
                        else {}
                    ),
                }
            )
    data = {
        "devices": plans,
        "risk": risks[k],
        "intent": x.model_dump(exclude={"approve"}),
    }
    if run(
        c,
        "SELECT 1 FROM remote_sites WHERE tenant=:t AND site=:s",
        t=user["tenant"],
        s=x.site,
    ).first():
        import guard_remote

        data["delivery"] = guard_remote.delivery(c, user["tenant"], x.site, plans)
    payload = json.dumps([user["tenant"], user["name"], data], sort_keys=True).encode()
    return dict(data, digest=hashlib.sha256(payload).hexdigest())


def secure_report(c, uid):
    """The newest unexpired secure-address list for one switch, or None when unread."""
    row = run(
        c,
        "SELECT encrypted FROM wired_reports WHERE device=:d AND expires>=:t ORDER BY stamp DESC LIMIT 1",
        d=uid,
        t=now(),
    ).first()
    if not row:
        return None
    report = json.loads(vault().decrypt(row.encrypted.encode()))
    return report.get("secure") if isinstance(report, dict) else None


def port_security_plan(c, r, d, ports, selected, targets, f):
    """Add or remove one secure MAC on one access port. Returns the reference lines and texts."""
    check(len(targets) == 1 and len(selected) == 1, "Choose one switch and one port.")
    check(
        r.platform in ("iosxe", "nxos"),
        "Port security MAC changes cover Catalyst IOS XE and Nexus switches.",
    )
    port = ports[selected[0]]
    check(
        str(port.get("vlan")).lower() != "trunk"
        and port.get("mode") != "trunk"
        and not port.get("uplink"),
        "Choose an access port. Stratum does not plan secure addresses on trunks.",
    )
    action = f.get("action", "")
    if action in commands.LOCK_ACTIONS:
        return port_lock_plan(r, port, f)
    check(action in ("add", "remove"), "Choose add or remove.")
    check(
        f.get("voice", "") in ("", "yes")
        and f.get("source", "static") in ("static", "sticky"),
        "Check form values",
    )
    try:
        mac = commands.secure_mac(f.get("mac", "").strip())
    except commands.InvalidPlan as exc:
        raise HTTPException(422, str(exc)) from None
    entries = [
        e
        for e in secure_report(c, r.id) or []
        if e.get("port") == port["port"] and e.get("mac") == mac
    ]
    access = str(port.get("vlan") or "")
    if action == "add":
        check(not entries, f"{mac} is already a secure address on {port['port']}.")
        source, voice = "static", f.get("voice") == "yes"
        check(f.get("source", "static") == "static", "New addresses are static.")
        check(
            not voice or r.platform == "iosxe", "Voice VLAN addresses are IOS XE only."
        )
        before = f"{port['port']} · {port.get('secure_count') if port.get('secure_count') is not None else 'unknown'} secure addresses"
        after = f"{port['port']} · add {mac} · {'voice VLAN' if voice else 'access VLAN ' + (access or '?')}"
        undo = f"Remove {mac} from {port['port']} with the matching no switchport port-security mac-address line."
    else:
        kept = [e for e in entries if e.get("type") in ("static", "sticky")]
        check(
            kept,
            f"{mac} is not a static or sticky secure address on {port['port']} in the newest poll. Dynamic addresses clear when the port goes down.",
        )
        entry = kept[0]
        source = entry["type"]
        # An address on another VLAN than the access VLAN of an access port is on the voice VLAN.
        voice = (
            r.platform == "iosxe"
            and access.isdecimal()
            and str(entry.get("vlan")) != access
        )
        # The connector compiles from the fields, so they must say what the poll says.
        check(
            f.get("source", "static") == source and (f.get("voice") == "yes") == voice,
            "The address list changed. Reload the port and try again.",
        )
        check(
            r.platform == "iosxe" or not (voice or source == "sticky"),
            "Remove voice VLAN and sticky addresses on Nexus by hand.",
        )
        before = f"{port['port']} · {mac} · {source} · VLAN {entry.get('vlan')}"
        after = f"{port['port']} · remove {mac}"
        undo = f"Add {mac} back to {port['port']}. A device using it may need its port bounced after a lockout."
    try:
        head, line = commands.port_security_lines(
            r.platform, port["port"], action, mac, source, voice
        )
    except commands.InvalidPlan as exc:
        raise HTTPException(422, str(exc)) from None
    notes = []
    if port.get("secure_count") is None:
        notes.append(
            "This switch did not report its secure-address table on the last poll, so Stratum could not check for duplicates or the port maximum."
        )
    if port.get("security_locked"):
        notes.append(
            "This port is shut down after a violation. Adding the address does not bring it back: bounce the port (shutdown, no shutdown) after the change."
        )
    context = {"head": head, "line": line}
    return context, before, after, undo, notes


def port_lock_plan(r, port, f):
    """Turn port security on, on with sticky learning, or off, on one access port."""
    action = f["action"]
    check(
        set(f) <= {"action", "maximum", "violation", "access"}
        and f.get("access", "") in ("", "yes"),
        "Check form values",
    )
    maximum = f.get("maximum", "1")
    check(
        action == "unlock" or (maximum.isdecimal() and 1 <= int(maximum) <= 1024),
        "Allow between 1 and 1024 addresses.",
    )
    violation = f.get("violation", "shutdown")
    try:
        top, head, lines = commands.port_lock_lines(
            r.platform,
            port["port"],
            action,
            int(maximum) if action != "unlock" else 1,
            violation,
            f.get("access") == "yes",
        )
    except commands.InvalidPlan as exc:
        raise HTTPException(422, str(exc)) from None
    count = port.get("secure_count")
    name = port["port"]
    before = f"{name} · {'unknown' if count is None else count} secure addresses" + (
        " · locked out" if port.get("security_locked") else ""
    )
    notes = []
    if action == "unlock":
        after = f"{name} · port security off"
        undo = f"Turn port security on again on {name}. Addresses it had learned are learned again from traffic."
    else:
        effect = {
            "shutdown": "shuts the port down",
            "restrict": "drops the traffic and counts it",
            "protect": "drops the traffic silently",
        }[violation]
        kind = "sticky lock" if action == "sticky" else "lock"
        after = (
            f"{name} · {kind} · up to {maximum} address{'' if maximum == '1' else 'es'}"
            f" · another address {effect}"
        )
        undo = f"Run no switchport port-security on {name}" + (
            ", and no switchport port-security mac-address sticky to forget the learned addresses."
            if action == "sticky"
            else "."
        )
        if isinstance(count, int) and count > int(maximum):
            notes.append(
                f"This port already has {count} secure addresses, more than the new maximum of {maximum}. The switch refuses a maximum below what it has learned: remove addresses first or allow more."
            )
        if action == "sticky":
            notes.append(
                "Sticky addresses are written into the running configuration as devices are seen. The console saves the configuration at the end; addresses learned later are kept across a restart only after the next save."
            )
        if violation == "shutdown":
            notes.append(
                "With shutdown, one unknown device disables the port until someone bounces it (shutdown, no shutdown) or errdisable recovery is configured."
            )
    if port.get("security_locked"):
        notes.append(
            "This port is shut down after a violation. Bounce it (shutdown, no shutdown) after the change to bring it back."
        )
    if r.platform == "nxos":
        notes.append(
            "On Nexus the plan first turns on the port-security feature, which is harmless when it is already on."
        )
    context = {"head": head, "top": top, "lines": lines}
    return context, before, after, undo, notes


def acl_intent(f):
    family = {"IPv4": "ipv4", "IPv6": "ipv6", "MAC": "mac"}.get(
        f.get("family", ""), f.get("family", "")
    )
    name = f.get("name", "").strip()
    check(
        acls.NAME.fullmatch(name),
        "Name the ACL with letters, digits, . _ or - (up to 64, starting with a letter).",
    )
    check(f.get("direction", "in") in ("in", "out"), "Choose inbound or outbound.")
    try:
        rules = acls.parse_rules(f.get("rules", ""), family)
    except acls.InvalidRule as exc:
        raise HTTPException(422, str(exc)) from None
    return {
        "acl": acls.AccessList(name, family, rules),
        "direction": f.get("direction", "in"),
    }


def acl_device(c, user, r, d, shared, selected):
    """Vendor configuration for one switch, editing the saved list in place when there is one."""
    want = shared["acl"]
    spec = platforms.get(r.platform)
    check(
        spec is not None and want.family in spec.acl_families,
        f"{r.name}: {spec.name if spec else r.platform} ACL plans cover {', '.join(acls.FAMILY_LABEL[x] for x in (spec.acl_families if spec else ()))}.",
    )
    member = r.platform == "unifi-device"
    check(
        not (member and selected),
        "UniFi ACL rules apply to whole switches. Choose the switch without ports.",
    )
    notes: list[str] = []
    source = r.id
    extra: dict = {}
    if member:
        parent = run(c, "SELECT parent,member FROM devices WHERE id=:i", i=r.id).first()
        source = parent.parent if parent else None
        extra["device_ids"] = [parent.member] if parent and parent.member else []
    config = backups.latest_config(c, user, source) if source else None
    existing = None
    if config is not None:
        found = acls.parse(r.platform, config)
        if member:
            label = (
                "switch MAC ACL rules" if want.family == "mac" else "switch ACL rules"
            )
            existing = next((a for a in found if a.name.endswith(label)), None)
        else:
            existing = next(
                (a for a in found if a.name == want.name and a.family == want.family),
                None,
            )
    elif user.get("role") != "admin":
        notes.append(
            "Only administrators' plans read saved configurations. This plan creates the list and does not show its current entries."
        )
    else:
        notes.append(
            "No saved configuration. If this ACL already exists, capture a backup first so the plan can edit it in place."
        )
    try:
        text, more = acls.render(
            r.platform,
            want,
            [(p, shared["direction"]) for p in selected],
            existing,
            **extra,
        )
    except acls.InvalidRule as exc:
        raise HTTPException(422, f"{r.name}: {exc}") from None
    rules = [x for x in want.rules if x.action != "remark"]
    if member:
        before = (
            f"{len(existing.rules) if existing else 0} UniFi ACL rules at this site"
        )
    elif existing:
        before = f"{existing.name} · {len(existing.rules)} entries · attached to {', '.join(f'{i} {dr}' for i, dr in existing.bindings) or 'nothing'}"
    else:
        before = f"No {want.name} in the newest backup"
    after = f"{want.name} · {acls.FAMILY_LABEL[want.family]} · {len(rules)} rules" + (
        f" · {shared['direction']} on {', '.join(selected)}"
        if selected
        else " · not attached"
    )
    undo = (
        "Delete the new UniFi ACL rules, or restore the previous rules from the saved configuration."
        if member
        else "Restore the previous entries from the saved configuration, or remove the list from these interfaces."
    )
    return text, notes + more, before, after, undo


def guard(user, x):
    with db.engine.begin() as c:
        if x.approve:
            require_admin(user)
            run(
                c,
                "UPDATE devices SET due=due WHERE tenant=:t AND site=:s",
                t=user["tenant"],
                s=x.site,
            )
        plan = preview(c, user, x)
        if not x.approve:
            return plan
        if x.approve != plan["digest"]:
            raise HTTPException(409, "State changed. Validate again.")
        if x.kind == "bootstrap":
            save_site(c, user, Site(name=x.site, **x.fields))
        uid = uuid.uuid4().hex
        state = "created" if x.kind == "bootstrap" else "rehearsed"
        run(
            c,
            "INSERT INTO change_plans VALUES(:id,:t,:s,:k,:a,:n,:p,:state)",
            id=uid,
            t=user["tenant"],
            s=x.site,
            k=x.kind,
            a=user["name"],
            n=now(),
            p=vault().encrypt(json.dumps(plan).encode()).decode(),
            state=state,
        )
        audit(c, user, "ChangeGuard " + state, x.kind + " " + uid, x.site)
        return {"id": uid, "state": state}


def history(user):
    with db.engine.connect() as c:
        return [
            dict(r._mapping, plan=json.loads(vault().decrypt(r.plan.encode())))
            for r in run(
                c,
                "SELECT * FROM change_plans WHERE tenant=:tenant AND (:scope='' OR site=:scope) ORDER BY stamp DESC LIMIT 25",
                **scope(user),
            )
        ]
