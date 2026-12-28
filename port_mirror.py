"""Copy the firewall's switch port to the box that inspects traffic (a port mirror, SPAN).

Intrusion detection reads whatever a mirror sends to any network card of a site's
connector. This module is the switch's side of it: which port leads to the firewall,
which port the box can use, whether that works out, and what to type on a switch that
Stratum cannot change. It needs nothing from the firewall, so it also gives a view of
sites whose firewall has no API that Stratum reads.

The change itself is a topic of switch_config.py ("mirrors"), with its review, second
administrator and read-back. judge() is what that review says about a mirror.

Safety:
- The port that gets the copy stops being a normal port. One that leads to another
  device, is part of a port-channel or is in use by the box itself is refused.
- A mirror that is already there is never replaced without saying what is lost.
- A copy is what is on the wire: encrypted traffic stays encrypted.
"""

import json
import re

from fastapi import HTTPException

import approvals
import db
import decrypted
import drivers
import intake
import netsearch
import platforms
import port_config
import switch_config
from db import now, run
from tenancy import require_admin

# Names in LLDP or CDP that belong to a firewall Stratum does not manage.
FIREWALLS = re.compile(
    r"(?i)forti(?:gate|wifi)|\bfg[tv]?-?\d|palo ?alto|\bpa-\d{3,4}|pan-os|sonicwall|"
    r"watchguard|firebox|sophos|pfsense|opnsense|netgate|check ?point|\bfirewall\b|"
    r"\basa\d|firepower|\bsrx\d|\bmx\d{2,3}[wc]?\b.*meraki|meraki.*\bmx\d|\budm\b|"
    r"dream machine|\bfw-?\d*\b"
)
FULL = 0.8  # of a port's speed: from here on a copy is likely to lose packets
FRESH = 300  # seconds: a card with a packet of a mirror since then gets one
SHOWN = 6  # devices named for one port


def mbps(text):
    """A port's speed as a number: "1G" and "1000" are 1000. None when unknown."""
    found = re.fullmatch(
        r"(\d+(?:\.\d+)?) ?([KMG]?)(?:b(?:it|ps|/s)?.*)?",
        str(text or ""),
        re.IGNORECASE,
    )
    if not found:
        return None
    number = float(found[1])
    unit = found[2].upper()
    if not unit:
        # A bare number is in bits, or in Mb/s where nothing else makes sense.
        return round(number / 1e6) if number >= 1e6 else round(number) or None
    return round(number * {"K": 0.001, "M": 1, "G": 1000}[unit]) or None


def rate(number):
    return f"{number / 1000:g} Gb/s" if number >= 1000 else f"{number} Mb/s"


def _json(text):
    try:
        found = json.loads(text or "{}")
    except ValueError:
        return {}
    return found if isinstance(found, dict) else {}


def _word(names):
    more = f" and {len(names) - 3} more" if len(names) > 3 else ""
    return ", ".join(names[:3]) + more


# ---------------------------------------------------------------- what is on the ports


def _box(c, tenant, site):
    """(connectors of the site, their MAC addresses, their IP addresses)."""
    found = decrypted._connectors(c, {"t": tenant, "s": site})
    macs, ips = set(), set()
    for k in found:
        ips.add(k["lan_address"])
        for card in k["sources"].get("interfaces") or []:
            macs.add(card.get("mac"))
            ips.add(card.get("address"))
    return found, macs - {None, ""}, ips - {None, ""}


def places(c, row):
    """{port: [{"name", "box"}]} of the clients whose place is on this switch."""
    _, macs, ips = _box(c, row["tenant"], row["site"])
    out: dict[str, list] = {}
    for r in run(
        c,
        f"""SELECT port,mac,ip,name FROM client_places WHERE device=:d AND port<>''
        AND tenant=:t AND site=:s AND {netsearch._now()} ORDER BY port,name,mac""",
        d=row["id"],
        t=row["tenant"],
        s=row["site"],
        live=now() - netsearch.LIVE,
    ):
        out.setdefault(drivers.xe_port(r.port), []).append(
            {"name": r.name or r.ip or r.mac, "box": r.mac in macs or r.ip in ips}
        )
    return out


def _ports(platform, latest):
    """{name in the configuration: the port as the last poll reported it}."""
    out = {}
    for p in latest.get("ports") or []:
        name = isinstance(p, dict) and drivers.port_name(
            drivers._syntax(platform), p.get("port")
        )
        if name:
            out[name] = p
    return out


def _peers(latest, port):
    wanted = drivers.xe_port(str(port.get("port")))
    return [
        n
        for n in latest.get("neighbors") or []
        if isinstance(n, dict) and drivers.xe_port(str(n.get("port"))) == wanted
    ]


def _peer(n):
    return str(n.get("remote_name") or n.get("remote_address") or "a network device")


def _is_up(port):
    return port.get("state") in ("connected", "up")


def _channel(state, name):
    row = next((p for p in state["ports"] if p["name"] == name), {})
    return row.get("channel")


# ---------------------------------------------------------------- the review


def _refuse_target(platform, state, latest, ports, after):
    """The reasons that a port cannot get the copy."""
    name = after["target"]
    port = ports.get(name)
    if not port:
        raise HTTPException(409, f"The switch did not report a port {name}.")
    if _channel(state, name) is not None:
        raise HTTPException(
            409, f"{name} belongs to a port-channel. Choose a port of its own."
        )
    routed = {i["name"] for i in state["interfaces"] if i["kind"] == "port"}
    if name in routed:
        raise HTTPException(409, f"{name} has an IP address. Choose another port.")
    if peers := _peers(latest, port):
        raise HTTPException(
            409,
            f"{name} leads to {_word([_peer(n) for n in peers])}, which would lose the "
            "network. Choose the port that a spare network card of the relay is plugged "
            "into.",
        )
    if port.get("uplink"):
        raise HTTPException(
            409, f"{name} is an uplink of this switch. Choose another port."
        )
    on = latest.get("places", {}).get(drivers.xe_port(str(port.get("port"))), [])
    if any(x["box"] for x in on):
        raise HTTPException(
            409,
            f"The relay uses {name} to reach Stratum and would be cut off. Plug a second "
            "network card of the relay into the switch and choose that port.",
        )
    seen = max(len(on), port.get("mac_count") or 0)
    if seen > 1:
        who = _word([x["name"] for x in on]) or f"{seen} devices"
        raise HTTPException(
            409, f"{name} is in use by {who}. Choose a port that only the relay uses."
        )
    return port, on


def _too_slow(sources, target, port):
    """(sentences, serious) about whether the copy fits through the port."""
    room = mbps(port.get("speed")) if _is_up(port) else None
    speeds = {n: mbps(p.get("speed")) for n, p in sources.items() if _is_up(p)}
    known = [s for s in speeds.values() if s]
    if not room or not known:
        return [], False
    now_ = sum(
        (p.get("rx_bps") or 0) + (p.get("tx_bps") or 0) for p in sources.values()
    )
    if now_ > room * 1e6 * FULL:
        return [
            (
                f"{_word(list(sources))} carries {rate(round(now_ / 1e6))} right now, in "
                f"both directions together. {target} takes {rate(room)}, so part of the "
                "copy would be lost. Use a faster port and network card."
            )
        ], True
    if max(known) > room:
        return [
            (
                f"{target} runs at {rate(room)} and {_word(list(sources))} at "
                f"{rate(max(known))}. Whenever there is more traffic than {rate(room)}, in "
                "both directions together, part of the copy is lost. Use a faster port and "
                "network card if you can."
            )
        ], True
    if sum(known) * 2 > room:
        return [
            (
                f"The copy holds both directions, so {target} is full when they add up to "
                f"more than {rate(room)}. The network itself is not slowed down, but part "
                "of the copy is lost at such times."
            )
        ], False
    return [], False


def judge(platform, state, latest, before, after):
    """(sentences for the review, whether to ask once more). HTTPException for a mirror
    that would cut something off."""
    if before and before["locked"]:
        raise HTTPException(
            409,
            "This port mirror has settings Stratum does not show. Change it in the "
            "console of the switch.",
        )
    if not after:
        return [
            (
                f"The copy stops. {before['target']} is a normal port again, with the "
                "settings it had."
            )
        ], True
    others = [m for m in state["mirrors"] if m["name"] != before.get("name")]
    for m in others:
        if after["target"] == m["target"]:
            raise HTTPException(
                409,
                f"{m['target']} already gets a copy of {_word(m['sources']) or 'other traffic'}. "
                "Change that mirror, or choose another port.",
            )
        if after["target"] in m["sources"] or m["target"] in after["sources"]:
            raise HTTPException(
                409, "One of these ports is already part of another port mirror."
            )
    warn, serious = [], False
    ports = _ports(platform, latest)
    if missing := [p for p in after["sources"] if p not in ports]:
        raise HTTPException(409, f"The switch did not report a port {missing[0]}.")
    if before:
        serious = True
        warn.append(
            f"This replaces a mirror that is in use: {before['target']} gets a copy of "
            f"{_word(before['sources'])} now. Whatever reads that copy stops getting it."
        )
    target = after["target"]
    if target != before.get("target"):
        port, on = _refuse_target(platform, state, latest, ports, after)
        if on or (port.get("mac_count") or 0) == 1:
            who = on[0]["name"] if on else "One device"
            serious = True
            warn.append(
                f"{who} uses {target} now and loses the network there. Go on only if "
                "that is the spare network card of the relay."
            )
        elif _is_up(port):
            warn.append(
                f"Something is connected to {target} and says nothing, as a spare "
                "network card does. Make sure that the cable leads to the relay."
            )
        if not _is_up(port):
            warn.append(
                f"Nothing is connected to {target} yet. Plug a spare network card of "
                "the relay into it."
            )
        warn.append(
            f"{target} stops being a normal port: nothing but the copy goes out of it."
        )
    slow, bad = _too_slow(
        {p: ports[p] for p in after["sources"]}, target, ports[target]
    )
    warn += slow
    if others:
        warn.append(
            f"The switch already has {len(others)} other port "
            f"mirror{'s' * (len(others) > 1)}, which stay. Some models allow only one or "
            "two and refuse another."
        )
    return warn, serious or bad


# ---------------------------------------------------------------- the page


def _gateways(c, tenant, site):
    """{(switch, port)} where the gateways of the site's networks are. That is the
    firewall at most sites, also at those where Stratum does not know it."""
    ips = {
        r.gateway or _json(r.found).get("gateway")
        for r in run(
            c,
            "SELECT gateway,found FROM ipam_subnets WHERE tenant=:t AND site=:s AND hidden=0",
            t=tenant,
            s=site,
        )
    } | set(
        run(
            c,
            """SELECT ip FROM arp_bindings WHERE tenant=:t AND site=:s
            AND role='gateway'""",
            t=tenant,
            s=site,
        ).scalars()
    )
    macs = {
        r.mac
        for r in run(
            c,
            "SELECT ip,mac FROM arp_bindings WHERE tenant=:t AND site=:s",
            t=tenant,
            s=site,
        )
        if r.ip in ips
    }
    return {
        (r.device, drivers.xe_port(r.port))
        for r in run(
            c,
            f"""SELECT device,port,mac,ip FROM client_places WHERE tenant=:t AND site=:s
            AND port<>'' AND {netsearch._now()}""",
            t=tenant,
            s=site,
            live=now() - netsearch.LIVE,
        )
        if r.mac in macs or r.ip and r.ip in ips
    }


def _firewall(n, known):
    """Whether a neighbor on a port is a firewall."""
    names = {netsearch._host(n.get("remote_name")), n.get("remote_address")}
    return bool(names & known) or bool(
        FIREWALLS.search(
            " ".join(str(n.get(k) or "") for k in ("remote_name", "platform"))
        )
    )


def _row(platform, latest, on, firewalls, gateways, uid, p):
    peers = _peers(latest, p)
    key = drivers.xe_port(str(p.get("port")))
    here = on.get(key, [])
    lead = any(_firewall(n, firewalls) for n in peers)
    busy = max(len(here), p.get("mac_count") or 0)
    return {
        "name": p["port"],
        # As the switch's configuration calls it, to compare with its mirrors.
        "full": drivers.port_name(drivers._syntax(platform), p["port"]) or p["port"],
        "up": _is_up(p),
        "speed": mbps(p.get("speed")) if _is_up(p) else None,
        "description": str(p.get("description") or "")[:120],
        "on": ([_peer(n) for n in peers] or [x["name"] for x in here])[:SHOWN],
        "count": busy,
        "firewall": "neighbor" if lead else "gateway" if (uid, key) in gateways else "",
        "box": any(x["box"] for x in here),
        # It can get the copy without taking anything from anybody.
        "free": not peers and not busy and not p.get("uplink"),
        "channel": drivers.port_group(p["port"]),
    }


def _guess(rows):
    """(the port to the firewall, the port for the box), or "" for either."""
    source = next(
        (
            r["name"]
            for why in ("neighbor", "gateway")
            for r in rows
            if r["firewall"] == why
        ),
        "",
    )
    # A card that only listens says nothing, so its port is up and nobody is on it.
    quiet = [
        r["name"]
        for r in rows
        if r["up"] and r["free"] and not r["channel"] and r["name"] != source
    ]
    return source, quiet[0] if len(quiet) == 1 else ""


def _switch(c, user, row, firewalls, gateways):
    platform, latest = row["platform"], _json(row["latest"])
    able = switch_config._here(row) and "mirrors" in drivers.SWITCH_TOPICS[platform]
    on = places(c, row)
    # A port-channel to the firewall can be copied as well, but cannot get a copy.
    rows = [
        _row(platform, latest, on, firewalls, gateways, row["id"], p)
        for p in latest.get("ports") or []
        if isinstance(p, dict)
        and p.get("port")
        and (not able or drivers.port_name(drivers._syntax(platform), p["port"]))
    ]
    source, target = _guess(rows)
    state, read_at = switch_config._known(c, row["id"]) if able else (None, None)
    return {
        "id": row["id"],
        "name": row["name"],
        "label": platforms.REGISTRY[platform].label or platform,
        "able": able,
        "blocked": port_config._blocked(c, user, row, True) if able else "",
        "guide": GUIDE_OF.get(platform, "other"),
        "ports": rows,
        "source": source,
        "target": target,
        "box": next((r["name"] for r in rows if r["box"]), ""),
        "mirrors": state.get("mirrors", []) if state else [],
        "read": read_at,
    }


def overview(user, site):
    """What the dialog needs to set up a copy at one site."""
    require_admin(user)
    if user["scope"] and site != user["scope"]:
        raise HTTPException(403, "Site unavailable")
    tenant = user["tenant"]
    with db.engine.begin() as c:
        if not run(
            c, "SELECT 1 FROM sites WHERE tenant=:t AND name=:s", t=tenant, s=site
        ).first():
            raise HTTPException(404, "Site not found")
        intake.require(c, user, site)
        rows = (
            run(
                c,
                """SELECT id,name,site,tenant,platform,parent,latest,address FROM devices
                WHERE tenant=:t AND site=:s ORDER BY name""",
                t=tenant,
                s=site,
            )
            .mappings()
            .all()
        )
        firewalls = set()
        for r in rows:
            latest = _json(r["latest"])
            role = (latest.get("unifi_member") or {}).get("role")
            if (
                platforms.is_firewall(r["platform"])
                or r["platform"] == "meraki-mx"
                or role == "gateway"
            ):
                held = latest.get("hostname")
                firewalls |= {
                    netsearch._host(r["name"]),
                    netsearch._host(held),
                    r["address"],
                }
        firewalls -= {None, ""}
        gateways = _gateways(c, tenant, site)
        found = [
            _switch(c, user, r, firewalls, gateways)
            for r in rows
            if _is_switch(r["platform"], _json(r["latest"]))
        ]
        boxes, _, _ = _box(c, tenant, site)
        return {
            "site": site,
            # The switch that leads to the firewall comes first.
            "switches": sorted(found, key=lambda s: (not s["source"], not s["box"])),
            "boxes": [
                {
                    "name": k["name"],
                    "ready": bool(k["sources"]["ready"] and k["sources"].get("wide")),
                    "cards": k["sources"].get("interfaces") or [],
                }
                for k in boxes
            ],
            "guides": GUIDES,
            "approval": approvals.required(c, tenant),
        }


def load(card, activity, step):
    """How full a card was at the busiest time of the last hour, as a part of 1. None
    when its speed is not known."""
    if not card or not card.get("speed"):
        return None
    amounts = [a[4] for a in activity if a[0] > now() - 3600]
    return max(amounts, default=0) * 8 / step / (card["speed"] * 1e6)


def arrives(cards, activity, step):
    """(cards as the page shows them, sentences on what is wrong with them)."""
    shown, notes = [], []
    live = lambda k: k.get("copied") is not None and k["copied"] < FRESH
    # A card of an older connector does not say whether a copy arrives there.
    told = [k for k in cards if k["physical"] and "copied" in k]
    getting = [k for k in told if live(k)]
    for k in told:
        shown.append(
            {
                "name": k["name"],
                "up": k["up"],
                "speed": k.get("speed"),
                "spare": not k["address"],
                "copy": live(k),
            }
        )
        if not k["address"] and k["up"] and not live(k) and not getting:
            notes.append(
                f"{k['name']} has a cable, but only broadcasts arrive there. The switch "
                "port at the other end does not get the copy. Check that the cable is in "
                "the port that the mirror goes to."
            )
    if len(getting) == 1:
        full = load(getting[0], activity, step)
        if full is not None and full > FULL:
            notes.append(
                f"In the last hour {getting[0]['name']} was {min(100, round(full * 100))}% "
                f"full at its busiest ({rate(getting[0]['speed'])}). The switch drops "
                "what does not fit, so part of the traffic may not be checked. Use a "
                "faster port and network card."
            )
    return shown, notes


def _is_switch(platform, latest):
    known = platforms.REGISTRY.get(platform)
    if platform == "unifi-device":
        return any(
            p.get("port") for p in latest.get("ports") or [] if isinstance(p, dict)
        ) and (latest.get("unifi_member") or {}).get("role") not in ("gateway", "ap")
    return bool(known) and (
        known.role == "switch" or platform in ("fortiswitch", "meraki-ms")
    )


# ---------------------------------------------------------------- by hand
# {source} and {target} are filled in by the page. The commands of a platform that
# Stratum changes come from the same function that changes it.


def _commands(platform):
    mirror = {"sources": ["{source}"], "way": "both", "target": "{target}"}
    name = "1" if platform in drivers.MIRROR_MAX else "stratum"
    lines = drivers.mirror_lines(platform, {}, {"name": name, **mirror})
    start, end = {
        "junos": (["configure"], ["commit"]),
        "eos": (["configure"], ["end", "write memory"]),
    }.get(platform, (["configure terminal"], ["end", "write memory"]))
    if platform == "nxos":
        end = ["end", "copy running-config startup-config"]
    return "\n".join([*start, *lines, *end])


GUIDES = {
    "ios": {"label": "Cisco Catalyst", "commands": _commands("ios")},
    "cbs": {"label": "Cisco Business 250, 350", "commands": _commands("cbs")},
    "nxos": {"label": "Cisco Nexus", "commands": _commands("nxos")},
    "meraki": {
        "label": "Cisco Meraki",
        "steps": [
            "In the Meraki dashboard open the ports of this switch (Switch, Monitor, Switch ports).",
            "Tick {source} and choose Mirror.",
            "Choose {target} as the destination port, then Create port mirror.",
        ],
    },
    "unifi": {
        "label": "UniFi",
        "steps": [
            "In UniFi Network open the switch and its Port Manager.",
            "Choose {target} and set its operation to Mirroring.",
            "Choose {source} as the port to mirror and apply the change.",
        ],
    },
    "forti": {
        "label": "FortiSwitch behind a FortiGate",
        "commands": """config switch-controller managed-switch
    edit <serial number of the switch>
        config mirror
            edit "stratum"
                set status active
                set dst "{target}"
                set src-ingress "{source}"
                set src-egress "{source}"
            next
        end
    next
end""",
    },
    "aoscx": {"label": "HPE Aruba CX", "commands": _commands("aoscx")},
    "aoss": {"label": "HPE ArubaOS-Switch, ProCurve", "commands": _commands("aoss")},
    "eos": {"label": "Arista", "commands": _commands("eos")},
    "junos": {"label": "Juniper EX, QFX", "commands": _commands("junos")},
    "os10": {
        "label": "Dell OS10",
        "commands": """configure terminal
interface {target}
 no switchport
 no shutdown
exit
monitor session 1
 source interface {source} both
 destination interface {target}
 no shut
end
write memory""",
    },
    "sonic": {
        "label": "SONiC",
        "commands": """sudo config mirror_session span add stratum {target} {source} both
sudo config save -y""",
    },
    "other": {
        "label": "Another switch",
        "steps": [
            "Sign in to the switch and look for Port mirroring, Port monitoring or SPAN. It is often under Diagnostics, Monitoring or Tools.",
            "Choose {source} as the source, or mirrored port, for both directions (ingress and egress).",
            "Choose {target} as the destination, also called monitor or analyzer port.",
            "Turn the mirror on and save the configuration.",
        ],
    },
}
GUIDE_OF = {
    "iosxe": "ios",
    "ios": "ios",
    "cbs": "cbs",
    "nxos": "nxos",
    "eos": "eos",
    "aoscx": "aoscx",
    "aoss": "aoss",
    "junos": "junos",
    "os10": "os10",
    "sonic": "sonic",
    "fortiswitch": "forti",
    "unifi-device": "unifi",
    "meraki-ms": "meraki",
}
