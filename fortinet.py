"""FortiSwitches and FortiAPs a FortiGate manages, as Stratum devices.

A FortiGate is enrolled once and given a REST API token. Each of its polls then also
reports the FortiSwitches on its FortiLink and the FortiAPs of its wireless controller
(drivers.FortiFabric). This module keeps one child device per FortiSwitch, so it shows
in Devices, Interfaces, Clients, Issues and the diagram like any switch, and one child
per FortiGate for its wireless controller, which lists the FortiAPs like any other
controller. Children carry no login and are never polled on their own. A FortiSwitch
port is configured through the FortiGate (port_config.py).
"""

import json
import re
import secrets

from db import run

SWITCH = "fortiswitch"
WIRELESS = "fortiap"
WIFI = "wireless"  # The member key of the wireless controller.
NEVER = 2**62  # No poller claims a child. Its FortiGate writes its samples.
# Byte counters further apart than this say nothing about the current rate.
RATE_WINDOW = 1800


def summary(found):
    """Counts for the FortiGate's own page. Holds no client data."""
    if not isinstance(found, dict):
        return None
    switches, wifi = found.get("switches"), found.get("wireless")
    return {
        "switches": None if switches is None else len(switches),
        "switches_online": None
        if switches is None
        else sum(s["online"] for s in switches),
        "aps": len(wifi["access_points"] or []) if wifi else None,
        "aps_online": wifi["joined_aps"] if wifi else None,
        "wireless_clients": wifi["clients"] if wifi else None,
    }


def rates(ports, previous, stamp):
    """Turn a switch's byte counters into bits per second since its last sample."""
    then = previous.get("stamp")
    seconds = stamp - then if isinstance(then, int) else 0
    before = {
        p.get("port"): p for p in previous.get("ports") or [] if isinstance(p, dict)
    }
    out = []
    for p in ports:
        old = before.get(p["port"]) or {}
        item = dict(p, rx_bps=None, tx_bps=None)
        for way in ("rx", "tx"):
            new, was = p.get(way + "_bytes"), old.get(way + "_bytes")
            if (
                isinstance(new, int)
                and isinstance(was, int)
                and new >= was
                and 0 < seconds <= RATE_WINDOW
            ):
                item[way + "_bps"] = min(10**13, (new - was) * 8 // seconds)
        out.append(item)
    return out


def switch_sample(member, previous, stamp):
    """A switch-shaped poll result for one FortiSwitch."""
    result = {
        "status": "online",
        "model": member["model"],
        "hostname": member["name"],
        "serial": member["serial"],
        "release": member["release"],
        "ports": None,
        "neighbors": member["neighbors"],
        "vlans": member["vlans"],
        "fortiswitch": {k: member[k] for k in ("fortilink", "cpu", "memory")},
    }
    if not member["online"]:
        result.update(
            status="error", reason="Offline: the FortiGate lost its FortiLink"
        )
        return result
    if member["ports"] is None:
        result.update(status="partial", reason="Unavailable: port details")
    else:
        result["ports"] = rates(member["ports"], previous, stamp)
        if member.get("poe"):
            result["poe"] = member["poe"]
    if member["learned"] is not None:
        result["_learned"] = member["learned"]
    return result


def device_name(c, tenant, wanted, key, current=None):
    base = re.sub(r"[^\w.-]+", "-", wanted or "fortinet").strip("-")[:50] or "fortinet"
    for name in (base, f"{base}-{key[-6:]}", f"{base}-{key}"):
        name = name[:64]
        owner = run(
            c, "SELECT id FROM devices WHERE tenant=:t AND name=:n", t=tenant, n=name
        ).scalar()
        if owner is None or owner == current:
            return name
    return None


def _address(c, gate, member, current=None):
    """What to store as the child's address. Stratum never connects to it.

    FortiLink hands out the same private addresses behind every FortiGate, so an address
    in use elsewhere is told apart by the serial number."""
    own = member["address"]
    for address in (own, f"{own or gate['address']}/{member['key']}"):
        if not address:
            continue
        owner = run(
            c,
            "SELECT id FROM devices WHERE collector=:p AND address=:a",
            p=gate["collector"],
            a=address,
        ).scalar()
        if owner is None or owner == current:
            return address
    return None


def _store(c, uid, platform, sample):
    """Record a child's sample exactly as a poll of its own would be."""
    import poll  # poll imports this module; resolve at call time.

    lease = secrets.token_hex(16)
    run(c, "UPDATE devices SET lease=:k WHERE id=:i", k=lease, i=uid)
    poll.record({"id": uid, "lease": lease, "platform": platform}, sample, connection=c)
    run(c, "UPDATE devices SET due=:d WHERE id=:i", d=NEVER, i=uid)


def sync(c, gate_id, found, stamp):
    """Bring a FortiGate's children in line with its latest poll. Return notes."""
    gate = (
        run(
            c,
            "SELECT id,name,tenant,site,collector,address FROM devices WHERE id=:i",
            i=gate_id,
        )
        .mappings()
        .first()
    )
    if not gate or not isinstance(found, dict):
        return []  # Children keep their last state and go stale.
    existing = {
        r.member: r
        for r in run(
            c,
            "SELECT id,member,site,address,platform,latest,offline_at FROM devices WHERE parent=:p",
            p=gate_id,
        )
    }
    switches, wifi = found.get("switches"), found.get("wireless")
    members = [
        {
            "key": s["serial"],
            "name": s["name"],
            "address": s["address"],
            "platform": SWITCH,
            "data": s,
        }
        for s in switches or []
    ]
    if wifi:
        members.append(
            {
                "key": WIFI,
                "name": f"{gate['name']}-wireless",
                "address": None,
                "platform": WIRELESS,
                "data": wifi,
            }
        )
    notes = []
    for m in members:
        row = existing.get(m["key"])
        if row is not None and row.offline_at is not None:
            continue  # Marked offline (offline.py), whatever the FortiGate says.
        previous = {}
        if row is None:
            address = _address(c, gate, m)
            name = device_name(c, gate["tenant"], m["name"], m["key"])
            if not address or not name:
                notes.append(f"{m['name']} name or address already in use")
                continue
            uid = secrets.token_hex(12)
            run(
                c,
                """INSERT INTO devices(id,name,address,site,secret,tenant,platform,collector,
                due,parent,member) VALUES(:i,:n,:a,:s,'-',:t,:pl,:p,:due,:parent,:m)""",
                i=uid,
                n=name,
                a=address,
                s=gate["site"],
                t=gate["tenant"],
                pl=m["platform"],
                p=gate["collector"],
                due=NEVER,
                parent=gate_id,
                m=m["key"],
            )
        else:
            uid = row.id
            try:
                previous = json.loads(row.latest or "{}")
            except ValueError:
                previous = {}
            run(
                c,
                "UPDATE devices SET site=:s,address=:a WHERE id=:i",
                s=gate["site"],
                a=_address(c, gate, m, uid) or row.address,
                i=uid,
            )
        sample = (
            switch_sample(m["data"], previous, stamp)
            if m["platform"] == SWITCH
            else dict(m["data"])
        )
        _store(c, uid, m["platform"], sample)
    kept = {m["key"] for m in members}
    for key, row in existing.items():
        # An unread table says nothing about the devices in it.
        unread = (switches if row.platform == SWITCH else wifi) is None
        if key not in kept and not unread and row.offline_at is None:
            _store(
                c,
                row.id,
                row.platform,
                {"status": "error", "reason": "No longer managed by the FortiGate"},
            )
    return notes
