"""UniFi switches and gateways as Stratum devices, kept in step with their console.

A UniFi console is enrolled once, with its API key. Each console poll creates or
updates one child device for every UniFi switch and gateway it reports, so they
appear in Devices, Interfaces, Health, Firmware and the diagram like any switch.
Children carry no credentials and are never polled on their own: the console's
poll writes their samples. A gateway on the console's own address is the console
itself and gets no separate entry.

A device that is removed from UniFi is released from Stratum: see release().
"""

import ipaddress
import json
import logging
import re
import secrets

import issues
import offboard
import talkers
from db import run, vault
from drivers import permitted, uptime_seconds

PLATFORM = "unifi-device"
NEVER = 2**62  # The poller never claims a child. Its console writes its samples.
ROLES = ("gateway", "switch")
# A device is released once this many whole device lists in a row, over at least this
# many seconds, leave it out. DOUBT is the time when something else may explain it.
READS = 3
WAIT = 600
DOUBT = 86400


def speed(mbps):
    if not isinstance(mbps, (int, float)) or mbps <= 0:
        return None
    return f"{mbps / 1000:g}G" if mbps >= 1000 else f"{mbps:g}M"


def ports(rows):
    if rows is None:
        return None
    out = []
    for p in rows:
        poe = p.get("poe")
        out.append(
            {
                "port": p["port"],
                "state": {"up": "connected", "down": "notconnect"}.get(
                    p["state"], "unknown"
                ),
                "speed": speed(p.get("speed_mbps")),
                "vlan": p.get("vlan"),
                "description": p.get("name"),
                "rx_bps": p.get("rx_bps"),
                "tx_bps": p.get("tx_bps"),
                "connector": p.get("connector"),
                "max_speed": speed(p.get("max_mbps")),
                "poe": poe if poe and poe.get("enabled") else None,
                **({"uplink": True} if p.get("uplink") else {}),
            }
        )
    return out


def uplink_speed(member, upstream):
    """How fast the uplink runs. The Network API alone does not name its port, so it
    is only known when one speed fits a port in use on both ends."""
    if member.get("uplink_mbps"):
        return speed(member["uplink_mbps"])

    def running(device):
        return {
            p.get("speed_mbps")
            for p in (device or {}).get("ports") or []
            if p.get("state") == "up" and p.get("speed_mbps")
        }

    here, there = running(member), running(upstream)
    fits = here & there if there else here
    return speed(fits.pop()) if len(fits) == 1 else None


def itself(address, unifi):
    """The gateway that is the console (UDM, UCG, UX), or None. It has no device of its
    own, so its ports and power are measured under the console."""
    return next(
        (
            d
            for d in (unifi or {}).get("devices") or []
            if d.get("role") == "gateway" and d.get("address") == address
        ),
        None,
    )


def measured(address, result):
    """What history and capacity read of a console's poll: its own gateway's ports and
    power with it. Nothing of this is stored with the console's sample."""
    own = itself(address, result.get("unifi"))
    if not own or own.get("state") != "online":
        return result
    return dict(
        result,
        ports=ports(own.get("ports")),
        neighbors=own.get("neighbors"),
        poe=own.get("poe"),
        unifi_member={
            "rx_bps": own.get("rx_bps"),
            "tx_bps": own.get("tx_bps"),
            "uplink_speed": uplink_speed(own, None),
        },
    )


def sample(member, names, addresses, upstream=None):
    """A switch-shaped sample for one UniFi switch or gateway."""
    state = member["state"]
    status, reason = {
        "online": ("online", None),
        "updating": ("partial", "Updating firmware"),
        "offline": ("error", "Offline in UniFi"),
    }.get(state, ("partial", "State unknown in UniFi"))
    if status == "online" and member.get("ports") is None:
        status, reason = "partial", "Unavailable: port details"
    result = {
        "status": status,
        "model": member.get("model"),
        "hostname": member.get("name"),
        "serial": member.get("serial"),
        "release": member.get("firmware"),
        "uptime_seconds": uptime_seconds(member.get("uptime"))
        if status != "error"
        else None,
        "ports": ports(member.get("ports")) if status != "error" else None,
        "neighbors": None,
        **({"poe": member["poe"]} if member.get("poe") and status != "error" else {}),
        "unifi_member": {
            k: member.get(k)
            for k in (
                "role",
                "updatable",
                "uptime",
                "cpu_pct",
                "memory_pct",
                "rx_bps",
                "tx_bps",
                "clients",
                "site",
            )
        }
        | {"uplink_speed": uplink_speed(member, upstream)},
    }
    uplink = member.get("uplink")
    if member.get("neighbors") and status != "error":
        # LLDP from the controller's own device report: both ports, other vendors too.
        result["neighbors"] = member["neighbors"]
    elif uplink and uplink in names:
        # The Integration API names the upstream device but not the ports on either end.
        result["neighbors"] = [
            {
                "port": "Uplink",
                "remote_name": names[uplink],
                "remote_address": addresses.get(uplink),
                "remote_port": None,
                "protocol": None,
                "platform": "UniFi",
                "capabilities": ["bridge"],
            }
        ]
    if reason:
        result["reason"] = reason
    return result


def usable(c, console, address):
    """A child address must pass the same range checks as an enrolled device."""
    try:
        ipaddress.IPv4Address(address)
    except (ValueError, TypeError):
        return False
    if "/" in console["address"]:
        # A hosted controller's site: the address is on the customer's network and
        # is only shown, never contacted (see unifi_hosted.py).
        return True
    if not permitted(address):
        return False
    org = run(
        c, "SELECT networks FROM organizations WHERE id=:t", t=console["tenant"]
    ).scalar()
    site = run(
        c,
        "SELECT networks FROM sites WHERE tenant=:t AND name=:s",
        t=console["tenant"],
        s=console["site"],
    ).scalar()
    return (not org or permitted(address, org)) and (
        not site or permitted(address, site)
    )


def hosted_address(c, console, member, current=None):
    """What to store as the address of a hosted controller's switch or gateway.

    Stratum never connects to it. Customers use the same private addresses, so one
    that is taken, and a device that reports none, is told apart by its UniFi id.
    """
    own = member.get("address")
    try:
        own = str(ipaddress.IPv4Address(own))
    except (ValueError, TypeError):
        own = None
    for address in (own, f"{own or 'none'}/{member['id'][:40]}"):
        if not address:
            continue
        taken = run(
            c,
            "SELECT id FROM devices WHERE collector=:p AND address=:a",
            p=console["collector"],
            a=address,
        ).scalar()
        if taken is None or taken == current:
            return address
    return None


def device_name(c, tenant, wanted, member, current=None):
    base = re.sub(r"[^\w.-]+", "-", wanted or "unifi").strip("-")[:56] or "unifi"
    for name in (base, f"{base}-{member[:6]}"):
        owner = run(
            c, "SELECT id FROM devices WHERE tenant=:t AND name=:n", t=tenant, n=name
        ).scalar()
        if owner is None or owner == current:
            return name
    return None


def watch(c, uid, latest, payload, stamp):
    """Port flaps and outages of a UniFi switch, from two console polls."""
    try:
        with c.begin_nested():
            issues.observe(c, uid, json.loads(latest or "{}"), payload, stamp)
    except Exception:  # noqa: BLE001 - never lose the console poll
        logging.getLogger(__name__).warning("UniFi issue tracking skipped")


def traffic(c, uid, tenant, latest, payload, stamp, entries):
    """Traffic of the clients on a UniFi switch's edge ports, as for any switch."""
    if not entries or not any(
        p.get("rx_bps") is not None for p in payload.get("ports") or []
    ):
        return
    try:
        with c.begin_nested():
            before = json.loads(latest or "{}").get("stamp")
            limit = 3 * talkers.interval()
            seconds = (
                min(stamp - before, limit)
                if isinstance(before, int) and 0 < stamp - before
                else talkers.interval()
            )
            talkers.store(
                c,
                uid,
                tenant,
                stamp,
                seconds,
                talkers.wired(payload["ports"], payload.get("neighbors"), entries),
            )
    except Exception:
        logging.getLogger(__name__).warning(
            "UniFi client traffic skipped", exc_info=True
        )


def rekey(c, existing, devices):
    """Follow devices whose UniFi id changed. ``existing`` is updated in place.

    The Network API and the classic reads give one device different ids, and a poll
    may use either. The serial number (the MAC address) is the same in both. A sample
    from before Stratum stored it is matched by address and name.
    """
    listed = {m["id"] for m in devices}
    serials, places = {}, {}
    for key, row in existing.items():
        if key in listed:
            continue
        latest = json.loads(row.latest or "{}")
        if latest.get("serial"):
            serials[latest["serial"]] = key
        elif latest.get("hostname"):
            places[(row.address.split("/")[0], latest["hostname"])] = key
    for m in devices:
        if m["id"] in existing:
            continue
        old = serials.pop(m.get("serial"), None) or places.pop(
            (m.get("address"), m.get("name")), None
        )
        if old:
            row = existing[m["id"]] = existing.pop(old)
            run(c, "UPDATE devices SET member=:m WHERE id=:i", m=m["id"], i=row.id)


def doubtful(console, unifi, devices, key, before):
    """Whether something other than a removal may explain a missing device."""
    if not devices:
        return True  # An empty console may be starting, or was reset.
    if "/" not in console["address"]:
        # A hosted site is fixed by its address. Any other key may lose a UniFi site.
        site = (before.get("unifi_member") or {}).get("site")
        if site and site not in {unifi.get("site"), *(unifi.get("sites") or [])}:
            return True
    # The other kind of id, and no serial number to recognise the device by.
    return not before.get("serial") and not any(
        ("-" in m["id"]) == ("-" in key) for m in devices
    )


def release(c, console, unifi, devices, key, row, stamp):
    """Handle one device that the console no longer lists.

    Removing it in UniFi releases it here: it is offboarded with its history kept as
    an archive, and is added again when the console lists it again. Only whole lists
    count (``unifi.listed``), so a failed, refused or cut-off read never releases.
    A device that is offline is still listed.
    """
    before = json.loads(row.latest or "{}")
    kept = {
        k: before[k]
        for k in ("model", "hostname", "serial", "release", "unifi_member")
        if before.get(k) is not None
    }
    marked = row.offline_at is not None  # offline.py: ignored, but still released
    if unifi.get("listed") is not True:
        if marked:
            return
        payload = {
            **kept,
            "status": "error",
            "reason": "No longer reported by the UniFi console",
            "stamp": stamp,
        }
        watch(c, row.id, row.latest, payload, stamp)
    else:
        gone = before.get("gone") or {"since": stamp, "reads": 0}
        gone = {"since": gone["since"], "reads": gone["reads"] + 1}
        wait = DOUBT if doubtful(console, unifi, devices, key, before) else WAIT
        if gone["reads"] >= READS and stamp - gone["since"] >= wait:
            try:
                with c.begin_nested():
                    if offboard.release(
                        c, console["tenant"], row.id, f"UniFi console {console['name']}"
                    ):
                        return
            except Exception:
                logging.getLogger(__name__).warning(
                    "UniFi device release skipped", exc_info=True
                )
        payload = {
            **kept,
            "status": "partial",
            "reason": "Removed from UniFi. Stratum releases it soon",
            "stamp": stamp,
            "gone": gone,
        }
        if marked:
            # Its state and last readings stay. Only the count is kept with them.
            payload = {**before, "gone": gone}
    run(
        c,
        "UPDATE devices SET latest=:l WHERE id=:i",
        l=json.dumps(payload),
        i=row.id,
    )


def sync(c, console_id, result, stamp, wired=None, due=None):
    """Bring the console's children in line with its latest poll. Return notes."""
    console = (
        run(
            c,
            "SELECT id,name,tenant,site,collector,address FROM devices WHERE id=:i",
            i=console_id,
        )
        .mappings()
        .first()
    )
    if not console:
        return []
    existing = {
        r.member: r
        for r in run(
            c,
            "SELECT id,member,name,address,site,latest,offline_at FROM devices WHERE parent=:p",
            p=console_id,
        )
    }
    unifi = result.get("unifi") if result.get("status") != "error" else None
    if not isinstance(unifi, dict):
        # The console could not be read. Children keep their last state but go stale.
        return []
    devices = [m for m in unifi.get("devices") or [] if isinstance(m.get("id"), str)]
    rekey(c, existing, devices)
    # A device that is already here stays, whatever role UniFi gives it now.
    members = [m for m in devices if m.get("role") in ROLES or m["id"] in existing]
    by_id = {m["id"]: m for m in devices}
    names = {m["id"]: m.get("name") for m in unifi.get("devices") or []}
    addresses = {m["id"]: m.get("address") for m in unifi.get("devices") or []}
    sites = {
        r[0]
        for r in run(c, "SELECT name FROM sites WHERE tenant=:t", t=console["tenant"])
    }
    notes = []
    seen = set()
    for m in members:
        key = m["id"]
        seen.add(key)
        address = m.get("address")
        if address == console["address"]:
            # The gateway is the console itself (UDM, UCG, UX). Point links at the console.
            continue
        site = m.get("site") if m.get("site") in sites else console["site"]
        row = existing.get(key)
        if row is not None and row.offline_at is not None:
            # Marked offline (offline.py), whatever the console says. It is listed, so an
            # earlier count of lists without it (release) starts over.
            marked = json.loads(row.latest or "{}")
            if marked.pop("gone", None):
                run(
                    c,
                    "UPDATE devices SET latest=:l WHERE id=:i AND offline_at IS NOT NULL",
                    l=json.dumps(marked),
                    i=row.id,
                )
            continue
        payload = sample(m, names, addresses, by_id.get(m.get("uplink")))
        payload["stamp"] = stamp
        # The MAC table of this switch, in the shape every switch stores it. The
        # Network API names the switch; port and VLAN come from the controller's
        # client and device reports when it allows them.
        entries = None
        if wired is not None:
            entries = [
                {
                    "port": w.get("port"),
                    "mac": w["mac"],
                    "vlan": w.get("vlan"),
                    "ip": w["ip"],
                    "name": w["name"],
                }
                for w in wired.get(key, [])
            ]
            payload["learned_count"] = len(entries)
            on_port: dict = {}
            for w in entries:
                if w["port"]:
                    on_port[w["port"]] = on_port.get(w["port"], 0) + 1
            if on_port and payload.get("ports"):
                payload["ports"] = [
                    dict(p, mac_count=on_port.get(p["port"], 0))
                    for p in payload["ports"]
                ]
        hosted = "/" in console["address"]
        if hosted:
            # Shown, never contacted: any address will do, and two customers may share it.
            address = hosted_address(c, console, m, row.id if row else None)
        if row is None:
            if hosted and address:
                pass
            elif not address or not usable(c, console, address):
                notes.append(f"{m.get('name') or 'device'} has no permitted address")
                continue
            elif run(
                c,
                "SELECT 1 FROM devices WHERE collector=:p AND address=:a",
                p=console["collector"],
                a=address,
            ).first():
                notes.append(f"{m.get('name') or 'device'} address already registered")
                continue
            name = device_name(c, console["tenant"], m.get("name"), key)
            if not name:
                notes.append(f"{m.get('name') or 'device'} name already in use")
                continue
            uid = secrets.token_hex(12)
            run(
                c,
                """INSERT INTO devices(id,name,address,site,secret,tenant,platform,collector,
                due,parent,member,latest) VALUES(:i,:n,:a,:s,'-',:t,:pl,:p,:due,:parent,:m,:l)""",
                i=uid,
                n=name,
                a=address,
                s=site,
                t=console["tenant"],
                pl=PLATFORM,
                p=console["collector"],
                due=NEVER,
                parent=console_id,
                m=key,
                l=json.dumps(payload),
            )
            # A switch that is already offline when it is added is an issue from the start.
            watch(c, uid, None, payload, stamp)
        else:
            uid = row.id
            watch(c, uid, row.latest, payload, stamp)
            traffic(c, uid, console["tenant"], row.latest, payload, stamp, entries)
            moved = bool(hosted and address and address != row.address) or (
                not hosted
                and address
                and address != row.address
                and usable(c, console, address)
                and not run(
                    c,
                    "SELECT 1 FROM devices WHERE collector=:p AND address=:a",
                    p=console["collector"],
                    a=address,
                ).first()
            )
            run(
                c,
                "UPDATE devices SET latest=:l,site=:s,address=:a WHERE id=:i AND offline_at IS NULL",
                l=json.dumps(payload),
                s=site,
                a=address if moved else row.address,
                i=uid,
            )
        run(c, "DELETE FROM wired_reports WHERE device=:d", d=uid)
        if entries is not None:
            run(
                c,
                "INSERT INTO wired_reports(device,stamp,expires,encrypted) VALUES(:d,:t,:e,:x)",
                d=uid,
                t=stamp,
                e=(due or stamp) + 60,
                x=vault().encrypt(json.dumps(entries).encode()).decode(),
            )
        import poll  # poll imports this module; resolve at call time.

        poll.store_sample(c, uid, stamp, json.dumps(payload), payload.get("status"))
    for key, row in existing.items():
        if key not in seen:
            release(c, console, unifi, devices, key, row, stamp)
    return notes
