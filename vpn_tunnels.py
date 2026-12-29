"""VPN tunnels polled from firewalls (Network › VPN tunnels).

drivers.SnmpFirewall reports a firewall's tunnels with each poll (``_vpn``). Some
firewalls list only the tunnels that are up (Cisco ASA and FTD, WatchGuard), so a
tunnel that was seen before and is missing now is shown as down here, with the
time it went down. FortiGate and Palo Alto report down tunnels themselves.

Nothing here contacts a firewall. Rows follow their device (migration 061) and a
tunnel not seen for KEEP_DAYS is forgotten.
"""

from __future__ import annotations

import json

import db
from db import now, run

OBSERVED = frozenset(
    {
        "fortigate",
        "panos",
        "sophos",
        "checkpoint",
        "srx",
        "sonicwall",
        "firewall",
        "meraki-mx",
    }
)
KEEP_DAYS = 14
# FortiGate (FORTINET-FORTIGATE-MIB has no tunnel uptime) and Palo Alto (tunnel
# interfaces) report no uptime: it is counted here from the poll that first saw the
# tunnel up. A tunnel already up at its first poll shows "at least" that long.
BIG = 2**63 - 1  # BIGINT


def _bytes(value):
    return min(value, BIG) if isinstance(value, int) else None


def sync(c, device: dict, tunnels: list, t: int):
    """Record one poll's tunnels for a firewall. Call only after a successful poll."""
    known = {
        r.name: r
        for r in run(
            c,
            "SELECT name,status,since,last_up FROM firewall_tunnels WHERE device=:d",
            d=device["id"],
        )
    }
    seen = set()
    for tunnel in tunnels:
        name = tunnel["name"]
        if name in seen:
            continue
        seen.add(name)
        status = tunnel["status"]
        prior = known.get(name)
        uptime = tunnel.get("uptime_seconds")
        if uptime is None and status == "up":
            began = prior.since if prior and prior.status == "up" else t
            uptime = max(0, t - began)
        values = {
            "d": device["id"],
            "n": name,
            "peer": tunnel.get("peer"),
            "kind": tunnel["kind"],
            "status": status,
            "t": t,
            "up": t if status == "up" else (prior.last_up if prior else None),
            "uptime": uptime,
            "rx": _bytes(tunnel.get("in_bytes")),
            "tx": _bytes(tunnel.get("out_bytes")),
            "sel": tunnel.get("selectors"),
            "selup": tunnel.get("selectors_up"),
            "note": tunnel.get("description"),
        }
        if prior is None:
            run(
                c,
                """INSERT INTO firewall_tunnels(device,name,tenant,site,peer,kind,status,since,
                first_seen,last_seen,last_up,uptime,in_bytes,out_bytes,selectors,selectors_up,description)
                VALUES(:d,:n,:tenant,:site,:peer,:kind,:status,:t,:t,:t,:up,:uptime,:rx,:tx,:sel,:selup,:note)""",
                tenant=device["tenant"],
                site=device["site"],
                **values,
            )
            continue
        run(
            c,
            """UPDATE firewall_tunnels SET peer=:peer,kind=:kind,status=:status,
            since=CASE WHEN status=:status THEN since ELSE :t END,last_seen=:t,last_up=:up,
            uptime=:uptime,in_bytes=:rx,out_bytes=:tx,selectors=:sel,selectors_up=:selup,
            description=:note WHERE device=:d AND name=:n""",
            **values,
        )
    for name, prior in known.items():
        if name in seen:
            continue
        if prior.status == "up":
            # Gone from a table that lists only live tunnels: it went down.
            run(
                c,
                """UPDATE firewall_tunnels SET status='down',since=:t,uptime=NULL,
                selectors_up=0 WHERE device=:d AND name=:n""",
                t=t,
                d=device["id"],
                n=name,
            )
    run(
        c,
        """DELETE FROM firewall_tunnels WHERE device=:d AND status='down'
        AND COALESCE(last_up,first_seen)<:cut""",
        d=device["id"],
        cut=t - KEEP_DAYS * 86400,
    )


def forget(c, device_id: str, name: str):
    run(
        c,
        "DELETE FROM firewall_tunnels WHERE device=:d AND name=:n",
        d=device_id,
        n=name,
    )


def listing(user, site: str = "") -> dict:
    """Every tunnel the user may see, with its firewall's name, vendor and poll state."""
    from fastapi import HTTPException

    if user["scope"] and site and site != user["scope"]:
        raise HTTPException(403, "Site unavailable")
    with db.engine.connect() as c:
        rows = run(
            c,
            """SELECT t.device,t.name,t.site,t.peer,t.kind,t.status,t.since,t.first_seen,
            t.last_seen,t.last_up,t.uptime,t.in_bytes,t.out_bytes,t.selectors,t.selectors_up,
            t.description,d.name AS firewall,d.platform,d.due,d.latest
            FROM firewall_tunnels t JOIN devices d ON d.id=t.device
            WHERE t.tenant=:tenant AND (:scope='' OR t.site=:scope) AND (:site='' OR t.site=:site)
            ORDER BY t.site,d.name,t.name""",
            tenant=user["tenant"],
            scope=user["scope"] or "",
            site=site or "",
        ).mappings()
        tunnels, firewalls = [], {}
        for r in rows:
            item = dict(r)
            latest = item.pop("latest")
            if item["device"] not in firewalls:
                try:
                    sample = json.loads(latest or "{}")
                except ValueError:
                    sample = {}
                firewalls[item["device"]] = {
                    "id": item["device"],
                    "name": item["firewall"],
                    "site": item["site"],
                    "platform": item["platform"],
                    "status": sample.get("status"),
                    "reason": sample.get("reason"),
                    "stamp": sample.get("stamp"),
                }
            item.pop("due")
            # Counted by Stratum since it saw the tunnel come up (or first saw it up),
            # not read from the firewall. Read at listing time so it keeps counting.
            observed = item["status"] == "up" and item["platform"] in OBSERVED
            item["uptime_observed"] = observed
            item["uptime_at_least"] = observed and item["since"] == item["first_seen"]
            if observed:
                item["uptime"] = max(0, now() - item["since"])
            # A firewall that stopped answering leaves its tunnels at their last state.
            item["stale"] = firewalls[item["device"]]["status"] not in (
                "online",
                "partial",
            )
            tunnels.append(item)
    if user.get("monitor_only"):
        # Monitor-only accounts see state, not peer addresses.
        for item in tunnels:
            item["peer"] = None
    return {"tunnels": tunnels, "firewalls": list(firewalls.values())}
