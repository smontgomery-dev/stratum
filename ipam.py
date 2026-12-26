"""IP address management: subnets, DHCP scope usage and address conflicts.

Three sources feed Network › IP addresses, all of them things Stratum already reads:

- The DHCP/DNS agent (``dhcp_role.py``) reports every scope of a Windows DHCP server:
  range, exclusions, reservations, how many addresses are free, and the addresses the
  server marked as bad. ``take_scopes`` stores them, with one usage figure per hour.
- Switches, wireless controllers and firewalls report which MAC address uses which IP
  address. ``work`` (the poll worker, every five minutes) keeps the newest answer per
  address in ``ip_sightings``.
- Routing tables hold the connected routes, so ``work`` finds the subnets and gateways.

``work`` then compares them and keeps address conflicts in ``ip_conflicts``:

``declined``    The DHCP server marked the address as bad: something else answered.
``duplicate``   Two MAC addresses use the address at once, or it keeps moving between two.
``mismatch``    The address is leased to one client and another one uses it.
``reported``    A device logged a duplicate address.
``static``      An address inside a DHCP range is in use without a lease. Not a conflict
                yet, but the server can hand it out at any time.

Only IPv4. Nothing here writes to a device or a DHCP server.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import re
import secrets
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from typing import Literal

from cryptography.fernet import InvalidToken
from fastapi import HTTPException
from pydantic import BaseModel, Field, ValidationError, field_validator

import db
import history
from client_identity import agent_state, host_text, ip_text, mac_text
from db import now, run, vault

LOG = logging.getLogger(__name__)

EVERY = 300  # seconds between two rounds of work()
HOUR = 3600
DAY = 86400
RECENT = DAY  # an address seen this recently counts as in use
SETTLE = 600  # a finding must last this long before it is shown
QUIET = {  # how long after the last sign of it a conflict is over
    "declined": DAY,
    "reported": DAY,
    "duplicate": 1800,
    "mismatch": 1800,
    "static": 1800,
}
AT_ONCE = ("declined", "reported")  # shown without waiting: somebody already checked
FULL = 90  # percent of a scope in use that raises the alarm
ROOM = 85  # and the percent it must fall under to end it
RENEWED = 3600 + 900  # the agent reports a renewed lease at the latest after this
SIGHTING_DAYS = 30
SUBNET_DAYS = 30  # a subnet Stratum found itself and has not seen since is dropped
USAGE_DAYS = 1830  # the longest chart; Settings › History says how long it is kept
ADDRESSES = 5000  # rows of one subnet sent to the browser

KINDS = {
    "declined": "Marked bad by the DHCP server",
    "duplicate": "Used by two devices",
    "mismatch": "Leased to another client",
    "reported": "Duplicate reported by a device",
    "static": "Static address in a DHCP range",
}
ALERTED = ("declined", "duplicate", "mismatch", "reported")

_VLAN = re.compile(r"(?i)^(?:vlan|vl|irb|bvi)[\s.]?(\d{1,4})$")
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")


# ------------------------------------------------------------------ numbers


def number(ip) -> int:
    return int(ipaddress.IPv4Address(ip))


def dotted(value: int) -> str:
    return str(ipaddress.IPv4Address(value))


def hosts(net: ipaddress.IPv4Network) -> tuple[int, int]:
    """First and last address a host can have."""
    first, last = int(net.network_address), int(net.broadcast_address)
    return (first, last) if net.prefixlen >= 31 else (first + 1, last - 1)


def worth_listing(net) -> bool:
    """Leave out links between routers, loopbacks and link-local addresses."""
    return (
        8 <= net.prefixlen <= 29
        and not net.is_loopback
        and not net.is_link_local
        and not net.is_multicast
    )


def percent(used, size):
    return round(100 * used / size, 1) if size else None


# ------------------------------------------------------------------ scopes (agent)


class Reservation(BaseModel):
    ip: str = Field(max_length=45)
    mac: str | None = Field(default=None, max_length=64)
    name: str | None = Field(default=None, max_length=255)


class ScopeReport(BaseModel):
    scope: ipaddress.IPv4Address
    mask: ipaddress.IPv4Address
    first: ipaddress.IPv4Address
    last: ipaddress.IPv4Address
    name: str | None = Field(default=None, max_length=255)
    active: bool = True
    superscope: str | None = Field(default=None, max_length=255)
    partner: str | None = Field(default=None, max_length=255)
    lease: int | None = Field(default=None, ge=0, le=2**31)
    gateway: ipaddress.IPv4Address | None = None
    measured: bool = True
    free: int = Field(default=0, ge=0, le=2**32)
    used: int = Field(default=0, ge=0, le=2**32)
    reserved: int = Field(default=0, ge=0, le=2**32)
    pending: int = Field(default=0, ge=0, le=2**32)
    excluded: list[tuple[ipaddress.IPv4Address, ipaddress.IPv4Address]] = Field(
        default_factory=list, max_length=500
    )
    reservations: list[Reservation] = Field(default_factory=list, max_length=2000)
    declined: list[ipaddress.IPv4Address] = Field(default_factory=list, max_length=2000)
    others: list[ipaddress.IPv4Address] = Field(default_factory=list, max_length=2000)


def _words(value, limit=120):
    text = "".join(ch for ch in str(value or "") if ch.isprintable()).strip()
    return text[:limit] or None


def take_scopes(c, server, details, listed, complete, t):
    """Store what an agent said about its scopes. ``complete`` means ``listed`` names
    every scope of the server, so the others are gone."""
    kept = set(listed)
    for raw in details:
        try:
            s = ScopeReport.model_validate(raw)
            net = ipaddress.IPv4Network(f"{s.scope}/{s.mask}")
        except (ValidationError, ValueError):
            continue
        if s.first > s.last or s.first not in net or s.last not in net:
            continue
        scope = str(s.scope)
        kept.add(scope)
        row = {
            "server": server["id"],
            "scope": scope,
            "tenant": server["tenant"],
            "prefix": str(net),
            "name": _words(s.name),
            "first_ip": str(s.first),
            "last_ip": str(s.last),
            "active": int(s.active),
            "lease_seconds": s.lease,
            "gateway": str(s.gateway) if s.gateway else None,
            "superscope": _words(s.superscope),
            "partner": _words(s.partner),
            "free": s.free,
            "used": s.used,
            "reserved": s.reserved,
            "pending": s.pending,
            "details": json.dumps(
                {
                    "measured": s.measured,
                    "excluded": [[str(a), str(b)] for a, b in s.excluded],
                    "reservations": [
                        {
                            "ip": ip,
                            "mac": mac_text(r.mac),
                            "name": _words(r.name),
                        }
                        for r in s.reservations
                        if (ip := ip_text(r.ip))
                    ],
                    "declined": [str(x) for x in s.declined],
                    "others": [str(x) for x in s.others],
                }
            ),
            "updated": t,
        }
        sets = ",".join(
            f"{k}=excluded.{k}" for k in row if k not in ("server", "scope")
        )
        run(
            c,
            f"""INSERT INTO dhcp_scopes({",".join(row)}) VALUES({",".join(":" + k for k in row)})
            ON CONFLICT(server,scope) DO UPDATE SET {sets}""",
            **row,
        )
        if s.measured:
            run(
                c,
                """INSERT INTO dhcp_usage(server,scope,bucket,tenant,used,size)
                VALUES(:v,:s,:b,:t,:u,:n) ON CONFLICT(server,scope,bucket) DO UPDATE SET
                used=CASE WHEN excluded.used>dhcp_usage.used THEN excluded.used ELSE dhcp_usage.used END,
                size=excluded.size""",
                v=server["id"],
                s=scope,
                b=t - t % HOUR,
                t=server["tenant"],
                u=s.used,
                n=s.used + s.free,
            )
    if complete:
        for r in run(
            c, "SELECT scope FROM dhcp_scopes WHERE server=:v", v=server["id"]
        ).all():
            if r.scope not in kept:
                for table in ("dhcp_usage", "dhcp_scopes"):
                    run(
                        c,
                        f"DELETE FROM {table} WHERE server=:v AND scope=:s",
                        v=server["id"],
                        s=r.scope,
                    )


def _scopes(c, tenant="", site="", scope=""):
    """Stored scopes with their details, as numbers where they are compared."""
    out = []
    for r in run(
        c,
        """SELECT s.*,d.site,d.name AS server_name,d.last_seen AS server_seen FROM dhcp_scopes s
        JOIN dhcp_servers d ON d.id=s.server WHERE (:t='' OR s.tenant=:t)
        AND (:s='' OR d.site=:s) AND (:scope='' OR d.site=:scope) ORDER BY d.site,d.name""",
        t=tenant,
        s=site,
        scope=scope,
    ).mappings():
        s = dict(r)
        s.update(json.loads(s.pop("details")))
        s["net"] = ipaddress.IPv4Network(s["prefix"])
        s["range"] = (number(s["first_ip"]), number(s["last_ip"]))
        s["closed"] = [(number(a), number(b)) for a, b in s["excluded"]]
        s["current"] = bool(s["server_seen"] and s["server_seen"] > now() - 900)
        out.append(s)
    return out


def _handed_out(s, n: int) -> bool:
    """Whether the DHCP server gives out this address on its own."""
    return s["range"][0] <= n <= s["range"][1] and not any(
        a <= n <= b for a, b in s["closed"]
    )


# ------------------------------------------------------------------ what uses an address


def _live_lease(r, t) -> bool:
    """A lease that is running. The agent sends renewals once an hour, so one that
    ended since then still counts."""
    return (r["state"] or "").lower().startswith("active") and (
        not r["expires"] or r["expires"] > t - RENEWED
    )


def _leases(c, t, tenant="", site="", scope="", *, current=False):
    """Running leases, newest last, so a lease that replaced another one wins.
    ``current`` leaves out what a server said that no longer reports."""
    return [
        dict(r)
        for r in run(
            c,
            """SELECT tenant,site,mac,ip,hostname,state,expires,last_seen,source FROM client_identities
            WHERE ip IS NOT NULL AND source<>'packet' AND (:t='' OR tenant=:t)
            AND (:s='' OR site=:s) AND (:scope='' OR site=:scope)
            AND (:cut=0 OR source IN (SELECT id FROM dhcp_servers WHERE last_seen>=:cut))
            ORDER BY last_seen""",
            t=tenant,
            s=site,
            scope=scope,
            cut=t - 900 if current else 0,
        ).mappings()
        if _live_lease(r, t)
    ]


def _seen(c, t, table=None):
    """(tenant, site, IP) -> {MAC: (name, source)} from every current report, and the
    sites that have one. ``table`` also gets every row with its place, router
    redundancy addresses included (lan_threats.Table)."""
    from suspicious import VIRTUAL_MAC  # suspicious imports alerts, which imports this

    found: dict[tuple, dict] = defaultdict(dict)
    reporting = set()
    cipher = vault()

    def read(encrypted):
        try:
            report = json.loads(cipher.decrypt(encrypted.encode()))
        except (InvalidToken, ValueError):
            return None
        return {"entries": report} if isinstance(report, list) else report

    def take(row, items, source, name):
        for item in items or ():
            if not isinstance(item, dict):
                continue
            mac = mac_text(item.get("mac"))
            if not mac:
                continue
            if table is not None:
                table.place(row, item, mac)
                if source == "wireless":
                    table.wireless.add((row.tenant, row.site, mac))
            for ip in map(ip_text, item.get("ips") or [item.get("ip")]):
                if not ip:
                    continue
                if table is not None:
                    table.add(row, ip, mac, source)
                if not VIRTUAL_MAC.match(mac):
                    found[row.tenant, row.site, ip].setdefault(
                        mac, (host_text(item.get(name)), source)
                    )

    # One row at a time: a large fleet's reports together would fill the memory.
    for r in run(
        c,
        """SELECT d.tenant,d.site,d.id AS device,w.encrypted FROM wired_reports w JOIN devices d ON d.id=w.device
        WHERE w.expires>=:t AND (d.due=0 OR d.due+60>=:t)""",
        t=t,
    ):
        report = read(r.encrypted)
        if report is not None:
            reporting.add((r.tenant, r.site))
            take(r, report.get("entries"), "wired", "name")
    for r in run(
        c,
        """SELECT d.tenant,d.site,d.id AS device,a.encrypted FROM ap_reports a JOIN devices d ON d.id=a.device
        WHERE (d.due>0 AND d.due+60>=:t) OR (d.due=0 AND a.stamp>=:t-600)""",
        t=t,
    ):
        report = read(r.encrypted)
        if report is not None:
            reporting.add((r.tenant, r.site))
            take(r, report.get("clients"), "wireless", "hostname")
    for r in run(
        c,
        """SELECT tenant,site,mac,ip,hostname,NULL AS device FROM firewall_leases
        WHERE state<>'release' AND last_seen>=:cut ORDER BY last_seen DESC""",
        cut=t - HOUR,
    ):
        # Only the newest lease, and only where no switch or controller says better.
        if (r.tenant, r.site, r.ip) in found:
            continue
        take(r, [dict(r._mapping)], "firewall", "hostname")
    return found, reporting


# ------------------------------------------------------------------ the worker


def work(t=None):
    """One round: addresses in use, subnets, conflicts. Every organization."""
    import dbfailover

    if dbfailover.mode() != "primary":
        return
    import lan_box
    import lan_switches
    import lan_threats  # it reads the leases and sightings kept here

    t = t or now()
    table = lan_threats.Table()
    with db.engine.connect() as c:
        found, reporting = _seen(c, t, table)
        sites = {(r.tenant, r.name) for r in run(c, "SELECT tenant,name FROM sites")}
        subnets = _discover(c, t)
    found = {k: v for k, v in found.items() if k[:2] in sites}
    with db.engine.begin() as c:
        _remember(c, found, t)
        _keep_subnets(c, {k: v for k, v in subnets.items() if k[:2] in sites}, t)
    with db.engine.begin() as c:
        conflicts = {k: v for k, v in _compare(c, found, t).items() if k[:2] in sites}
        _keep_conflicts(c, conflicts, reporting, t)
        run(
            c,
            "DELETE FROM ip_sightings WHERE last_seen<:cut",
            cut=t - SIGHTING_DAYS * DAY,
        )
        run(
            c,
            "DELETE FROM dhcp_usage WHERE bucket<:cut",
            cut=t - history.seconds("scopes"),
        )
    # Security › DHCP and ARP reads the same tables. Its problems stay its own.
    try:
        with db.engine.begin() as c:
            reporting |= lan_box.feed(c, table, t)
            lan_threats.compare(c, table, sites, reporting, t)
    except Exception:
        LOG.exception("Checking for ARP spoofing failed.")
    try:
        with db.engine.begin() as c:
            lan_switches.look(c, table, sites, t)
    except Exception:
        LOG.exception("Checking for unknown switches failed.")


async def worker():
    while True:
        try:
            await asyncio.to_thread(work)
        except Exception:
            LOG.exception("Checking IP addresses failed.")
        await asyncio.sleep(EVERY)


def _remember(c, found, t):
    """Keep the MAC address of every IP address, and notice one that goes back and
    forth between two: a switch shows only one of two devices with the same address."""
    from sqlalchemy import text

    held = {
        (r["tenant"], r["site"], r["ip"]): dict(r)
        for r in run(c, "SELECT * FROM ip_sightings").mappings()
    }
    new, changed = [], []
    for key, macs in found.items():
        row = held.get(key)
        # Stay with the known MAC while it is one of those seen.
        mac = row["mac"] if row and row["mac"] in macs else min(macs)
        name, source = macs[mac]
        if not row:
            new.append(
                dict(
                    zip(("tenant", "site", "ip"), key, strict=True),
                    mac=mac,
                    name=name,
                    source=source,
                    t=t,
                )
            )
            continue
        flips, flip_at = row["flips"], row["flip_at"]
        other, other_seen, since = row["other"], row["other_seen"], row["since"]
        if mac != row["mac"]:
            back = mac == other and (other_seen or 0) > t - HOUR
            flips = flips + 1 if back else 0
            flip_at = t if back else None
            other, other_seen, since = row["mac"], row["last_seen"], t
        elif row["last_seen"] > t - 900 and (not name or name == row["name"]):
            continue  # nothing new: spare the database a write
        changed.append(
            dict(
                zip(("tenant", "site", "ip"), key, strict=True),
                mac=mac,
                name=name or (row["name"] if mac == row["mac"] else None),
                source=source,
                since=since,
                t=t,
                other=other,
                other_seen=other_seen,
                flips=flips,
                flip_at=flip_at,
            )
        )
    if new:
        c.execute(
            text(
                """INSERT INTO ip_sightings(tenant,site,ip,mac,name,source,since,last_seen)
                VALUES(:tenant,:site,:ip,:mac,:name,:source,:t,:t)"""
            ),
            new,
        )
    if changed:
        c.execute(
            text(
                """UPDATE ip_sightings SET mac=:mac,name=:name,source=:source,since=:since,
                last_seen=:t,other=:other,other_seen=:other_seen,flips=:flips,flip_at=:flip_at
                WHERE tenant=:tenant AND site=:site AND ip=:ip"""
            ),
            changed,
        )


def _discover(c, t):
    """(tenant, site, prefix) -> what is known about it, from routes and DHCP scopes."""
    out: dict[tuple, dict] = {}
    for r in run(
        c,
        """SELECT d.tenant,d.site,d.name,v.current_view FROM routing_views v
        JOIN devices d ON d.id=v.device WHERE v.stamp>=:cut ORDER BY d.name,d.id""",
        cut=t - DAY,
    ):
        try:
            rows = json.loads(r.current_view).get("IPv4") or []
        except (ValueError, AttributeError):
            continue
        # The interface's own address is a /32 "local" route next to the subnet.
        own = defaultdict(list)
        for x in rows:
            if str(x.get("prefix")).endswith("/32") and x.get("interface"):
                own[x["interface"]].append(x["prefix"][:-3])
        for x in rows:
            if x.get("protocol") != "Connected":
                continue
            try:
                net = ipaddress.IPv4Network(x["prefix"])
            except (ValueError, KeyError, TypeError):
                continue
            if not worth_listing(net):
                continue
            item = out.setdefault((r.tenant, r.site, str(net)), {"routers": []})
            port = str(x.get("interface") or "")
            match = _VLAN.match(port)
            if match and 1 <= int(match[1]) <= 4094:
                item.setdefault("vlan", int(match[1]))
            address = next(
                (a for a in own.get(port, ()) if ipaddress.IPv4Address(a) in net), None
            )
            if address:
                item.setdefault("gateway", address)
            label = f"{r.name} {port}".strip()
            if label not in item["routers"] and len(item["routers"]) < 8:
                item["routers"].append(label)
    for s in _scopes(c):
        if not 8 <= s["net"].prefixlen <= 30:
            continue
        item = out.setdefault((s["tenant"], s["site"], s["prefix"]), {"routers": []})
        item["dhcp"] = True
        # What clients are told is the gateway, also where several routers share it.
        if s["gateway"]:
            item["gateway"] = s["gateway"]
        if s["name"]:
            item.setdefault("name", s["name"])
    return out


def _keep_subnets(c, found, t):
    held = {
        (r["tenant"], r["site"], r["prefix"]): r
        for r in run(
            c, "SELECT id,tenant,site,prefix,found,seen FROM ipam_subnets"
        ).mappings()
    }
    for key, item in found.items():
        body = json.dumps(item, sort_keys=True)
        row = held.get(key)
        if not row:
            run(
                c,
                """INSERT INTO ipam_subnets(id,tenant,site,prefix,source,found,seen,created)
                VALUES(:i,:tenant,:site,:prefix,'found',:f,:t,:t)
                ON CONFLICT(tenant,site,prefix) DO NOTHING""",
                i=secrets.token_hex(12),
                f=body,
                t=t,
                **dict(zip(("tenant", "site", "prefix"), key, strict=True)),
            )
        elif row["found"] != body or (row["seen"] or 0) < t - HOUR:
            run(
                c,
                "UPDATE ipam_subnets SET found=:f,seen=:t WHERE id=:i",
                f=body,
                t=t,
                i=row["id"],
            )
    run(
        c,
        "DELETE FROM ipam_subnets WHERE source='found' AND edited=0 AND seen<:cut",
        cut=t - SUBNET_DAYS * DAY,
    )


def _compare(c, found, t):
    """(tenant, site, IP, kind) -> {"macs", "detail", "seen"} of every conflict there is now."""
    out: dict[tuple, dict] = {}
    leases = _leases(c, t, current=True)
    by_ip = {(x["tenant"], x["site"], x["ip"]): x for x in leases}
    leased_to: dict[tuple, set] = defaultdict(set)  # client -> its leased addresses
    for x in leases:
        leased_to[x["tenant"], x["site"], x["mac"]].add(x["ip"])
    uses: dict[tuple, set] = defaultdict(set)  # client -> addresses it is seen with
    for (tenant, site, ip), macs in found.items():
        for mac in macs:
            uses[tenant, site, mac].add(ip)

    def moved(tenant, site, mac, ip):
        """The client has gone to another address; an old ARP entry remains."""
        key = (tenant, site, mac)
        return bool((uses[key] | leased_to[key]) - {ip})

    for (tenant, site, ip), macs in found.items():
        here = [m for m in macs if not moved(tenant, site, m, ip)]
        lease = by_ip.get((tenant, site, ip))
        if len(here) > 1:
            out[tenant, site, ip, "duplicate"] = {
                "macs": sorted(here)[:6],
                "detail": {"how": "together"},
                "seen": t,
            }
        elif lease and len(here) == 1 and here[0] != lease["mac"] and len(macs) == 1:
            out[tenant, site, ip, "mismatch"] = {
                "macs": [here[0], lease["mac"]],
                "detail": {
                    "leased_to": lease["hostname"],
                    "used_by": macs[here[0]][0],
                },
                "seen": t,
            }
    for r in run(
        c,
        "SELECT tenant,site,ip,mac,other,flips,flip_at FROM ip_sightings WHERE flips>=2 AND flip_at>=:cut",
        cut=t - HOUR,
    ):
        out.setdefault(
            (r.tenant, r.site, r.ip, "duplicate"),
            {
                "macs": [r.mac, r.other],
                "detail": {"how": "alternating", "times": r.flips},
                "seen": r.flip_at,
            },
        )

    managed: dict[tuple, dict] = defaultdict(dict)
    for r in run(
        c,
        "SELECT tenant,site,name,address FROM devices WHERE parent IS NULL",
    ):
        address = ip_text(r.address)
        if address:
            managed[r.tenant, r.site][number(address)] = (address, r.name)
    in_use: dict[tuple, list] = defaultdict(list)
    for tenant, site, ip in found:
        in_use[tenant, site].append((number(ip), ip))
    for rows in in_use.values():
        rows.sort()
    scopes = _scopes(c)
    # Any DHCP server at the site that knows the address settles it.
    known: dict[tuple, set] = defaultdict(set)
    for s in scopes:
        known[s["tenant"], s["site"]].update(
            s["others"], s["declined"], (r["ip"] for r in s["reservations"])
        )
    for s in scopes:
        where = (s["tenant"], s["site"])
        if not s["current"]:
            continue
        for ip in s["declined"]:
            macs = found.get((*where, ip), {})
            out[(*where, ip, "declined")] = {
                "macs": sorted(macs)[:6],
                "detail": {
                    "server": s["server_name"],
                    "used_by": next((n for n, _ in macs.values() if n), None),
                },
                "seen": t,
            }
        if not s["active"]:
            continue
        rows = in_use[where]
        first = bisect_left(rows, (s["range"][0], ""))
        last = bisect_right(rows, (s["range"][1] + 1, ""))
        candidates = {
            n: (ip, sorted(found[(*where, ip)])[:6], None) for n, ip in rows[first:last]
        }
        for n, (ip, name) in managed[where].items():
            if s["range"][0] <= n <= s["range"][1]:
                held = candidates.get(n)
                candidates[n] = (ip, held[1] if held else [], name)
        for n, (ip, macs, name) in candidates.items():
            if (
                not _handed_out(s, n)
                or ip in known[where]
                or (*where, ip) in by_ip
                # A client that has leases here is only on its way to another address.
                or (not name and any(leased_to[(*where, m)] for m in macs))
            ):
                continue
            out[(*where, ip, "static")] = {
                "macs": macs,
                "detail": {
                    "server": s["server_name"],
                    "scope": s["prefix"],
                    "device": name,
                    "used_by": next(
                        (x for x, _ in found.get((*where, ip), {}).values() if x), None
                    ),
                },
                "seen": t,
            }

    for r in run(
        c,
        """SELECT m.tenant,m.site,m.subject,m.message,m.stamp,d.name FROM syslog_messages m
        JOIN devices d ON d.id=m.device WHERE m.kind='duplicate_address' AND m.stamp>=:cut
        ORDER BY m.stamp DESC LIMIT 5000""",
        cut=t - DAY,
    ):
        texts = _IPV4.findall(f"{r.subject or ''} {r.message or ''}")
        ip = next((x for x in map(ip_text, texts) if x), None)
        if not ip:
            continue
        item = out.setdefault(
            (r.tenant, r.site, ip, "reported"),
            {
                "macs": sorted(found.get((r.tenant, r.site, ip), {}))[:6],
                "detail": {"device": r.name, "times": 0},
                "seen": r.stamp,
            },
        )
        item["detail"]["times"] += 1
    return out


def _keep_conflicts(c, conflicts, reporting, t):
    held = {
        (r["tenant"], r["site"], r["ip"], r["kind"]): r
        for r in run(c, "SELECT * FROM ip_conflicts").mappings()
    }
    for key, item in conflicts.items():
        row = held.get(key)
        # One that came back after it was over starts again.
        fresh = not row or (row["closed"] and item["seen"] > row["closed"])
        if row and row["closed"] and not fresh:
            continue
        fields = {
            **dict(zip(("tenant", "site", "ip", "kind"), key, strict=True)),
            "macs": json.dumps(item["macs"]),
            "detail": json.dumps(item["detail"]),
            "first": item["seen"] if fresh else row["first_seen"],
            "seen": item["seen"],
        }
        run(
            c,
            """INSERT INTO ip_conflicts(tenant,site,ip,kind,macs,detail,first_seen,last_seen)
            VALUES(:tenant,:site,:ip,:kind,:macs,:detail,:first,:seen)
            ON CONFLICT(tenant,site,ip,kind) DO UPDATE SET macs=excluded.macs,detail=excluded.detail,
            first_seen=excluded.first_seen,last_seen=excluded.last_seen,closed=NULL""",
            **fields,
        )
    for key, row in held.items():
        if row["closed"] or key in conflicts:
            continue
        # Without a report from the site nobody can say that it is over.
        if row["kind"] not in AT_ONCE and key[:2] not in reporting:
            continue
        if row["last_seen"] < t - QUIET[row["kind"]]:
            run(
                c,
                """UPDATE ip_conflicts SET closed=:t WHERE tenant=:a AND site=:b AND ip=:d
                AND kind=:e""",
                t=t,
                **dict(zip("abde", key, strict=True)),
            )
    run(
        c,
        "DELETE FROM ip_conflicts WHERE closed<:cut AND ignored IS NULL",
        cut=t - 7 * DAY,
    )


def settled(row) -> bool:
    return row["kind"] in AT_ONCE or row["last_seen"] - row["first_seen"] >= SETTLE


# ------------------------------------------------------------------ alerts (alerts.py)


def nearly_full(used, size, before=False) -> bool:
    share = percent(used, size)
    return share is not None and share >= (ROOM if before else FULL)


def scope_alerts(c, tenant, site, previous):
    """key, label, down, words for each scope of a site."""
    for s in _scopes(c, tenant, site):
        key = f"{s['server']}/{s['scope']}"
        if not s["measured"] or not s["active"]:
            continue
        size = s["used"] + s["free"]
        down = nearly_full(s["used"], size, previous.get(key, False))
        label = f"DHCP scope {s['name'] or s['prefix']} on {s['server_name']}"
        left = f"{s['free']} of {size} addresses left"
        yield (
            key,
            label,
            down,
            (f" · almost full, {left}", f" · has room again, {left}"),
        )


def conflict_alerts(c, tenant, site):
    for r in run(
        c, "SELECT * FROM ip_conflicts WHERE tenant=:t AND site=:s", t=tenant, s=site
    ).mappings():
        if r["kind"] not in ALERTED:
            continue
        down = r["closed"] is None and r["ignored"] is None and settled(r)
        yield (
            f"{r['ip']}/{r['kind']}",
            f"IP address {r['ip']}",
            down,
            (f" · {KINDS[r['kind']].lower()}", " · conflict is over"),
        )


# ------------------------------------------------------------------ reading


def _user(user, site=""):
    from tenancy import require_clients

    require_clients(user)
    if user["scope"] and site and site != user["scope"]:
        raise HTTPException(403, "Site unavailable")
    return {"tenant": user["tenant"], "scope": user["scope"] or "", "site": site or ""}


WHERE = "tenant=:tenant AND (:scope='' OR site=:scope) AND (:site='' OR site=:site)"


def _mask(mac, admin):
    return mac if admin or not mac else "••:••:••:" + mac[-8:]


def _public_scope(s):
    """One scope for the browser."""
    size = s["used"] + s["free"] if s["measured"] else None
    return {
        **{
            k: s[k]
            for k in (
                "server",
                "scope",
                "site",
                "prefix",
                "name",
                "first_ip",
                "last_ip",
                "lease_seconds",
                "gateway",
                "superscope",
                "partner",
                "server_name",
                "server_seen",
                "current",
                "excluded",
                "updated",
            )
        },
        "active": bool(s["active"]),
        "free": s["free"] if s["measured"] else None,
        "used": s["used"] if s["measured"] else None,
        "size": size,
        "percent": percent(s["used"], size) if size else None,
        "full": bool(size and s["active"] and nearly_full(s["used"], size)),
        "reservations": len(s["reservations"]),
    }


def _public_conflict(r, admin):
    detail = json.loads(r["detail"])
    return {
        "site": r["site"],
        "ip": r["ip"],
        "kind": r["kind"],
        "title": KINDS[r["kind"]],
        "macs": [_mask(m, admin) for m in json.loads(r["macs"]) if m],
        "detail": detail,
        "first_seen": r["first_seen"],
        "last_seen": r["last_seen"],
        "ignored": r["ignored"],
        "ignored_by": r["ignored_by"],
    }


def _subnet(r, scopes, blocks):
    """A stored subnet merged with what was found about it. What a person typed wins."""
    found = json.loads(r["found"] or "{}")
    mine = scopes.get((r["site"], r["prefix"]), ())
    net = ipaddress.IPv4Network(r["prefix"])
    first, last = hosts(net)
    around = next(
        (
            str(wider)
            for size in range(net.prefixlen - 1, 7, -1)
            if (r["site"], str(wider := net.supernet(new_prefix=size))) in blocks
        ),
        None,
    )
    return {
        "id": r["id"],
        "site": r["site"],
        "prefix": r["prefix"],
        "name": r["name"] or found.get("name"),
        "vlan": r["vlan"] or found.get("vlan"),
        "gateway": r["gateway"] or found.get("gateway"),
        "note": r["note"],
        "typed": {k: r[k] for k in ("name", "vlan", "gateway", "note")},
        "source": r["source"],
        "routers": found.get("routers") or [],
        "size": last - first + 1,
        "within": around,
        "scopes": [_public_scope(s) for s in mine],
    }


def _by_prefix(scopes):
    out: dict[tuple, list] = defaultdict(list)
    for s in scopes:
        out[s["site"], s["prefix"]].append(s)
    return out


def _occupied(c, params, t):
    """Site -> {address number} of everything in use, reserved or written down."""
    out: dict[str, set] = defaultdict(set)
    for x in _leases(c, t, params["tenant"], params["site"], params["scope"]):
        out[x["site"]].add(number(x["ip"]))
    for sql, cut in (
        (f"SELECT site,ip FROM ip_sightings WHERE {WHERE} AND last_seen>=:cut", True),
        (
            f"SELECT site,ip FROM firewall_leases WHERE {WHERE} AND state<>'release' AND last_seen>=:cut",
            True,
        ),
        (f"SELECT site,ip FROM ipam_addresses WHERE {WHERE}", False),
        (
            f"SELECT site,address AS ip FROM devices WHERE {WHERE} AND parent IS NULL",
            False,
        ),
    ):
        for r in run(c, sql, **params, **({"cut": t - RECENT} if cut else {})):
            ip = ip_text(r.ip)
            if ip:
                out[r.site].add(number(ip))
    return out


def _servers(c, params, scopes, t):
    """The DHCP/DNS agents of the sites and what each one gives this page."""
    counts = Counter(s["server"] for s in scopes)
    out = []
    for r in run(
        c,
        f"""SELECT id,site,name,hostname,agent,last_seen,problem,leases,names,scopes,paired
        FROM dhcp_servers WHERE {WHERE} ORDER BY site,name""",
        **params,
    ).mappings():
        s = dict(r)
        listed = json.loads(s["scopes"] or "[]")
        s["scopes"] = counts[s["id"]]
        # An agent before 2.1.0 names its scopes but not how full they are.
        s["old"] = bool(listed and not s["scopes"])
        s["current"] = bool(s["last_seen"] and s["last_seen"] > t - 900)
        s["state"] = agent_state(s["current"], s.pop("paired"), t) or "waiting"
        out.append(s)
    return out


def overview(user, site=""):
    """Subnets with their use, scopes and open conflicts of the chosen site or all sites."""
    params = _user(user, site)
    admin = user["role"] == "admin"
    t = now()
    with db.engine.connect() as c:
        rows = (
            run(c, f"SELECT * FROM ipam_subnets WHERE {WHERE} AND hidden=0", **params)
            .mappings()
            .all()
        )
        scopes = _scopes(c, params["tenant"], params["site"], params["scope"])
        occupied = _occupied(c, params, t)
        for s in scopes:
            occupied[s["site"]].update(
                number(ip)
                for ip in [*s["others"], *(r["ip"] for r in s["reservations"])]
            )
        conflicts = [
            r
            for r in run(
                c,
                f"SELECT * FROM ip_conflicts WHERE {WHERE} AND closed IS NULL ORDER BY last_seen DESC",
                **params,
            ).mappings()
            if settled(r)
        ]
        servers = _servers(c, params, scopes, t)
    ordered = {name: sorted(values) for name, values in occupied.items()}
    blocks = {(r["site"], r["prefix"]) for r in rows}
    by_prefix = _by_prefix(scopes)
    elsewhere: dict[str, set] = defaultdict(set)
    for r in rows:
        elsewhere[r["prefix"]].add(r["site"])
    subnets = []
    for r in rows:
        item = _subnet(r, by_prefix, blocks)
        first, last = hosts(ipaddress.IPv4Network(r["prefix"]))
        taken = ordered.get(r["site"], [])
        item["used"] = bisect_right(taken, last) - bisect_left(taken, first)
        gateway = ip_text(item["gateway"])
        if gateway and number(gateway) not in occupied[r["site"]]:
            item["used"] += first <= number(gateway) <= last
        item["percent"] = percent(item["used"], item["size"])
        item["conflicts"] = sum(
            1
            for x in conflicts
            if x["site"] == r["site"]
            and not x["ignored"]
            and first <= number(x["ip"]) <= last
        )
        item["also_at"] = sorted(elsewhere[r["prefix"]] - {r["site"]})
        subnets.append(item)
    subnets.sort(key=lambda s: (s["site"], ipaddress.IPv4Network(s["prefix"])))
    return {
        "generated": t,
        "subnets": subnets,
        "conflicts": [_public_conflict(r, admin) for r in conflicts],
        "servers": servers,
        "full_at": FULL,
        "every": EVERY,
    }


def subnet(user, uid):
    """One subnet with every address that is not free."""
    params = _user(user)
    admin = user["role"] == "admin"
    t = now()
    with db.engine.connect() as c:
        rows = (
            run(c, f"SELECT * FROM ipam_subnets WHERE {WHERE} AND hidden=0", **params)
            .mappings()
            .all()
        )
        row = next((r for r in rows if r["id"] == uid), None)
        if not row:
            raise HTTPException(404, "Subnet unavailable")
        params["site"] = row["site"]
        scopes = _scopes(c, params["tenant"], row["site"])
        servers = _servers(c, params, scopes, t)
        agents = {s["id"]: s["name"] for s in servers}
        item = _subnet(
            row, _by_prefix(scopes), {(r["site"], r["prefix"]) for r in rows}
        )
        net = ipaddress.IPv4Network(row["prefix"])
        first, last = hosts(net)
        found: dict[int, dict] = {}

        def entry(ip):
            ip = ip_text(ip)
            if not ip or not first <= number(ip) <= last:
                return None
            return found.setdefault(number(ip), {"ip": ip, "states": []})

        def add(ip, state, **values):
            e = entry(ip)
            if e is None:
                return
            if state and state not in e["states"]:
                e["states"].append(state)
            for k, v in values.items():
                if v is not None and e.get(k) is None:
                    e[k] = v

        for r in run(c, f"SELECT * FROM ipam_addresses WHERE {WHERE}", **params):
            add(r.ip, "noted", label=r.name, note=r.note)
        for r in run(
            c,
            f"SELECT id,name,address FROM devices WHERE {WHERE} AND parent IS NULL",
            **params,
        ):
            add(r.address, "device", name=r.name, device=r.id)
        add(item["gateway"], "gateway")
        for x in reversed(_leases(c, t, params["tenant"], row["site"])):
            add(
                x["ip"],
                "leased",
                name=x["hostname"],
                mac=x["mac"],
                expires=x["expires"],
                dhcp=agents.get(x["source"]),
            )
        for s in scopes:
            for x in s["reservations"]:
                add(
                    x["ip"],
                    "reserved",
                    name=x["name"],
                    mac=x["mac"],
                    dhcp=s["server_name"],
                )
            for ip in s["others"]:
                add(ip, "leased", dhcp=s["server_name"])
        for r in run(
            c,
            f"""SELECT ip,mac,hostname,last_seen FROM firewall_leases WHERE {WHERE}
            AND state<>'release' AND last_seen>=:cut""",
            cut=t - RECENT,
            **params,
        ):
            add(r.ip, "leased", name=r.hostname, mac=r.mac, seen=r.last_seen)
        for r in run(c, f"SELECT * FROM ip_sightings WHERE {WHERE}", **params):
            if r.last_seen >= t - RECENT:
                add(r.ip, "seen", name=r.name, mac=r.mac, seen=r.last_seen)
            else:
                add(r.ip, None, last_mac=r.mac, last_name=r.name, seen=r.last_seen)
        for r in run(
            c,
            f"SELECT ip,name,server FROM client_dns_names WHERE {WHERE} ORDER BY LENGTH(name),name",
            **params,
        ):
            add(r.ip, None, dns=r.name, dns_from=agents.get(r.server))
        conflicts = [
            r
            for r in run(
                c,
                f"SELECT * FROM ip_conflicts WHERE {WHERE} AND closed IS NULL ORDER BY last_seen DESC",
                **params,
            ).mappings()
            if settled(r) and first <= number(r["ip"]) <= last
        ]
        for r in conflicts:
            if not r["ignored"]:
                e = entry(r["ip"])
                e.setdefault("conflicts", []).append(r["kind"])
    occupied = {n for n, e in found.items() if e["states"]}
    ranges = [s for s in scopes if s["net"].overlaps(net)]
    # The first address to give a new device by hand: free and not handed out by DHCP.
    free = None
    n = first
    while n <= last and free is None:
        inside = next((s for s in ranges if s["range"][0] <= n <= s["range"][1]), None)
        if inside:
            n = inside["range"][1] + 1
            continue
        if n not in occupied and n not in found:
            free = dotted(n)
        n += 1
    addresses = [found[n] for n in sorted(found)]
    for e in addresses:
        for k in ("mac", "last_mac"):
            if e.get(k):
                e[k] = _mask(e[k], admin)
    item.update(
        used=len(occupied),
        percent=percent(len(occupied), item["size"]),
        conflicts=[_public_conflict(r, admin) for r in conflicts],
        addresses=addresses[:ADDRESSES],
        servers=servers,
        total=len(addresses),
        next_free=free,
        first=dotted(first),
        last=dotted(last),
        generated=t,
    )
    return item


def usage(user, server, scope, days=30):
    """How full a scope was, per hour, or per day over long periods."""
    params = _user(user)
    days = min(USAGE_DAYS, max(1, days))
    step = HOUR if days <= 31 else DAY
    t = now()
    with db.engine.connect() as c:
        if not run(
            c,
            """SELECT 1 FROM dhcp_servers WHERE id=:i AND tenant=:tenant
            AND (:scope='' OR site=:scope)""",
            i=server,
            tenant=params["tenant"],
            scope=params["scope"],
        ).first():
            raise HTTPException(404, "DHCP server unavailable")
        rows = run(
            c,
            f"""SELECT bucket-bucket%{step} AS at,MAX(used) AS used,MAX(size) AS size
            FROM dhcp_usage WHERE server=:v AND scope=:s AND bucket>=:cut
            GROUP BY bucket-bucket%{step} ORDER BY 1""",
            v=server,
            s=scope,
            cut=t - days * DAY,
        ).all()
    return {
        "start": t - days * DAY,
        "end": t,
        "step": step,
        "points": [{"at": r.at, "used": r.used, "size": r.size} for r in rows],
    }


# ------------------------------------------------------------------ changes


def _clean(value):
    return _words(" ".join(str(value or "").split()), 500)


class Subnet(BaseModel):
    id: str = Field(default="", max_length=64)
    site: str = Field(min_length=1, max_length=80)
    prefix: str = Field(min_length=1, max_length=43)
    name: str = Field(default="", max_length=80)
    vlan: int | None = Field(default=None, ge=1, le=4094)
    gateway: str = Field(default="", max_length=45)
    note: str = Field(default="", max_length=500)

    @field_validator("prefix")
    @classmethod
    def _prefix(cls, value):
        try:
            net = ipaddress.IPv4Network(value.strip(), strict=False)
        except ValueError:
            raise ValueError("Write the subnet like 10.1.2.0/24") from None
        if "/" not in value or not 8 <= net.prefixlen <= 30:
            raise ValueError("Write the subnet with a length from /8 to /30")
        return str(net)


class Address(BaseModel):
    site: str = Field(min_length=1, max_length=80)
    ip: str = Field(min_length=7, max_length=45)
    name: str = Field(default="", max_length=120)
    note: str = Field(default="", max_length=500)


class Ignore(BaseModel):
    site: str = Field(min_length=1, max_length=80)
    ip: str = Field(min_length=7, max_length=45)
    kind: Literal["declined", "duplicate", "mismatch", "reported", "static"]
    ignored: bool = True


def _change(c, user, site):
    from tenancy import require_admin

    require_admin(user)
    _user(user, site)
    if not run(
        c, "SELECT 1 FROM sites WHERE tenant=:t AND name=:s", t=user["tenant"], s=site
    ).first():
        raise HTTPException(404, "Site unavailable")


def save_subnet(user, data: Subnet):
    """Add a subnet, or name one that Stratum found."""
    from tenancy import audit

    gateway = None
    if data.gateway.strip():
        gateway = ip_text(data.gateway)
        if not gateway or ipaddress.IPv4Address(gateway) not in ipaddress.IPv4Network(
            data.prefix
        ):
            raise HTTPException(422, f"The gateway must be an address in {data.prefix}")
    fields = {
        "name": _clean(data.name),
        "vlan": data.vlan,
        "gateway": gateway,
        "note": _clean(data.note),
        "a": user["name"],
    }
    with db.engine.begin() as c:
        _change(c, user, data.site)
        row = run(
            c,
            "SELECT id,hidden FROM ipam_subnets WHERE tenant=:t AND site=:s AND prefix=:p",
            t=user["tenant"],
            s=data.site,
            p=data.prefix,
        ).first()
        if data.id:
            if not row or row.id != data.id:
                raise HTTPException(404, "Subnet unavailable")
        elif row and not row.hidden:
            raise HTTPException(409, f"{data.prefix} is already listed at {data.site}")
        if row:
            uid = row.id
            run(
                c,
                """UPDATE ipam_subnets SET name=:name,vlan=:vlan,gateway=:gateway,note=:note,
                actor=:a,edited=1,hidden=0 WHERE id=:i""",
                i=uid,
                **fields,
            )
        else:
            uid = secrets.token_hex(12)
            run(
                c,
                """INSERT INTO ipam_subnets(id,tenant,site,prefix,name,vlan,gateway,note,source,edited,created,actor)
                VALUES(:i,:t,:s,:p,:name,:vlan,:gateway,:note,'typed',1,:n,:a)""",
                i=uid,
                t=user["tenant"],
                s=data.site,
                p=data.prefix,
                n=now(),
                **fields,
            )
        audit(c, user, "save subnet", data.prefix, data.site)
    return {"id": uid}


def remove_subnet(user, uid):
    """Take a subnet off the list. One that is still found stays away until it is added."""
    from tenancy import audit, require_admin

    require_admin(user)
    with db.engine.begin() as c:
        row = run(
            c,
            """SELECT site,prefix,found FROM ipam_subnets WHERE id=:i AND tenant=:t
            AND (:scope='' OR site=:scope)""",
            i=uid,
            t=user["tenant"],
            scope=user["scope"] or "",
        ).first()
        if not row:
            raise HTTPException(404, "Subnet unavailable")
        if row.found:
            run(
                c,
                """UPDATE ipam_subnets SET hidden=1,edited=1,name=NULL,vlan=NULL,gateway=NULL,
                note=NULL WHERE id=:i""",
                i=uid,
            )
        else:
            run(c, "DELETE FROM ipam_subnets WHERE id=:i", i=uid)
        audit(c, user, "remove subnet", row.prefix, row.site)
    return True


def save_address(user, data: Address):
    """Write down what an address is for. An empty name clears it."""
    from tenancy import audit

    ip = ip_text(data.ip)
    if not ip:
        raise HTTPException(422, "Give an IPv4 address")
    name = _clean(data.name)
    if not name and data.note.strip():
        raise HTTPException(422, "Give the address a name")
    key = {"t": user["tenant"], "s": data.site, "ip": ip}
    with db.engine.begin() as c:
        _change(c, user, data.site)
        run(
            c,
            "DELETE FROM ipam_addresses WHERE tenant=:t AND site=:s AND ip=:ip",
            **key,
        )
        if name:
            run(
                c,
                "INSERT INTO ipam_addresses VALUES(:t,:s,:ip,:n,:o,:u,:a)",
                n=name,
                o=_clean(data.note),
                u=now(),
                a=user["name"],
                **key,
            )
        audit(
            c,
            user,
            "write down IP address" if name else "clear IP address",
            f"{ip} {name or ''}".strip(),
            data.site,
        )
    return True


def ignore(user, data: Ignore):
    """Stop showing and alerting on one conflict, or start again."""
    from tenancy import audit

    with db.engine.begin() as c:
        _change(c, user, data.site)
        if not run(
            c,
            """UPDATE ip_conflicts SET ignored=:n,ignored_by=:a WHERE tenant=:t AND site=:s
            AND ip=:ip AND kind=:k""",
            n=now() if data.ignored else None,
            a=user["name"] if data.ignored else None,
            t=user["tenant"],
            s=data.site,
            ip=data.ip,
            k=data.kind,
        ).rowcount:
            raise HTTPException(404, "That conflict is over")
        audit(
            c,
            user,
            "ignore IP conflict" if data.ignored else "watch IP conflict again",
            f"{data.ip} · {KINDS[data.kind]}",
            data.site,
        )
    return True
