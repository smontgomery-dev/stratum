"""Client profiles: everything Stratum knows about one device, in one answer.

A device is a MAC address at a site. ``profile`` starts from a MAC or an IP address and
ties together what each part of Stratum saw of it:

* who made it (``mac_vendors``) and what it likely is (``client_identity.fingerprint``),
* every IP address it had: DHCP leases, switch and firewall tables, RADIUS accounting
  and the places it was seen (``client_places``),
* every user who signed in on it (``radius_sessions``, ``radius_events``),
* every name it went by, where it was plugged in or associated, its sign-ins, its
  traffic (firewall logs and NetFlow or sFlow) and the security findings that name it,
* devices that are probably related: the same user elsewhere, or the same host name
  behind another private (randomized) MAC address.

``facts`` adds vendor names and signed-in users to the Clients list. Nothing here writes.
Viewers address a client by IP address and get shortened MAC addresses, as elsewhere.
"""

from __future__ import annotations

import json

from pydantic import BaseModel, Field

import client_identity
import db
import mac_vendors
from db import now, run

DAY = 86400
LIVE = 1380  # as netsearch.LIVE: a place this fresh is where the client is now
USER_DAYS = 30  # a user counts as the device's user this long after a session
PLACES = 15
EVENTS = 60
MACS = 5000  # addresses in one facts request


class Facts(BaseModel):
    site: str = Field(default="", max_length=80)
    macs: list[str] = Field(default_factory=list, max_length=MACS)


def _mask(mac):
    return client_identity._mask(mac) if mac else None


def _person(user_name, mac="") -> bool:
    try:
        from radius_logs import person

        return person(user_name, mac)
    except Exception:  # noqa: BLE001 - before the Authentication section
        return bool(user_name) and client_identity.mac_text(user_name) is None


# ------------------------------------------------------------- the Clients list


def facts(user, data: Facts) -> dict:
    """Vendor names for the listed MAC addresses and the user last signed in on each
    client of the site. Shortened addresses (viewers) get no vendor."""
    from tenancy import require_clients

    require_clients(user)
    admin = user["role"] == "admin"
    where, params = client_identity._where(user, data.site, "x")
    known: dict[str, dict] = {}
    with db.engine.connect() as c:
        try:
            for r in run(
                c,
                f"""SELECT x.mac,x.hostname,x.vendor_class,x.os FROM client_identities x
                WHERE {where} ORDER BY x.last_seen LIMIT 20000""",
                **params,
            ).mappings():
                known[r["mac"]] = dict(r)
        except Exception:  # noqa: BLE001 - before migration 065
            known = {}
    vendors = {}
    for mac in data.macs:
        if not mac_vendors.lookup(mac):
            continue  # shortened or not an address
        seen = known.get(client_identity.mac_text(mac) or "", {})
        found = mac_vendors.discover(
            mac,
            vendor_class=seen.get("vendor_class"),
            hostname=seen.get("hostname"),
            system=seen.get("os"),
        )
        adapter = found["adapter"]
        if not (found["name"] or adapter or found["private"]):
            continue
        vendors[mac] = {
            "name": found["name"],
            "level": found["level"],
            "source": found["source"],
            "private": found["private"],
            # A parts maker names the adapter, not the device.
            "adapter": adapter["short"] if adapter else None,
        }
    users: list[dict] = []
    t = now()
    with db.engine.connect() as c:
        try:
            held = run(
                c,
                f"""SELECT x.site,x.mac,x.ip,x.user_name,x.ended,x.updated FROM radius_sessions x
                WHERE {where} AND x.mac<>'' AND x.updated>=:cut
                ORDER BY x.updated DESC,x.id LIMIT 20000""",
                cut=t - USER_DAYS * DAY,
                **params,
            ).mappings()
            seen = set()
            for r in held:
                key = (r["site"], r["mac"])
                if key in seen or not _person(r["user_name"], r["mac"]):
                    continue
                seen.add(key)
                users.append(
                    {
                        "site": r["site"],
                        "mac": r["mac"] if admin else _mask(r["mac"]),
                        "ip": r["ip"] or None,
                        "user": r["user_name"],
                        "active": not r["ended"],
                        "last": r["ended"] or r["updated"],
                    }
                )
        except Exception:  # noqa: BLE001 - before migration 115
            users = []
    held = []
    with db.engine.connect() as c:
        try:
            import quarantine

            held = [
                {"site": s, "mac": m if admin else _mask(m)}
                for s, m in quarantine.marks(
                    c, user["tenant"], user["scope"], data.site
                )
            ]
        except Exception:  # noqa: BLE001 - before migration 120
            held = []
    return {"vendors": vendors, "users": users, "quarantined": held}


# ------------------------------------------------------------------ one client


def _find_mac(rows, ip, t):
    """The device that holds an IP address now, from the freshest source that knows."""
    for sql in (
        "SELECT mac,last_seen AS seen FROM client_places WHERE tenant=:t AND site=:s AND ip=:ip ORDER BY last_seen DESC LIMIT 1",
        "SELECT mac,last_seen AS seen FROM ip_sightings WHERE tenant=:t AND site=:s AND ip=:ip",
        "SELECT mac,updated AS seen FROM radius_sessions WHERE tenant=:t AND site=:s AND ip=:ip AND mac<>'' ORDER BY updated DESC LIMIT 1",
        "SELECT mac,last_seen AS seen FROM firewall_leases WHERE tenant=:t AND site=:s AND ip=:ip ORDER BY last_seen DESC LIMIT 1",
    ):
        found = rows(sql, ip=ip)
        if found and client_identity.mac_text(found[0]["mac"]):
            return client_identity.mac_text(found[0]["mac"])
    return None


class _Addresses:
    """Every IP address of the device, with who reported it and when."""

    def __init__(self):
        self.held: dict[str, dict] = {}

    def add(self, ip, source, first, last, current=False):
        ip = client_identity.ip_text(ip) if ip else None
        if not ip:
            return
        a = self.held.setdefault(
            ip,
            {
                "ip": ip,
                "sources": [],
                "first": first or last,
                "last": 0,
                "current": False,
            },
        )
        if source not in a["sources"]:
            a["sources"].append(source)
        if first:
            a["first"] = min(a["first"] or first, first)
        a["last"] = max(a["last"], last or 0)
        a["current"] = a["current"] or bool(current)

    def listed(self):
        return sorted(self.held.values(), key=lambda a: (not a["current"], -a["last"]))[
            :40
        ]


def profile(user, site, mac=None, ip=None) -> dict:
    """The whole profile of one client. Starts as the drill-down answer of
    ``client_identity.detail`` and adds the correlated parts."""
    out = client_identity.detail(user, site, mac, ip)
    admin = user["role"] == "admin"
    params = {"t": user["tenant"], "s": site}
    t = out["generated"]
    ip = out.get("ip")
    # detail() hides the MAC from viewers. Keep the real one here for the lookups
    # and shorten every address on the way out.
    asked = client_identity.mac_text(mac) if mac and admin else None
    show = (lambda m: m) if admin else _mask

    with db.engine.connect() as c:

        def rows(sql, **kw):
            try:
                return [dict(r) for r in run(c, sql, **params, **kw).mappings()]
            except Exception:  # noqa: BLE001 - a table from a later migration may be missing
                if c.in_transaction():
                    c.rollback()
                return []

        real = asked
        if not real and ip:
            held = rows(
                "SELECT mac FROM client_identities WHERE tenant=:t AND site=:s AND ip=:ip ORDER BY last_seen DESC LIMIT 1",
                ip=ip,
            )
            real = (held[0]["mac"] if held else None) or _find_mac(rows, ip, t)
        devices = {
            r["id"]: r["name"]
            for r in rows("SELECT id,name FROM devices WHERE tenant=:t AND site=:s")
        }
        addresses = _Addresses()
        names: dict[tuple, dict] = {}
        events: list[dict] = []

        def named(name, source, last):
            name = " ".join(str(name or "").split())
            if not name:
                return
            n = names.setdefault(
                (name.lower(), source), {"name": name, "source": source, "last": 0}
            )
            n["last"] = max(n["last"], last or 0)

        identity = out.get("identity") or {}
        if identity.get("ip"):
            live = (identity.get("state") or "").lower().startswith("active") and (
                not identity.get("expires") or identity["expires"] > t
            )
            addresses.add(
                identity["ip"],
                "DHCP server",
                identity.get("first_seen"),
                identity.get("last_seen"),
                live,
            )
        named(identity.get("hostname"), "DHCP host name", identity.get("last_seen"))
        for name in out.get("dns") or []:
            named(name, "DNS", t)
        if out.get("nickname"):
            named(out["nickname"], "Nickname", t)

        # ---- places: where it was plugged in or associated
        places: list[dict] = []
        more = False
        if real:
            found = rows(
                f"""SELECT device,kind,port,how,vlan,ip,name,detail,since,last_seen
                FROM client_places WHERE tenant=:t AND site=:s AND mac=:m
                ORDER BY since DESC LIMIT {PLACES + 1}""",
                m=real,
            )
            more = len(found) > PLACES
            for i, p in enumerate(found[:PLACES]):
                p["device_name"] = devices.get(p["device"])
                p["current"] = i == 0 and p["last_seen"] >= t - LIVE
                places.append(p)
                source = (
                    "Wireless controller"
                    if p["kind"] == "wireless"
                    else "Virtual host"
                    if p["kind"] == "virtual"
                    else "Switch"
                )
                addresses.add(p["ip"], source, p["since"], p["last_seen"], p["current"])
                named(p["name"], source, p["last_seen"])
                where = " · ".join(x for x in (p["device_name"], p["port"]) if x)
                events.append(
                    {
                        "at": p["since"],
                        "kind": "place",
                        "title": (
                            "Associated with "
                            if p["kind"] == "wireless"
                            else "Seen on "
                        )
                        + (where or "the network"),
                        "detail": " · ".join(
                            x
                            for x in (
                                f"VLAN {p['vlan']}" if p["vlan"] is not None else None,
                                p["ip"],
                                p["detail"],
                            )
                            if x
                        ),
                    }
                )
            for lease in out.get("firewall_leases") or []:
                addresses.add(
                    lease["ip"],
                    "Firewall DHCP log",
                    lease.get("first_seen"),
                    lease.get("last_seen"),
                )
                named(
                    lease.get("hostname"), "Firewall DHCP log", lease.get("last_seen")
                )
            for r in rows(
                "SELECT ip,name,source,since,last_seen FROM ip_sightings WHERE tenant=:t AND site=:s AND mac=:m ORDER BY last_seen DESC LIMIT 20",
                m=real,
            ):
                addresses.add(
                    r["ip"],
                    "Address table",
                    r["since"],
                    r["last_seen"],
                    r["last_seen"] >= t - LIVE,
                )
                named(r["name"], "Address table", r["last_seen"])

        # ---- what the client says about itself over CDP or LLDP on its port
        advertised = None
        if places and places[0]["how"] == "advertised" and places[0]["port"]:
            latest = rows(
                "SELECT latest FROM devices WHERE tenant=:t AND site=:s AND id=:d",
                d=places[0]["device"],
            )
            try:
                peers = json.loads(latest[0]["latest"] or "{}").get("neighbors") or []
            except (IndexError, TypeError, ValueError):
                peers = []
            on_port = [n for n in peers if n.get("port") == places[0]["port"]]
            # Only when one neighbor is on the port is it surely this client.
            if len(on_port) == 1:
                advertised = (
                    " ".join(
                        str(x)
                        for x in (
                            on_port[0].get("platform"),
                            on_port[0].get("description"),
                        )
                        if x
                    )
                    or None
                )

        # ---- users and sign-ins (Authentication)
        users: dict[str, dict] = {}
        auth = {
            "sessions": [],
            "failures": [],
            "passed": 0,
            "failed": 0,
            "active": 0,
            "known": False,
        }
        match, value = ("mac=:v", real) if real else ("ip=:v", ip)
        sessions = (
            rows(
                f"""SELECT id,user_name,who,mac,ip,nas,nas_name,port,medium,ssid,ap,vlan,method,
                started,updated,ended,seconds,rx,tx,cause FROM radius_sessions
                WHERE tenant=:t AND site=:s AND {match} ORDER BY started DESC,id LIMIT 200""",
                v=value,
            )
            if value
            else []
        )
        nas_names = (
            {
                r["address"]: r["name"]
                for r in rows(
                    "SELECT address,name FROM devices WHERE tenant=:t AND site=:s"
                )
            }
            if sessions or real
            else {}
        )

        def at_place(r):
            at = nas_names.get(r["nas"]) or r["nas_name"] or r["nas"]
            if r.get("ssid"):
                return f"{r['ssid']} · {r.get('ap') or at}"
            return f"{at} · {r['port']}" if r["port"] else at

        for r in sessions:
            seen = r["ended"] or r["updated"]
            addresses.add(
                r["ip"], "RADIUS accounting", r["started"], seen, not r["ended"]
            )
            auth["active"] += not r["ended"]
            person = _person(r["user_name"], r["mac"])
            if person:
                u = users.setdefault(
                    r["who"],
                    {
                        "user": r["user_name"],
                        "who": r["who"],
                        "sessions": 0,
                        "first": r["started"],
                        "last": 0,
                        "active": False,
                        "where": "",
                        "method": "",
                        "failed": 0,
                    },
                )
                u["sessions"] += 1
                u["first"] = min(u["first"], r["started"])
                if seen >= u["last"]:
                    u.update(last=seen, where=at_place(r), method=r["method"])
                u["active"] = u["active"] or not r["ended"]
            events.append(
                {
                    "at": r["started"],
                    "kind": "signin",
                    "title": (
                        f"{r['user_name']} signed in"
                        if person
                        else "Signed in with its MAC address"
                    )
                    + f" on {at_place(r)}",
                    "detail": " · ".join(
                        x
                        for x in (
                            r["method"],
                            r["ip"],
                            f"VLAN {r['vlan']}" if r["vlan"] else None,
                            "still signed in" if not r["ended"] else None,
                        )
                        if x
                    ),
                }
            )
        auth["sessions"] = [
            {
                "user": r["user_name"] if _person(r["user_name"], r["mac"]) else "",
                "ip": r["ip"],
                "where": at_place(r),
                "method": r["method"],
                "vlan": r["vlan"],
                "started": r["started"],
                "ended": r["ended"],
                "seconds": max(r["seconds"], t - r["started"])
                if not r["ended"]
                else r["seconds"],
                "bytes": (r["rx"] or 0) + (r["tx"] or 0),
            }
            for r in sessions[:8]
        ]
        signins = (
            rows(
                """SELECT outcome,who,user_name,mac,nas,nas_name,port,reason,method,detail,hits,
                seen_first,seen_last FROM radius_events WHERE tenant=:t AND site=:s AND mac=:v
                ORDER BY seen_last DESC,bucket DESC LIMIT 200""",
                v=real,
            )
            if real
            else []
        )
        try:
            from radius_auth import REASONS
        except Exception:  # noqa: BLE001
            REASONS = {}
        week = t - 7 * DAY
        for e in signins:
            recent = e["seen_last"] > week
            if e["outcome"] == "failed":
                auth["failed"] += e["hits"] if recent else 0
                title = (
                    REASONS.get(e["reason"])
                    or REASONS.get("other")
                    or ("Sign-in failed",)
                )[0]
                person = _person(e["user_name"], e["mac"])
                if person and e["who"] in users:
                    users[e["who"]]["failed"] += e["hits"]
                item = {
                    "at": e["seen_last"],
                    "user": e["user_name"] if person else "",
                    "title": title,
                    "where": at_place({**e, "ssid": ""}),
                    "hits": e["hits"],
                    "detail": e["detail"],
                }
                if len(auth["failures"]) < 8:
                    auth["failures"].append(item)
                events.append(
                    {
                        "at": e["seen_last"],
                        "kind": "failed",
                        "title": f"Sign-in failed: {title}",
                        "detail": " · ".join(
                            x
                            for x in (
                                item["user"],
                                item["where"],
                                f"{e['hits']} times" if e["hits"] > 1 else None,
                            )
                            if x
                        ),
                    }
                )
            elif recent:
                auth["passed"] += e["hits"]
        auth["known"] = bool(sessions or signins)
        certificates = (
            rows(
                "SELECT subject,issuer,expires,seen FROM radius_certificates WHERE tenant=:t AND site=:s AND mac=:v ORDER BY expires LIMIT 5",
                v=real,
            )
            if real
            else []
        )
        auth["certificates"] = [
            {**x, "days": (x["expires"] - t) // DAY} for x in certificates
        ]

        # ---- NetFlow and sFlow of the site, for the address it has now
        flows = {"hours": 24, "applications": [], "peers": [], "sent": 0, "received": 0}
        exporters = rows("SELECT id FROM flow_exporters WHERE tenant=:t AND site=:s")
        if ip and exporters:
            try:
                import flow_analysis

                since = t - DAY
                since -= since % flow_analysis.FINE
                listed = ",".join(f":x{i}" for i in range(len(exporters[:20])))
                keys = {f"x{i}": x["id"] for i, x in enumerate(exporters[:20])}
                base = f"u.exporter IN ({listed}) AND u.step=:step AND u.bucket>=:since AND u.echo=0 AND (u.client=:ip OR u.server=:ip)"
                more_params = dict(step=flow_analysis.FINE, since=since, ip=ip, **keys)
                apps = rows(
                    f"""SELECT u.app,CASE WHEN u.app='' THEN u.proto ELSE 0 END AS proto,
                    CASE WHEN u.app='' THEN u.port ELSE 0 END AS port,SUM(u.bytes) AS bytes
                    FROM flow_usage u WHERE {base} GROUP BY 1,2,3 ORDER BY SUM(u.bytes) DESC,1,2,3 LIMIT 8""",
                    **more_params,
                )
                peers = rows(
                    f"""SELECT CASE WHEN u.client=:ip THEN u.server ELSE u.client END AS address,
                    SUM(CASE WHEN (u.client=:ip)=(u.up=1) THEN u.bytes ELSE 0 END) AS sent,
                    SUM(CASE WHEN (u.client=:ip)=(u.up=1) THEN 0 ELSE u.bytes END) AS received
                    FROM flow_usage u WHERE {base} GROUP BY 1 ORDER BY SUM(u.bytes) DESC,1 LIMIT 8""",
                    **more_params,
                )
                peer_names = (
                    flow_analysis.host_names(
                        c, user["tenant"], site, {p["address"] for p in peers}
                    )
                    if peers
                    else {}
                )
                for a in apps:
                    flows["applications"].append(
                        {
                            "name": flow_analysis.service_name(
                                a["app"], a["proto"], a["port"]
                            ),
                            "bytes": int(a["bytes"] or 0),
                        }
                    )
                for p in peers:
                    sent, received = int(p["sent"] or 0), int(p["received"] or 0)
                    flows["peers"].append(
                        {
                            "address": p["address"],
                            "name": peer_names.get(p["address"]),
                            "sent": sent,
                            "received": received,
                        }
                    )
                total = rows(
                    f"""SELECT SUM(CASE WHEN (u.client=:ip)=(u.up=1) THEN u.bytes ELSE 0 END) AS sent,
                    SUM(CASE WHEN (u.client=:ip)=(u.up=1) THEN 0 ELSE u.bytes END) AS received
                    FROM flow_usage u WHERE {base}""",
                    **more_params,
                )
                if total:
                    flows["sent"] = int(total[0]["sent"] or 0)
                    flows["received"] = int(total[0]["received"] or 0)
            except Exception:  # noqa: BLE001 - the profile still opens without flows
                if c.in_transaction():
                    c.rollback()
        flows["collecting"] = bool(exporters)

        # ---- findings that name this device: address conflicts, ARP, DHCP servers
        findings: list[dict] = []
        if real or ip:
            for r in rows(
                "SELECT ip,kind,macs,first_seen,last_seen FROM ip_conflicts WHERE tenant=:t AND site=:s AND closed IS NULL AND ignored IS NULL"
            ):
                macs = json.loads(r["macs"] or "[]")
                if (real and real in macs) or (ip and r["ip"] == ip):
                    findings.append(
                        {
                            "page": "ipam",
                            "severity": "medium",
                            "title": f"IP address conflict on {r['ip']}",
                            "detail": f"{len(macs)} devices answer for this address.",
                            "at": r["last_seen"],
                            "first": r["first_seen"],
                        }
                    )
            try:
                from lan_threats import KINDS as ARP_KINDS
            except Exception:  # noqa: BLE001
                ARP_KINDS = {}
            for r in rows(
                """SELECT kind,severity,ip,mac,first_seen,last_seen FROM arp_threats WHERE tenant=:t AND site=:s
                AND closed IS NULL AND ignored IS NULL AND (mac=:m OR ip=:ip)""",
                m=real or "",
                ip=ip or "",
            ):
                findings.append(
                    {
                        "page": "lan-threats",
                        "severity": r["severity"],
                        "title": ARP_KINDS.get(r["kind"], "ARP finding"),
                        "detail": r["ip"] or "",
                        "at": r["last_seen"],
                        "first": r["first_seen"],
                    }
                )
            for r in rows(
                "SELECT ip,mac,trusted,first_seen,last_seen FROM dhcp_sources WHERE tenant=:t AND site=:s AND (mac=:m OR ip=:ip)",
                m=real or "",
                ip=ip or "",
            ):
                findings.append(
                    {
                        "page": "lan-threats",
                        "severity": "info" if r["trusted"] else "high",
                        "title": "Answers DHCP requests"
                        + (
                            " (trusted DHCP server)"
                            if r["trusted"]
                            else " and is not a trusted DHCP server"
                        ),
                        "detail": r["ip"] or "",
                        "at": r["last_seen"] or 0,
                        "first": r["first_seen"] or 0,
                    }
                )
        for f in findings:
            if f["first"] and f["severity"] != "info":
                events.append(
                    {
                        "at": f["first"],
                        "kind": "finding",
                        "title": f["title"],
                        "detail": f["detail"],
                    }
                )

        # ---- held in quarantine now, and when it was (quarantine.py)
        held_now: list[dict] = []
        if real:
            try:
                import quarantine

                held_now, story = quarantine.story(c, user, site, real)
                events.extend(story)
            except Exception:  # noqa: BLE001 - before migration 120
                if c.in_transaction():
                    c.rollback()

        # ---- related devices: the same user elsewhere, the same name behind another MAC
        related: dict[str, dict] = {}

        def relate(other, why, last, name=None):
            other = client_identity.mac_text(other)
            if not other or other == real:
                return
            r = related.setdefault(
                other, {"mac": other, "why": [], "last": 0, "name": name}
            )
            if why not in r["why"]:
                r["why"].append(why)
            r["last"] = max(r["last"], last or 0)
            r["name"] = r["name"] or name

        for u in list(users.values())[:5]:
            for r in rows(
                """SELECT mac,MAX(updated) AS last FROM radius_sessions WHERE tenant=:t AND site=:s
                AND who=:w AND mac<>'' AND updated>=:cut GROUP BY mac ORDER BY MAX(updated) DESC LIMIT 10""",
                w=u["who"],
                cut=t - USER_DAYS * DAY,
            ):
                relate(r["mac"], f"{u['user']} also signed in on it", r["last"])
        hostname = identity.get("hostname")
        if real and hostname and len(hostname) >= 4:
            for r in rows(
                """SELECT mac,hostname,last_seen FROM client_identities WHERE tenant=:t AND site=:s
                AND LOWER(hostname)=:h AND mac<>:m ORDER BY last_seen DESC LIMIT 10""",
                h=hostname.lower(),
                m=real,
            ):
                # The same name twice is one device when an address is private; two
                # registered addresses with one name are its wired and wireless adapters.
                both = mac_vendors.private(real) or mac_vendors.private(r["mac"])
                relate(
                    r["mac"],
                    f"Same host name ({hostname}): "
                    + (
                        "likely this device with another private address"
                        if both
                        else "likely another adapter of this device"
                    ),
                    r["last_seen"],
                    r["hostname"],
                )
        if related:
            wanted = list(related)[:20]
            listed = ",".join(f":r{i}" for i in range(len(wanted)))
            keys = {f"r{i}": m for i, m in enumerate(wanted)}
            for r in rows(
                f"SELECT mac,name FROM client_aliases WHERE tenant=:t AND site=:s AND mac IN ({listed})",
                **keys,
            ):
                related[r["mac"]]["name"] = r["name"]
            for r in rows(
                f"SELECT mac,hostname,ip FROM client_identities WHERE tenant=:t AND site=:s AND mac IN ({listed})",
                **keys,
            ):
                related[r["mac"]]["name"] = related[r["mac"]]["name"] or r["hostname"]
                related[r["mac"]]["ip"] = r["ip"]

        # ---- client VPN sessions of its users, addresses or computer name (vpn_clients.py)
        vpn: list[dict] = []
        try:
            import vpn_clients

            found = vpn_clients.lookup(
                c,
                user["tenant"],
                site,
                ips=tuple(addresses.held)[:20],
                computer=identity.get("hostname") or "",
                limit=10,
            )
            seen_vpn = set()
            for u in list(users.values())[:3]:
                found = [
                    *found,
                    *vpn_clients.lookup(
                        c, user["tenant"], site, who=u["who"], limit=10
                    ),
                ]
            for r in found:
                key = (r.get("firewall"), r.get("username"), r.get("started"))
                if key in seen_vpn:
                    continue
                seen_vpn.add(key)
                vpn.append(
                    {
                        k: r.get(k)
                        for k in (
                            "username",
                            "ip",
                            "public_ip",
                            "computer",
                            "os",
                            "client",
                            "firewall",
                            "started",
                            "last_seen",
                            "ended",
                        )
                    }
                )
            vpn.sort(key=lambda r: -(r["started"] or 0))
        except Exception:  # noqa: BLE001 - client VPN may not be installed yet
            if c.in_transaction():
                c.rollback()
            vpn = []

        sources = _sources(
            rows,
            site,
            bool(identity.get("server")),
            auth["known"],
            flows["collecting"],
            bool(places),
            t,
        )

    vendor = mac_vendors.lookup(real) if real else None
    maker = mac_vendors.discover(
        real,
        vendor_class=identity.get("vendor_class"),
        hostname=identity.get("hostname")
        or next((p["name"] for p in places if p["name"]), None),
        system=identity.get("os"),
        advertised=advertised,
    )
    program = mac_vendors.software(real) if real else None
    if program and vendor and vendor.get("private"):
        vendor = program  # a virtual machine or container, not a phone hiding
    # A maker that builds one kind of device is a last hint at what this is. A virtual
    # machine's address looks private, so it replaces the "phone or laptop" guess.
    guessed = identity.get("os") == "Phone, tablet or laptop"
    if (
        vendor
        and vendor.get("kind")
        and (not identity.get("os") or (program and guessed))
    ):
        guess = {
            "os": vendor["kind"],
            "category": vendor["category"],
            "confidence": 60 if program else 35,
            "evidence": [
                f"MAC address in the block that {vendor['name']} software gives out"
                if program
                else f"MAC address registered to {vendor['name']}, which mostly makes this kind of device"
            ],
            "category_label": client_identity.CATEGORIES.get(vendor["category"]),
        }
        kept = (
            {}
            if program and guessed
            else {k: v for k, v in identity.items() if v not in (None, "", [], 0)}
        )
        out["identity"] = {**guess, **kept}
    listed_users = sorted(users.values(), key=lambda u: (not u["active"], -u["last"]))[
        :20
    ]
    held = addresses.listed()
    if ip and not any(a["ip"] == ip for a in held):
        held.insert(
            0,
            {
                "ip": ip,
                "sources": ["Switch or controller report"],
                "first": None,
                "last": t,
                "current": True,
            },
        )
    stamps = (
        [a["first"] for a in held if a["first"]]
        + [p["since"] for p in places]
        + [u["first"] for u in listed_users]
    )
    if identity.get("first_seen"):
        stamps.append(identity["first_seen"])
    lasts = (
        [a["last"] for a in held if a["last"] and a["last"] < t]
        + [p["last_seen"] for p in places]
        + [u["last"] for u in listed_users]
    )
    events.sort(key=lambda e: -e["at"])
    out.update(
        mac=show(real) if real else out.get("mac"),
        randomized=(mac_vendors.private(real) and not program)
        if real
        else out.get("randomized"),
        vendor=vendor,
        maker=maker,
        addresses=held,
        users=listed_users,
        names=sorted(names.values(), key=lambda n: -n["last"])[:12],
        places=places,
        places_more=more,
        auth=auth,
        vpn=vpn[:10],
        flows=flows,
        quarantine=held_now,
        findings=sorted(findings, key=lambda f: -f["at"])[:10],
        related=[
            {
                **r,
                "mac": show(r["mac"]),
                "vendor": mac_vendors.name(r["mac"]),
                "private": mac_vendors.private(r["mac"]),
                "why": " · ".join(r["why"]),
            }
            for r in sorted(related.values(), key=lambda r: -r["last"])[:10]
        ],
        events=events[:EVENTS],
        sources=sources,
        summary={
            "first_seen": min(stamps) if stamps else None,
            "last_seen": max(lasts) if lasts else None,
            "online": bool(places and places[0]["current"])
            or bool(auth["active"])
            or any(a["current"] for a in held),
            "user": next((u["user"] for u in listed_users if u["active"]), None)
            or (listed_users[0]["user"] if listed_users else None),
            "user_active": any(u["active"] for u in listed_users),
        },
    )
    return out


def _sources(rows, site, dhcp, auth, flows, places, t) -> list[dict]:
    """Which parts of Stratum feed this profile, and what to turn on for the rest."""

    def count(sql, **kw):
        found = rows(sql, **kw)
        return int(next(iter(found[0].values())) or 0) if found else 0

    agents = count(
        "SELECT COUNT(*) AS n FROM dhcp_servers WHERE tenant=:t AND site=:s AND paired IS NOT NULL"
    )
    radius = count(
        "SELECT COUNT(*) AS n FROM radius_sites WHERE tenant=:t AND site=:s AND enabled=1"
    )
    firewall = count("SELECT COUNT(*) AS n FROM firewalls WHERE tenant=:t AND site=:s")
    return [
        {
            "key": "switches",
            "label": "Switches and controllers",
            "state": "on" if places else "quiet",
            "hint": ""
            if places
            else "No managed switch, controller or virtual host has reported this client.",
        },
        {
            "key": "dhcp",
            "label": "DHCP and DNS server",
            "state": "on" if dhcp else "quiet" if agents else "off",
            "hint": ""
            if dhcp
            else "The site's DHCP/DNS agent has not reported this client."
            if agents
            else "Add a DHCP/DNS agent (Sites › Stratum Sensors) for leases, host names and device types.",
        },
        {
            "key": "radius",
            "label": "Authentication (RADIUS)",
            "state": "on" if auth else "quiet" if radius else "off",
            "hint": ""
            if auth
            else "No sign-in of this client has been seen."
            if radius
            else "Turn on Authentication for this site to tie users to their devices.",
        },
        {
            "key": "firewall",
            "label": "Firewall logs",
            "state": "on" if firewall else "off",
            "hint": ""
            if firewall
            else "Send the site's firewall logs (Monitor › Firewall) for traffic and DNS lookups.",
        },
        {
            "key": "flows",
            "label": "NetFlow and sFlow",
            "state": "on" if flows else "off",
            "hint": ""
            if flows
            else "Turn on Flow analysis for this site for applications and conversations.",
        },
    ]
