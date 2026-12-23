"""Network-wide search: where a MAC address, IP address, host name or VLAN lives.

Two parts:

- ``work`` (the poll worker, every two minutes) reads the reports Stratum already keeps
  (MAC tables of switches, stations of wireless controllers, virtual machines of hosts),
  chooses the one place each client is attached to, and writes it to ``client_places``
  as a stay: from when to when, on which port, with which IP address. That is how a
  search can also answer where a client *was*.
- ``search`` answers one question over the whole organization, or the sites the person
  may see. Clients need an administrator, like every full MAC address in the console.

``explain`` and ``best`` choose the place as ``monitor.explain`` does in the browser: a
switch learns a MAC on every uplink on the way, so an uplink counts only when nothing
closer to the client reports it.

Nothing here reads or changes a device.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import re
from collections import defaultdict

from cryptography.fernet import InvalidToken
from pydantic import BaseModel, Field

import db
import history
from client_identity import mac_text
from db import now, run, vault

LOG = logging.getLogger(__name__)

EVERY = 120  # seconds between two rounds of work()
HOUR = 3600
DAY = 86400
WRITE = 900  # an unchanged stay is written this often
LIVE = WRITE + 4 * EVERY  # and counts as "now" until this old
GAP = DAY  # away longer than this: the next sighting is a new stay
SETTLE = HOUR  # an uplink replaces a known port only after this long
CLIENTS = 50  # clients in one answer
STAYS = 25  # stays sent per client
LOCK = 712352

# How sure it is that the client is on this port, best first (monitor.explain).
RANK = {
    "virtual": 0,
    "wireless": 0,
    "advertised": 0,
    "learned": 1,
    "switch": 1,
    "behind": 2,
    "shared": 3,
    "uplink": 5,
    "transit": 6,
}
BEYOND = 5  # from this rank on the client is further along, not here

_AGGREGATE = re.compile(r"(?i)^(po|port-channel|ae|bond)\d")
_DOMAIN = re.compile(r"\.[a-z][\w-]*(\.[a-z][\w-]*)*$")


# ------------------------------------------------------------------ reading an address


def address(value) -> str | None:
    """An IPv4 or IPv6 address a client can have, in its usual spelling."""
    try:
        ip = ipaddress.ip_address(str(value or "").strip().split("%")[0])
    except ValueError:
        return None
    if ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_link_local:
        return None
    return str(ip)


def tag(value) -> int | None:
    """A VLAN number, or None for a trunk, a name or nothing."""
    text = str(value if value is not None else "").strip()
    return int(text) if text.isdecimal() and 1 <= int(text) <= 4094 else None


def _host(value):
    """A device name without its domain or the serial number NX-OS adds in CDP."""
    text = re.sub(r"\([^()]*\)$", "", str(value or "").strip().lower())
    return _DOMAIN.sub("", text)


def _words(value, limit=120):
    text = "".join(ch for ch in str(value or "") if ch.isprintable()).strip()
    return text[:limit] or None


# ------------------------------------------------------------------ one place per client


def explain(port, entry, peers, managed) -> tuple[str, str | None]:
    """What a learned MAC says about the client: (how, what it is behind).

    ``peers`` are the LLDP and CDP neighbors of the port. ``managed`` tells whether one
    of them is a device in Stratum."""
    if not entry.get("port"):
        return "switch", None
    if entry.get("name"):
        return "advertised", None
    if any(managed(n) for n in peers):
        return "uplink", None
    if _AGGREGATE.match(entry["port"]):
        return "transit", None
    if peers:
        return "behind", _words(
            peers[0].get("remote_name") or peers[0].get("remote_address")
        )
    if "trunk" in str(port.get("vlan") or "").lower():
        return "transit", None
    if (port.get("mac_count") or 0) > 1:
        return "shared", None
    return "learned", None


class _Peers:
    """Which neighbor of a device is itself in Stratum, per site."""

    def __init__(self):
        self.names: dict[tuple, dict] = defaultdict(dict)

    def add(self, d, latest):
        for key in {_host(d.name), _host(latest.get("hostname")), d.address}:
            if key:
                held = self.names[d.tenant, d.site]
                # A name two devices share says nothing.
                held[key] = d.id if held.get(key, d.id) == d.id else None

    def managed(self, d):
        held = self.names[d.tenant, d.site]

        def check(n):
            found = held.get(n.get("remote_address")) or held.get(
                _host(n.get("remote_name"))
            )
            return bool(found) and found != d.id

        return check


def _latest(row):
    try:
        found = json.loads(row.latest or "{}")
    except ValueError:
        return {}
    return found if isinstance(found, dict) else {}


def sightings(c, t):
    """(tenant, site, MAC) -> {"places": [...], "ips": set, "names": [...]} from every
    current report."""
    cipher = vault()
    found: dict[tuple, dict] = {}

    def read(encrypted):
        try:
            return json.loads(cipher.decrypt(encrypted.encode()))
        except (InvalidToken, ValueError):
            return None

    def take(d, mac, ip=None, name=None, **place):
        mac = mac_text(mac)
        if not mac:
            return
        item = found.setdefault(
            (d.tenant, d.site, mac), {"places": [], "ips": set(), "names": []}
        )
        ip, name = address(ip), _words(name)
        if ip:
            item["ips"].add(ip)
        if name and name not in item["names"]:
            item["names"].append(name)
        if place:
            place["port"] = str(place.get("port") or "")[:200]
            item["places"].append(place | {"device": d.id})

    peers = _Peers()
    for d in run(c, "SELECT id,tenant,site,name,address,latest FROM devices"):
        peers.add(d, _latest(d))
    # One report at a time: a large fleet's reports together would fill the memory.
    for d in run(
        c,
        """SELECT d.id,d.tenant,d.site,d.latest,w.stamp,w.encrypted FROM wired_reports w
        JOIN devices d ON d.id=w.device WHERE w.expires>=:t AND (d.due=0 OR d.due+60>=:t)""",
        t=t,
    ):
        report, latest = read(d.encrypted), _latest(d)
        if isinstance(report, list):
            report = {"entries": report}
        if not report:
            continue
        ports = {p.get("port"): p for p in latest.get("ports") or []}
        near = defaultdict(list)
        for n in latest.get("neighbors") or []:
            near[n.get("port")].append(n)
        managed = peers.managed(d)
        for e in report.get("entries") or []:
            if not isinstance(e, dict):
                continue
            port = ports.get(e.get("port"))
            if e.get("port") and port is None:
                take(d, e.get("mac"), e.get("ip"), e.get("name"))
                continue
            how, behind = explain(port or {}, e, near[e.get("port")], managed)
            take(
                d,
                e.get("mac"),
                e.get("ip"),
                e.get("name"),
                kind="wired",
                port=e.get("port"),
                how=how,
                vlan=tag(e.get("vlan")),
                detail=behind,
            )
    for d in run(
        c,
        """SELECT d.id,d.tenant,d.site,d.latest,h.encrypted FROM esxi_hosts h
        JOIN devices d ON d.id=h.device
        WHERE (d.due>0 AND d.due+60>=:t) OR (d.due=0 AND h.stamp>=:t-600)""",
        t=t,
    ):
        for vm in (read(d.encrypted) or {}).get("vms") or []:
            for nic in vm.get("nics") or [] if vm.get("power") == "on" else []:
                if not nic.get("connected"):
                    continue
                ips = [a for a in map(address, nic.get("ips") or []) if a]
                take(
                    d,
                    nic.get("mac"),
                    next((a for a in ips if ":" not in a), ips[0] if ips else None),
                    vm.get("name"),
                    kind="virtual",
                    port=nic.get("switch"),
                    how="virtual",
                    vlan=tag(nic.get("vlan")),
                    detail=_words(nic.get("portgroup")),
                )
    names: dict[str, dict] = {}
    for d in run(
        c,
        """SELECT d.id,d.tenant,d.site,d.latest,a.ap_id,a.encrypted FROM ap_reports a
        JOIN devices d ON d.id=a.device
        WHERE (d.due>0 AND d.due+60>=:t) OR (d.due=0 AND a.stamp>=:t-600)""",
        t=t,
    ):
        if d.id not in names:
            points = _latest(d).get("access_points") or []
            names[d.id] = {p.get("id"): p.get("name") for p in points}
        for s in (read(d.encrypted) or {}).get("clients") or []:
            take(
                d,
                s.get("mac"),
                s.get("ip"),
                s.get("hostname"),
                kind="wireless",
                port=names[d.id].get(d.ap_id) or "Access point",
                how="wireless",
                vlan=None,
                detail=_words(s.get("ssid")),
            )
    _names(c, found, t)
    return found


def _names(c, found, t):
    """Fill in IP addresses and names from DHCP where no report has them."""
    import ipam

    for x in ipam._leases(c, t, current=True):
        item = found.get((x["tenant"], x["site"], x["mac"]))
        if item:
            if not item["ips"]:
                item["ips"].add(x["ip"])
            if x["hostname"] and not item["names"]:
                item["names"].append(x["hostname"])
    for r in run(
        c,
        """SELECT tenant,site,mac,ip,hostname FROM firewall_leases
        WHERE state<>'release' AND last_seen>=:cut ORDER BY last_seen DESC""",
        cut=t - DAY,
    ):
        item = found.get((r.tenant, r.site, mac_text(r.mac)))
        if item:
            if not item["ips"] and address(r.ip):
                item["ips"].add(address(r.ip))
            if r.hostname and not item["names"]:
                item["names"].append(_words(r.hostname))


def best(places, held=None):
    """The place closest to the client. A machine on a host wins over its switch port,
    and so does a station over the port of its access point. The known place wins a tie,
    so a client does not seem to move between two equal reports."""
    order = {"virtual": 0, "wireless": 1, "wired": 2}

    def key(p):
        same = held and (p["device"], p["port"]) == (held["device"], held["port"])
        return RANK[p["how"]], order[p["kind"]], not same, p["device"], p["port"]

    return min(places, key=key)


# ------------------------------------------------------------------ the worker


def _ip_order(ip):
    return ":" in ip, ipaddress.ip_address(ip)


def work(t=None):
    """One round: every client's place, every organization."""
    import dbfailover

    if dbfailover.mode() != "primary":
        return
    t = t or now()
    # Read first: it opens its own connection, which SQLite refuses during a write.
    keep = history.seconds("places")
    with db.engine.connect() as c:
        found = sightings(c, t)
        sites = {(r.tenant, r.name) for r in run(c, "SELECT tenant,name FROM sites")}
    with db.engine.begin() as c:
        # Two workers must not open the same stay twice.
        if c.dialect.name == "postgresql":
            run(c, "SELECT pg_advisory_xact_lock(:k)", k=LOCK)
        known = {r.id for r in run(c, "SELECT id FROM devices")}
        for item in found.values():
            item["places"] = [p for p in item["places"] if p["device"] in known]
        _keep(c, {k: v for k, v in found.items() if k[:2] in sites}, t)
        run(
            c,
            "DELETE FROM client_places WHERE last_seen<:cut",
            cut=t - keep,
        )


def _keep(c, found, t):
    from sqlalchemy import text

    held = {}
    for r in run(
        c,
        "SELECT * FROM client_places WHERE last_seen>=:cut ORDER BY since",
        cut=t - GAP,
    ).mappings():
        held[r["tenant"], r["site"], r["mac"]] = dict(r)
    new, grown = [], []
    for key, item in found.items():
        if not item["places"]:
            continue
        old = held.get(key)
        place = dict(best(item["places"], old))
        if old and old["since"] >= t:
            continue
        if (
            RANK[place["how"]] >= BEYOND
            and old
            and RANK[old["how"]] < BEYOND
            and old["last_seen"] > t - SETTLE
        ):
            continue  # its switch is not reporting, or an uplink still remembers it
        if place["vlan"] is None:  # a controller does not say; the switches know
            place["vlan"] = next((p["vlan"] for p in item["places"] if p["vlan"]), None)
        ips, names = item["ips"], item["names"]
        ip = (
            old["ip"]
            if old and old["ip"] in ips
            else min(ips, key=_ip_order)
            if ips
            else None
        )
        name = old["name"] if old and old["name"] in names else next(iter(names), None)
        if old:
            same = (old["kind"], old["device"], old["port"]) == (
                place["kind"],
                place["device"],
                place["port"],
            )
            # Only a different answer is a change. No answer is not.
            for field, value in (("vlan", place["vlan"]), ("ip", ip)):
                same = same and (
                    value is None or old[field] is None or value == old[field]
                )
            if same:
                row = {
                    **old,
                    "t": t,
                    "how": place["how"],
                    "vlan": place["vlan"] or old["vlan"],
                    "ip": ip or old["ip"],
                    "name": name or old["name"],
                    "detail": place["detail"] or old["detail"],
                }
                if old["last_seen"] <= t - WRITE or any(
                    row[k] != old[k] for k in ("how", "vlan", "ip", "name", "detail")
                ):
                    grown.append(row)
                continue
        tenant, site, mac = key
        new.append(
            dict(place, tenant=tenant, site=site, mac=mac, ip=ip, name=name, t=t)
        )
    if new:
        c.execute(
            text(
                """INSERT INTO client_places(tenant,site,mac,since,last_seen,device,kind,port,how,vlan,ip,name,detail)
                VALUES(:tenant,:site,:mac,:t,:t,:device,:kind,:port,:how,:vlan,:ip,:name,:detail)
                ON CONFLICT(tenant,site,mac,since) DO NOTHING"""
            ),
            new,
        )
    if grown:
        c.execute(
            text(
                """UPDATE client_places SET last_seen=:t,how=:how,vlan=:vlan,ip=:ip,name=:name,
                detail=:detail WHERE tenant=:tenant AND site=:site AND mac=:mac AND since=:since"""
            ),
            grown,
        )


async def worker():
    while True:
        try:
            await asyncio.to_thread(work)
        except Exception:
            LOG.exception("Recording where clients are failed.")
        await asyncio.sleep(EVERY)


# ------------------------------------------------------------------ the question


class Query(BaseModel):
    q: str = Field(min_length=1, max_length=120)
    limit: int = Field(default=CLIENTS, ge=1, le=CLIENTS)


def parse(q) -> dict:
    """What a person typed: a VLAN, an address, a network, part of a MAC, or a name."""
    text = " ".join(q.split())
    match = re.fullmatch(r"(?i)(?:(?:vlan|vl)[\s.#-]*)?(\d{1,4})", text)
    if match and tag(match[1]):
        return {"kind": "vlan", "text": text, "vlan": int(match[1])}
    # Before the MAC: 192.168.100.200 has twelve digits too.
    try:
        ip = str(ipaddress.ip_address(text))
        return {"kind": "ip", "text": ip, "ip": ip}
    except ValueError:
        pass
    mac = mac_text(text) if re.fullmatch(r"[0-9a-fA-F.:\s-]{12,17}", text) else None
    if mac:
        return {"kind": "mac", "text": mac, "mac": mac}
    if "/" in text:
        try:
            net = ipaddress.ip_network(text, strict=False)
            return {"kind": "network", "text": str(net), "net": net}
        except ValueError:
            pass
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){1,2}\.?|\d{1,3}\.", text):
        return {"kind": "network", "text": text, "start": text}
    flat = re.sub(r"[.:\s-]", "", text.lower())
    part = re.fullmatch(r"[0-9a-f]+", flat) and len(flat) <= 12
    if part and len(flat) >= (4 if flat != text.lower() else 6):
        return {"kind": "part", "text": text, "part": flat}
    return {"kind": "name", "text": text}


def _like(text):
    """A LIKE pattern for text anywhere in a value."""
    return "%" + re.sub(r"([\\%_])", r"\\\1", text.lower()) + "%"


def _condition(ask, columns):
    """SQL and parameters for the columns a table has (mac, ip, name, vlan), or None."""
    kind = ask["kind"]
    any_of, params = [], {}
    if kind == "vlan" and "vlan" in columns:
        any_of.append(f"{columns['vlan']}=:vlan")
        params["vlan"] = ask["vlan"]
    if kind == "mac" and "mac" in columns:
        any_of.append(f"{columns['mac']}=:mac")
        params["mac"] = ask["mac"]
    if kind == "part" and "mac" in columns:
        any_of.append(f"REPLACE({columns['mac']},':','') LIKE :part")
        params["part"] = f"%{ask['part']}%"
    if kind == "ip" and "ip" in columns:
        any_of.append(f"{columns['ip']}=:ip")
        params["ip"] = ask["ip"]
    if kind == "network" and "ip" in columns:
        start = ask.get("start")
        if start is None:
            # Whole octets narrow it in SQL; _inside checks the rest.
            net = ask["net"]
            whole = min(3, net.prefixlen // 8) if net.version == 4 else 0
            octets = str(net.network_address).split(".")[:whole]
            start = "".join(o + "." for o in octets)
        any_of.append(f"{columns['ip']} LIKE :start")
        params["start"] = start + "%"
    if kind in ("name", "part") and "name" in columns:
        any_of.append(f"LOWER({columns['name']}) LIKE :name ESCAPE '\\'")
        params["name"] = _like(ask["text"])
    return (f"({' OR '.join(any_of)})", params) if any_of else (None, {})


def _inside(ask, ip):
    """Whether an address is in the network asked for. Everything is, for other questions."""
    if not ask.get("net") or not ip:
        return True
    try:
        return ipaddress.ip_address(ip) in ask["net"]
    except ValueError:
        return False


# ------------------------------------------------------------------ the answer

WHERE = "tenant=:tenant AND (:scope='' OR site=:scope)"
SHOWN = (
    "device",
    "kind",
    "port",
    "how",
    "vlan",
    "ip",
    "name",
    "detail",
    "since",
    "last_seen",
)


def _now(table="client_places"):
    """The client's newest stay, and still reported: where it is now."""
    return f"""{table}.last_seen>=:live AND NOT EXISTS(SELECT 1 FROM client_places newer
    WHERE newer.tenant={table}.tenant AND newer.site={table}.site
    AND newer.mac={table}.mac AND newer.since>{table}.since)"""


def _matching(c, ask, who, t):
    """(site, MAC) -> newest time a record matched, from everything that names a client."""
    keys: dict[tuple, int] = {}

    def add(site, mac, seen, ip=None):
        mac = mac_text(mac)
        if mac and _inside(ask, ip):
            keys[site, mac] = max(keys.get((site, mac), 0), seen or 0)

    def look(table, columns, seen="last_seen"):
        where, params = _condition(ask, columns)
        if not where:
            return []
        return run(
            c,
            f"""SELECT site,{columns["mac"]} AS mac,{columns.get("ip", "NULL")} AS ip,
            {seen} AS seen FROM {table} WHERE {WHERE} AND {where}""",
            **who,
            **params,
        ).all()

    every = {"mac": "mac", "ip": "ip"}
    for r in (
        *look("client_places", {**every, "name": "name", "vlan": "vlan"}),
        *look("client_identities", {**every, "name": "hostname"}),
        *look("firewall_leases", {**every, "name": "hostname"}),
        *look("client_aliases", {"mac": "mac", "name": "name"}, "0"),
        *look("ip_sightings", {**every, "name": "name"}),
        *look("ip_sightings", {"mac": "other", "ip": "ip"}, "other_seen"),
    ):
        add(r.site, r.mac, r.seen, r.ip)
    # A DNS name or a note names an address; the client is whoever uses it.
    for table in ("client_dns_names", "ipam_addresses"):
        where, params = _condition(ask, {"name": "name"})
        if not where:
            continue
        for r in run(
            c,
            f"""SELECT p.site,p.mac,p.last_seen FROM client_places p JOIN
            (SELECT DISTINCT site,ip FROM {table} WHERE {WHERE} AND {where}) n
            ON n.site=p.site AND n.ip=p.ip WHERE p.tenant=:tenant AND {_now("p")}""",
            live=t - LIVE,
            **who,
            **params,
        ):
            add(r.site, r.mac, r.last_seen)
    return keys


def _matches(ask, row):
    """Whether a stay is itself what was asked for, not only its client."""
    kind = ask["kind"]
    if kind == "ip":
        return row["ip"] == ask["ip"]
    if kind == "network":
        if ask.get("net"):
            return bool(row["ip"]) and _inside(ask, row["ip"])
        return (row["ip"] or "").startswith(ask["start"])
    if kind == "vlan":
        return row["vlan"] == ask["vlan"]
    return True


def _clients(c, ask, who, t, limit):
    keys = _matching(c, ask, who, t)
    # Who fits right now comes first, so a cut list loses the oldest.
    where, params = _condition(
        ask, {"mac": "mac", "ip": "ip", "name": "name", "vlan": "vlan"}
    )
    live = {
        (r.site, r.mac)
        for r in run(
            c,
            f"SELECT site,mac,ip FROM client_places WHERE {WHERE} AND {_now()} AND {where}",
            live=t - LIVE,
            **who,
            **params,
        )
        if _inside(ask, r.ip)
    }
    order = sorted(keys, key=lambda k: (k not in live, -keys[k], k))
    devices = {
        r.id: r.name
        for r in run(c, f"SELECT id,name FROM devices WHERE {WHERE}", **who)
    }
    out = []
    for site, mac in order[:limit]:
        own = {"tenant": who["tenant"], "s": site, "m": mac}
        mine = "tenant=:tenant AND site=:s AND mac=:m"
        rows = {
            r["since"]: r
            for sql, extra in (
                (f"{mine} ORDER BY since DESC LIMIT {STAYS + 1}", {}),
                # What was asked for can lie further back than the newest stays.
                (f"{mine} AND {where} ORDER BY since DESC LIMIT {STAYS}", params),
            )
            for r in run(
                c, f"SELECT * FROM client_places WHERE {sql}", **own, **extra
            ).mappings()
        }
        stays = [
            {
                **{k: rows[at][k] for k in SHOWN},
                "device_name": devices.get(rows[at]["device"]),
                "current": False,
                "match": _matches(ask, rows[at]),
            }
            for at in sorted(rows, reverse=True)
        ]
        more = len(stays) > STAYS
        if stays:
            stays[0]["current"] = stays[0]["last_seen"] >= t - LIVE
        identity = (
            run(
                c,
                f"""SELECT ip,hostname,os,category,state,expires,first_seen,last_seen
                FROM client_identities WHERE {mine}""",
                **own,
            )
            .mappings()
            .first()
        )
        lease = (
            run(
                c,
                f"""SELECT ip,hostname,state,first_seen,last_seen FROM firewall_leases
                WHERE {mine} ORDER BY last_seen DESC LIMIT 1""",
                **own,
            )
            .mappings()
            .first()
        )
        known = dict(identity or lease or {})
        ip = (stays[0]["ip"] if stays else None) or known.get("ip")
        dns = [
            r.name
            for r in run(
                c,
                """SELECT name FROM client_dns_names WHERE tenant=:tenant AND site=:s
                AND ip=:ip ORDER BY LENGTH(name),name LIMIT 3""",
                tenant=who["tenant"],
                s=site,
                ip=ip or "",
            )
        ]
        newest = stays[0] if stays else {}
        out.append(
            {
                "site": site,
                "mac": mac,
                "ip": ip,
                "name": newest.get("name") or known.get("hostname"),
                "nickname": run(
                    c, f"SELECT name FROM client_aliases WHERE {mine}", **own
                ).scalar(),
                "dns": dns,
                "os": known.get("os"),
                "category": known.get("category"),
                "current": bool(stays and stays[0]["current"]),
                "match_now": (site, mac) in live,
                "last_seen": max(
                    newest.get("last_seen") or 0, known.get("last_seen") or 0
                )
                or keys[site, mac]
                or None,
                "lease": {k: known.get(k) for k in ("ip", "state", "last_seen")}
                if known.get("ip")
                else None,
                "stays": stays,
                "more": more,
            }
        )
    return out, len(keys)


def _devices(c, ask, who):
    where, params = _condition(ask, {"ip": "address", "name": "name"})
    if ask["kind"] == "vlan":
        where, params = (
            "LOWER(name) LIKE :name ESCAPE '\\'",
            {"name": _like(ask["text"])},
        )
    if not where:
        return []
    return [
        dict(r)
        for r in run(
            c,
            f"""SELECT id,name,address,site,platform FROM devices
            WHERE {WHERE} AND {where} ORDER BY name LIMIT 200""",
            **who,
            **params,
        ).mappings()
        if ask["kind"] != "network" or _inside(ask, address(r["address"]) or "::")
    ][:30]


def _subnets(c, ask, who):
    """Subnets that hold the address or carry the VLAN, narrowest first."""
    out = []
    for r in run(
        c,
        f"""SELECT id,site,prefix,name,vlan,gateway,found FROM ipam_subnets
        WHERE {WHERE} AND hidden=0""",
        **who,
    ).mappings():
        found = json.loads(r["found"] or "{}")
        item = {
            "id": r["id"],
            "site": r["site"],
            "prefix": r["prefix"],
            **{k: r[k] or found.get(k) for k in ("name", "vlan", "gateway")},
        }
        net = ipaddress.ip_network(r["prefix"])
        if ask["kind"] == "ip":
            ip = ipaddress.ip_address(ask["ip"])
            fits = ip.version == 4 and ip in net
        elif ask["kind"] == "vlan":
            fits = item["vlan"] == ask["vlan"]
        elif ask["kind"] == "network" and ask.get("net"):
            fits = ask["net"].version == 4 and net.overlaps(ask["net"])
        elif ask["kind"] == "network":
            fits = r["prefix"].startswith(ask["start"])
        else:
            fits = ask["text"].lower() in (item["name"] or "").lower()
        if fits:
            out.append((net.prefixlen, item))
    out.sort(key=lambda x: (x[1]["site"], -x[0], x[1]["prefix"]))
    return [item for _, item in out[:30]]


def _vlan(c, ask, who, t):
    """Per site: the switches that carry the VLAN on access ports, and its clients."""
    sites: dict[str, dict] = {}

    def at(site):
        return sites.setdefault(
            site,
            {"site": site, "names": [], "devices": [], "clients": 0, "earlier": 0},
        )

    for d in run(
        c, f"SELECT id,name,site,latest FROM devices WHERE {WHERE} ORDER BY name", **who
    ):
        latest = _latest(d)
        ports = [
            p["port"]
            for p in latest.get("ports") or []
            if p.get("port") and tag(p.get("vlan")) == ask["vlan"]
        ]
        if ports:
            at(d.site)["devices"].append(
                {
                    "id": d.id,
                    "name": d.name,
                    "ports": len(ports),
                    "first": ports[:6],
                }
            )
        for v in latest.get("vlans") or []:
            if isinstance(v, dict) and tag(v.get("id")) == ask["vlan"]:
                name = _words(v.get("name"), 64)
                if name and name not in at(d.site)["names"]:
                    at(d.site)["names"].append(name)
    for r in run(
        c,
        f"""SELECT site,COUNT(DISTINCT mac) AS every,
        COUNT(DISTINCT CASE WHEN {_now()} THEN mac END) AS live
        FROM client_places WHERE {WHERE} AND vlan=:v GROUP BY site""",
        live=t - LIVE,
        v=ask["vlan"],
        **who,
    ):
        at(r.site).update(clients=r.live, earlier=r.every - r.live)
    return [sites[k] for k in sorted(sites)]


def search(user, data: Query):
    """Everything that fits what was typed, in every site the person may see."""
    from tenancy import require_clients

    require_clients(user)
    ask = parse(data.q)
    who = {"tenant": user["tenant"], "scope": user["scope"] or ""}
    admin = user["role"] == "admin"
    t = now()
    out = {
        "kind": {"part": "mac"}.get(ask["kind"], ask["kind"]),
        "text": ask["text"],
        "exact": ask["kind"] in ("mac", "ip", "vlan"),
        "clients": None,
        "total": 0,
        "vlans": [],
        "days": round(history.seconds("places") / DAY),
        "generated": t,
    }
    if len(ask["text"]) < 2 and ask["kind"] != "vlan":
        return {**out, "clients": [], "devices": [], "subnets": [], "short": True}
    with db.engine.connect() as c:
        if admin:
            out["clients"], out["total"] = _clients(c, ask, who, t, data.limit)
        out["devices"] = _devices(c, ask, who)
        out["subnets"] = _subnets(c, ask, who)
        if ask["kind"] == "vlan":
            out["vlans"] = _vlan(c, ask, who, t)
        out["notes"] = (
            [
                dict(r)
                for r in run(
                    c,
                    f"SELECT site,ip,name,note FROM ipam_addresses WHERE {WHERE} AND ip=:ip",
                    ip=ask["ip"],
                    **who,
                ).mappings()
            ]
            if ask["kind"] == "ip"
            else []
        )
        out["recorded"] = run(
            c, f"SELECT MIN(since) FROM client_places WHERE {WHERE}", **who
        ).scalar()
    return out
