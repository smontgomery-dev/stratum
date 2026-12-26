"""Security › DHCP and ARP from a connector's own network port (lan_watch.py there).

A connector on a site's network hears what every client there hears. It needs no syslog
from a switch and no password. ``accept_from_site`` keeps its last report and gives the
DHCP servers to lan_threats at once. ``feed`` adds the ARP answers to the tables that
lan_threats.compare reads every five minutes, and lan_switches reads the switches.

A port shows only its own VLANs. ``coverage`` says for every VLAN of a site whether a
connector hears it, whether at least switches or the gateway report addresses there, or
whether nothing does.
"""

from __future__ import annotations

import ipaddress
import json
from collections import defaultdict
from types import SimpleNamespace
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

import lan_threats
from client_identity import ip_text, mac_text
from db import now, run

HOUR = 3600
DAY = 86400
FRESH = 900  # a report this old still counts: the connector sends one every 5 minutes
ADDRESSES = 256  # lan_watch.ADDRESSES

Words = Annotated[str, Field(max_length=100)]
Tag = Annotated[int, Field(ge=1, le=4094)]


class _Part(BaseModel):
    model_config = ConfigDict(strict=True, extra="ignore")


class Card(_Part):
    name: Annotated[str, Field(max_length=64)]
    mac: Annotated[str, Field(max_length=17)]
    places: list[tuple[Tag | None, Words, Words | None]] = Field(max_length=64)


class Server(_Part):
    ip: Annotated[str, Field(max_length=15)]
    mac: Annotated[str, Field(max_length=17)] | None
    vlan: Tag | None
    at: int
    answered: bool
    router: Annotated[str, Field(max_length=15)] | None
    dns: list[Annotated[str, Field(max_length=15)]] = Field(max_length=3)
    clients: list[Annotated[str, Field(max_length=17)]] = Field(max_length=50)


class Switch(_Part):
    via: Literal["LLDP", "CDP", "STP"]
    card: Annotated[str, Field(max_length=64)]
    mac: Annotated[str, Field(max_length=17)] | None = None
    root: Annotated[str, Field(max_length=17)] | None = None
    name: Words | None = None
    model: Words | None = None
    port: Words | None = None
    ip: Annotated[str, Field(max_length=15)] | None = None
    vlan: Annotated[int, Field(ge=0, le=65535)] | None = None
    tag: Tag | None = None
    roles: list[Annotated[str, Field(max_length=20)]] = Field(default=[], max_length=8)


class Report(_Part):
    code: Annotated[str, Field(pattern=r"^[a-z_]{1,20}$")]
    at: int = 0
    cards: list[Card] = Field(default=[], max_length=8)
    vlans: list[tuple[Words, Tag | None]] = Field(default=[], max_length=200)
    servers: list[Server] = Field(default=[], max_length=100)
    pairs: list[tuple[Words, Words, Tag | None]] = Field(default=[], max_length=2000)
    switches: list[Switch] = Field(default=[], max_length=50)
    lost: int = 0


# ------------------------------------------------------------------ the connector


def config(c, remote):
    """What this connector is told to watch (connector_hub.site_config)."""
    where = {"t": remote["tenant"], "s": remote["site"]}
    vlans = []
    for r in run(
        c,
        "SELECT prefix,vlan,found FROM ipam_subnets WHERE tenant=:t AND site=:s AND hidden=0",
        **where,
    ):
        vlan = r.vlan or json.loads(r.found or "{}").get("vlan")
        if vlan and 1 <= vlan <= 4094:
            vlans.append((ipaddress.ip_network(r.prefix), vlan))
    found = lan_threats._protected(c, where["t"], where["s"])
    held = found.get((where["t"], where["s"]), {})
    # Gateways first, where there are more than fit.
    ips = sorted(held, key=lambda ip: (held[ip][0] != "gateway", ip))[:ADDRESSES]
    asked = run(
        c, "SELECT ask FROM lan_watch_sites WHERE tenant=:t AND site=:s", **where
    ).scalar()
    return {
        "ask": asked != 0,
        "addresses": [
            [ip, next((v for net, v in vlans if ipaddress.ip_address(ip) in net), None)]
            for ip in ips
        ],
    }


def accept_from_site(c, remote, payload, t=None):
    """Keep a connector's report. What does not fit is dropped, because a refusal would
    make the connector send it again."""
    if payload is None:
        return
    try:
        report = Report.model_validate_json(json.dumps(payload))
    except (ValidationError, ValueError):
        return
    t = t or now()
    run(
        c,
        """INSERT INTO lan_watch(connector,code,report,updated) VALUES(:i,:code,:r,:t)
        ON CONFLICT(connector) DO UPDATE SET code=excluded.code,report=excluded.report,
        updated=excluded.updated""",
        i=remote["id"],
        code=report.code,
        r=report.model_dump_json(),
        t=t,
    )
    if report.code != "listening" or not report.servers:
        return
    from suspicious import VIRTUAL_MAC

    tenant, site = remote["tenant"], remote["site"]
    rows = lan_threats._sources(c, tenant, site)
    bound = lan_threats._bound(c, tenant, site)
    for x in report.servers:
        ip, mac = ip_text(x.ip), mac_text(x.mac)
        if not ip:
            continue
        # Its clock may be wrong, so only how long ago it was counts.
        seen = t - min(max(0, report.at - x.at), HOUR)
        if x.clients:
            packets = [{"server": ip, "mac": m} for m in map(mac_text, x.clients) if m]
            lan_threats.heard(c, tenant, site, packets, seen)
            rows = lan_threats._sources(c, tenant, site)
        if not x.answered:
            continue
        if VIRTUAL_MAC.match(bound.get((site, ip)) or ""):
            mac = None  # a router pair answers DHCP from the router's own MAC address
        facts = {"via": remote.get("name"), "vlan": x.vlan, "router": x.router, "dns": x.dns}  # fmt: skip
        lan_threats._note(c, rows, tenant, site, ip, mac, "box", seen, facts)


def _reports(c, t, tenant="", site=""):
    """(connector row, report) of every connector that listens now."""
    for r in run(
        c,
        """SELECT s.id,s.tenant,s.site,s.name,w.report FROM lan_watch w
        JOIN site_connectors s ON s.id=w.connector WHERE s.revoked IS NULL
        AND w.code='listening' AND w.updated>=:cut
        AND (:t='' OR s.tenant=:t) AND (:s='' OR s.site=:s)""",
        cut=t - FRESH,
        t=tenant,
        s=site,
    ):
        yield r, json.loads(r.report)


def feed(c, table, t):
    """Add the ARP answers that connectors heard to this round's table. Returns the
    sites that have such a report."""
    sites = set()
    for r, report in _reports(c, t):
        sites.add((r.tenant, r.site))
        row = SimpleNamespace(tenant=r.tenant, site=r.site)
        for ip, mac, _ in report["pairs"]:
            if (ip := ip_text(ip)) and (mac := mac_text(mac)):
                table.add(row, ip, mac, "box")
    return sites


# ------------------------------------------------------------------ the page


def boxes(c, tenant, site, t):
    out = []
    for r in run(
        c,
        """SELECT s.id,s.site,s.name,s.last_seen,w.code,w.report,w.updated FROM site_connectors s
        LEFT JOIN lan_watch w ON w.connector=s.id WHERE s.tenant=:t AND (:s='' OR s.site=:s)
        AND s.revoked IS NULL AND s.certificate IS NOT NULL ORDER BY s.site,s.name""",
        t=tenant,
        s=site,
    ):
        report = json.loads(r.report or "{}")
        fresh = bool(r.updated and r.updated >= t - FRESH)
        out.append(
            {
                "id": r.id,
                "site": r.site,
                "name": r.name,
                # None: it never said anything, so it runs an older version.
                "code": None if not r.updated else r.code if fresh else "silent",
                "updated": r.updated,
                "cards": [x["name"] for x in report.get("cards", [])],
                "neighbor": next(
                    (
                        {"name": x["name"], "port": x["port"]}
                        for x in report.get("switches", [])
                        if x["via"] != "STP" and x["name"]
                    ),
                    None,
                ),
            }
        )
    return out


def coverage(c, tenant, site, t):
    """Every VLAN of each site with a connector: does one hear it?"""
    heard: dict[str, dict] = {}
    for r, report in _reports(c, t, tenant, site):
        at = heard.setdefault(r.site, {"tags": set(), "nets": [], "ips": []})
        at["tags"] |= {tag for _, tag in report["vlans"] if tag}
        # The untagged VLAN of the port, as the switch names it.
        at["tags"] |= {x["vlan"] for x in report["switches"] if x.get("vlan")}
        for card in report["cards"]:
            for _, ip, mask in card["places"]:
                if mask:
                    at["nets"].append(ipaddress.ip_network(f"{ip}/{mask}", strict=False))  # fmt: skip
        at["ips"] += [ipaddress.ip_address(i) for i, _, _ in report["pairs"] if ip_text(i)]  # fmt: skip
    if not heard:
        return []
    params = {"t": tenant, "s": site}
    seen = defaultdict(list)
    for r in run(
        c,
        """SELECT site,ip FROM ip_sightings WHERE tenant=:t AND (:s='' OR site=:s)
        AND source IN ('wired','wireless') AND last_seen>=:cut""",
        cut=t - HOUR,
        **params,
    ):
        seen[r.site].append(ipaddress.ip_address(r.ip))
    # The VLAN of a subnet without a number, from the clients in it.
    used: dict[tuple, list] = defaultdict(list)
    for r in run(
        c,
        """SELECT DISTINCT site,vlan,ip FROM client_places WHERE tenant=:t
        AND (:s='' OR site=:s) AND vlan IS NOT NULL AND last_seen>=:cut""",
        cut=t - DAY,
        **params,
    ):
        if r.site in heard:
            ips = used[r.site, r.vlan]
            if ip := ip_text(r.ip):
                ips.append(ipaddress.ip_address(ip))
    out, named = [], set()
    for r in run(
        c,
        """SELECT site,prefix,name,vlan,found FROM ipam_subnets WHERE tenant=:t
        AND (:s='' OR site=:s) AND hidden=0 ORDER BY site,prefix""",
        **params,
    ):
        if r.site not in heard:
            continue
        at, net = heard[r.site], ipaddress.ip_network(r.prefix)
        vlan = r.vlan or json.loads(r.found or "{}").get("vlan")
        vlan = vlan or next(
            (
                v
                for (name, v), ips in used.items()
                if name == r.site and any(ip in net for ip in ips)
            ),
            None,
        )
        named.add((r.site, vlan))
        direct = (
            vlan in at["tags"]
            or any(net.overlaps(n) for n in at["nets"])
            or any(ip in net for ip in at["ips"])
        )
        sees = "box" if direct else "tables" if any(ip in net for ip in seen[r.site]) else "no"  # fmt: skip
        out.append({"site": r.site, "vlan": vlan, "name": r.name, "prefix": r.prefix, "sees": sees})  # fmt: skip
    # VLANs with clients in them, but without a subnet that Stratum knows.
    for name, vlan in used:
        if (name, vlan) not in named:
            sees = "box" if vlan in heard[name]["tags"] else "no"
            out.append({"site": name, "vlan": vlan, "name": None, "prefix": None, "sees": sees})  # fmt: skip
    order = {"no": 0, "tables": 1, "box": 2}
    out.sort(key=lambda x: (x["site"], order[x["sees"]], x["vlan"] or 0))
    return out[:1000]


def quiet(c, tenant, site):
    """Sites where connectors only listen."""
    return [
        r.site
        for r in run(
            c,
            """SELECT site FROM lan_watch_sites WHERE tenant=:t AND (:s='' OR site=:s)
            AND ask=0 ORDER BY site""",
            t=tenant,
            s=site,
        )
    ]


class Settings(BaseModel):
    site: str = Field(min_length=1, max_length=80)
    ask: bool


def save(user, data: Settings):
    import db
    import ipam
    from tenancy import audit

    with db.engine.begin() as c:
        ipam._change(c, user, data.site)
        run(
            c,
            """INSERT INTO lan_watch_sites(tenant,site,ask,updated,actor)
            VALUES(:t,:s,:v,:n,:a) ON CONFLICT(tenant,site) DO UPDATE SET ask=excluded.ask,
            updated=excluded.updated,actor=excluded.actor""",
            t=user["tenant"],
            s=data.site,
            v=int(data.ask),
            n=now(),
            a=user["name"],
        )
        what = "let the Stratum Sensor ask for DHCP servers" if data.ask else "let the Stratum Sensor only listen"  # fmt: skip
        audit(c, user, what, data.site, data.site)
    return True
