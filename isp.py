"""Which internet provider serves each site, from the site's public address.

The address comes from the site itself: its firewall reports it (wan.py) or its
connector learns it with a DNS question (site_probe.public_address). The provider is
found in the IPtoASN table (https://iptoasn.com, public domain): the worker downloads
the whole table and looks the addresses up here, so no address of a site is sent
anywhere. PeeringDB then gives the provider's website and status page; it is asked
with the network number (ASN) alone.

``STRATUM_ISP_LOOKUP=0`` turns both downloads off. The name a firewall reports is
shown either way.
"""

from __future__ import annotations

import base64
import gzip
import io
import ipaddress
import logging
import os
from bisect import bisect_right
from urllib.parse import urlsplit

import httpx

import db
import provider_logo
import threat_intel
import wan
from db import now, run

LOG = logging.getLogger(__name__)
TABLE_URL = "https://iptoasn.com/data/ip2asn-v4.tsv.gz"
TABLE_V6_URL = "https://iptoasn.com/data/ip2asn-v6.tsv.gz"
PEERING_URL = "https://www.peeringdb.com/api/net"
PEERING_ORG = "https://www.peeringdb.com/api/org"
FRESH = 7 * 86400  # an address is looked up again after a week
RETRY = 6 * 3600  # between downloads for addresses that are known already
SOON = 900  # and for new ones, which show no provider until then
FORGET = 90 * 86400
TOUCH = 300
MAX_TABLE = 200 * 1024 * 1024
STATE = "isp:table"
AGENT = {"User-Agent": "network-console/1.0"}
KINDS = {
    "Cable/DSL/ISP": "Cable, DSL or fiber provider",
    "NSP": "Network service provider",
    "Content": "Content network",
    "Enterprise": "Enterprise network",
}


def enabled():
    return os.getenv("STRATUM_ISP_LOOKUP", "1") != "0"


# ------------------------------------------------------------------ addresses


def observe(c, tenant, site, address, t):
    """Remember the public address a connector (or this server) goes out with."""
    found = wan.public(address) if isinstance(address, str) else None
    if found:
        _remember(c, tenant, site, found, "connector", t)


def _remember(c, tenant, site, address, source, t):
    key = {"t": tenant, "s": site, "a": address}
    row = run(
        c,
        "SELECT last_seen,source FROM site_isp WHERE tenant=:t AND site=:s AND address=:a",
        **key,
    ).first()
    # The connector's word counts at once: it says which line is in use.
    newly = source == "connector" and row and row.source != source
    if row and t - row.last_seen < TOUCH and not newly:
        return
    run(
        c,
        """INSERT INTO site_isp(tenant,site,address,source,first_seen,last_seen)
        VALUES(:t,:s,:a,:source,:now,:now) ON CONFLICT(tenant,site,address)
        DO UPDATE SET last_seen=excluded.last_seen,source=excluded.source""",
        source=source,
        now=t,
        **key,
    )


def gather(c, t):
    """Copy the public addresses firewalls reported lately into site_isp."""
    for r in run(
        c,
        """SELECT DISTINCT d.tenant,d.site,w.public_ip FROM wan_links w
        JOIN devices d ON d.id=w.device WHERE w.public_ip IS NOT NULL AND w.last_seen>:cut
        AND EXISTS(SELECT 1 FROM sites s WHERE s.tenant=d.tenant AND s.name=d.site)""",
        cut=t - 3600,
    ).all():
        _remember(c, r.tenant, r.site, r.public_ip, "firewall", t)
    run(c, "DELETE FROM site_isp WHERE last_seen<:cut", cut=t - FORGET)


# ------------------------------------------------------------------ the table


def lookup(lines, addresses):
    """{address: (asn, name, country, first, last)} from the table's lines.

    The addresses and the table are of one IP version.
    """
    wanted = sorted((int(ipaddress.ip_address(a)), a) for a in addresses)
    numbers = [n for n, _ in wanted]
    found = {}
    for line in lines:
        parts = line.rstrip("\n").split("\t")
        if len(parts) != 5:
            continue
        first, last, asn, country, name = parts
        try:
            low, high = (
                int(ipaddress.ip_address(first)),
                int(ipaddress.ip_address(last)),
            )
            asn = int(asn)
        except ValueError:
            continue
        at = bisect_right(numbers, low - 1)
        while at < len(numbers) and numbers[at] <= high:
            if asn:
                country = country if len(country) == 2 else ""
                found[wanted[at][1]] = (asn, name[:160], country, first, last)
            at += 1
        if len(found) == len(wanted):
            break
    return found


def adopt(c, t):
    """Give new addresses the provider of a known block they lie in.

    A line without a fixed address gets another one now and then, mostly from the same
    block. Its provider is then known without another download.
    """
    fresh = run(
        c,
        "SELECT DISTINCT address FROM site_isp WHERE resolved=0 AND last_seen>:cut",
        cut=t - 86400,
    ).all()
    if not fresh:
        return
    blocks = [
        (ipaddress.ip_address(r.range_start), ipaddress.ip_address(r.range_end), r)
        for r in run(
            c,
            """SELECT DISTINCT asn,name,country,range_start,range_end,resolved
            FROM site_isp WHERE asn IS NOT NULL AND range_start IS NOT NULL
            AND resolved>:old ORDER BY resolved DESC""",
            old=t - FRESH,
        )
    ]
    for r in fresh:
        ip = ipaddress.ip_address(r.address)
        for first, last, known in blocks:
            if first.version == ip.version and first <= ip <= last:
                # Due again when the block it came from is.
                _resolve(
                    c,
                    r.address,
                    known.resolved,
                    (known.asn, known.name, known.country, *known[3:5]),
                )
                break


def _resolve(c, address, t, found):
    run(
        c,
        """UPDATE site_isp SET resolved=:t,asn=:asn,name=:name,country=:country,
        range_start=:first,range_end=:last WHERE address=:a""",
        t=t,
        a=address,
        **dict(zip(("asn", "name", "country", "first", "last"), found, strict=True)),
    )


def due(c, t):
    """Addresses to look up now, or nothing while a download is not worth it."""
    rows = run(
        c,
        "SELECT DISTINCT address,resolved FROM site_isp WHERE last_seen>:cut AND resolved<:old",
        cut=t - 86400,
        old=t - FRESH,
    ).all()
    if not rows:
        return []
    wait = RETRY if all(r.resolved for r in rows) else SOON
    return [] if t - _stamp(c, STATE) < wait else sorted({r.address for r in rows})


def table(client, wanted):
    """The provider of each address, from the downloaded table of its IP version."""
    found = {}
    for version, setting, url in (
        (4, "STRATUM_IPTOASN_URL", TABLE_URL),
        (6, "STRATUM_IPTOASN_V6_URL", TABLE_V6_URL),
    ):
        some = [a for a in wanted if ipaddress.ip_address(a).version == version]
        if not some:
            continue
        answer = client.get(
            os.getenv(setting, url), headers=AGENT, follow_redirects=True
        )
        answer.raise_for_status()
        with gzip.GzipFile(fileobj=io.BytesIO(answer.content)) as packed:
            text = io.TextIOWrapper(packed, "utf-8", errors="replace")
            result = lookup(_bounded(text), some)
        found |= {a: result.get(a) for a in some}
    return found


def refresh(client):
    """One turn of the worker: resolve addresses, then ask about new providers."""
    t = now()
    with db.engine.begin() as c:
        gather(c, t)
        if not enabled():
            return
        adopt(c, t)
        wanted = due(c, t)
        if wanted:
            threat_intel._put(c, STATE, {"tried": t}, t)
    if wanted:
        found = table(client, wanted)
        with db.engine.begin() as c:
            for address in wanted:
                if found[address]:
                    _resolve(c, address, t, found[address])
                else:
                    # What was known stays when the table has no such address.
                    run(
                        c,
                        "UPDATE site_isp SET resolved=:t WHERE address=:a",
                        t=t,
                        a=address,
                    )
    networks(client, t)
    logos(client, t)


def _bounded(text):
    read = 0
    for line in text:
        read += len(line)
        if read > MAX_TABLE:
            raise ValueError("The provider table is larger than expected")
        yield line


def networks(client, t, limit=5):
    """Website and status page of up to `limit` providers not asked about for a week."""
    with db.engine.connect() as c:
        asns = [
            r.asn
            for r in run(
                c,
                "SELECT DISTINCT asn FROM site_isp WHERE asn IS NOT NULL AND last_seen>:cut ORDER BY asn",
                cut=t - 86400,
            )
        ]
        # Records from before there were logos are asked for again.
        asns = [
            a
            for a in asns
            if t - _stamp(c, f"isp:net:{a}") > FRESH
            or "logos" not in (threat_intel._get(c, f"isp:net:{a}")[0] or {})
        ][:limit]
    for asn in asns:
        try:
            answer = client.get(
                os.getenv("STRATUM_PEERINGDB_URL", PEERING_URL),
                params={"asn": asn},
                headers=AGENT,
            )
            # PeeringDB answers 404 for a network that is not registered there.
            rows = (
                []
                if answer.status_code == 404
                else answer.raise_for_status().json()["data"]
            )
            body = about(rows[0]) if rows else {}
            body["logos"] = _uploaded(client, rows[0]) if rows else []
        except (httpx.HTTPError, ValueError, KeyError, TypeError, IndexError) as exc:
            LOG.info("Provider details unavailable: %s", type(exc).__name__)
            return
        with db.engine.begin() as c:
            threat_intel._put(c, f"isp:net:{asn}", body, t)


def _uploaded(client, row):
    """Logos the provider put on its network and on its organization in PeeringDB."""
    found = [_link(row.get("logo"))]
    if not found[0] and isinstance(row.get("org_id"), int):
        answer = client.get(f"{PEERING_ORG}/{row['org_id']}", headers=AGENT)
        if answer.is_success:
            found = [_link(answer.json()["data"][0].get("logo"))]
    return [f for f in found if f]


def _registered(c, asn):
    """The network's name in the address table."""
    return run(
        c,
        "SELECT name FROM site_isp WHERE asn=:a ORDER BY resolved DESC LIMIT 1",
        a=asn,
    ).scalar()


def logos(client, t, limit=3):
    """Fetch the logo of up to `limit` providers that have none yet or an old one."""
    with db.engine.connect() as c:
        due = []
        for r in run(
            c,
            "SELECT DISTINCT asn FROM site_isp WHERE asn IS NOT NULL AND last_seen>:cut ORDER BY asn",
            cut=t - 86400,
        ).all():
            network, known = threat_intel._get(c, f"isp:net:{r.asn}")
            stored, at = threat_intel._get(c, f"isp:logo:{r.asn}")
            stored = stored or {}
            network = network or {}
            sites = provider_logo.websites(
                r.asn, network.get("website"), _registered(c, r.asn)
            )
            if stored.get("data"):
                wait = provider_logo.FRESH
            else:
                # A website learned since the last try is tried at once.
                wait = provider_logo.RETRY if stored.get("sites") == sites else 0
            # Without PeeringDB's answer a known brand still has its website.
            ready = known and "logos" in network or sites
            if ready and t - max(at, stored.get("tried", 0)) > wait:
                due.append((r.asn, network, stored, at, sites))
    for asn, network, stored, at, sites in due[:limit]:
        logo = provider_logo.find(client, network.get("logos") or [], sites)
        with db.engine.begin() as c:
            # The last good logo stays when the provider's website does not answer.
            body = logo or stored | {"tried": t, "sites": sites}
            threat_intel._put(c, f"isp:logo:{asn}", body, t if logo else at)


def logo(user, asn):
    """(media type, picture) for a provider of one of the caller's sites, or None."""
    with db.engine.connect() as c:
        mine = run(
            c,
            "SELECT 1 FROM site_isp WHERE tenant=:t AND (:s='' OR site=:s) AND asn=:a LIMIT 1",
            t=user["tenant"],
            s=user["scope"] or "",
            a=asn,
        ).first()
        stored = threat_intel._get(c, f"isp:logo:{asn}")[0] if mine else None
    if not stored or not stored.get("data"):
        return None
    return stored["type"], base64.b64decode(stored["data"])


def about(row):
    return {
        "name": str(row.get("name") or "")[:120],
        "website": _link(row.get("website")),
        "status_page": _link(row.get("status_dashboard")),
        "looking_glass": _link(row.get("looking_glass")),
        "type": str(row.get("info_type") or "")[:60],
    }


def _link(value):
    """A web address that is safe to offer as a link, or None."""
    value = str(value or "").strip()[:300]
    try:
        parts = urlsplit(value)
    except ValueError:
        return None
    return value if parts.scheme in ("http", "https") and parts.hostname else None


def _stamp(c, name):
    return threat_intel._get(c, name)[1]


# ------------------------------------------------------------------ reading


def current(c, tenant, scope=""):
    """{site: row of the address in use}.

    A site with a backup line has several addresses at once. The firewall's main
    link counts while it is up, then the address the connector goes out with.
    """
    main, dead = set(), set()
    for r in run(
        c,
        """SELECT d.site,w.public_ip,w.main,w.status FROM wan_links w
        JOIN devices d ON d.id=w.device WHERE d.tenant=:t AND w.public_ip IS NOT NULL""",
        t=tenant,
    ):
        if r.status == "down":
            dead.add((r.site, r.public_ip))
        elif r.main and r.status == "up":
            main.add((r.site, r.public_ip))
    sites = {}
    for r in run(
        c,
        "SELECT * FROM site_isp WHERE tenant=:t AND (:scope='' OR site=:scope)",
        t=tenant,
        scope=scope or "",
    ).mappings():
        sites.setdefault(r["site"], []).append(r)
    found = {}
    for site, rows in sites.items():
        newest = max(r["last_seen"] for r in rows)
        found[site] = max(
            (r for r in rows if newest - r["last_seen"] <= 3600),
            key=lambda r: (
                (site, r["address"]) not in dead,
                (site, r["address"]) in main,
                r["source"] == "connector",
                r["last_seen"],
            ),
        )
    return found


def of_site(c, user, site, hidden=False):
    """The provider of a site: who, the address block, and how it does elsewhere."""
    import wan_quality

    tenant = user["tenant"]
    rows = (
        run(
            c,
            "SELECT * FROM site_isp WHERE tenant=:t AND site=:s ORDER BY last_seen DESC",
            t=tenant,
            s=site,
        )
        .mappings()
        .all()
    )
    links = (
        run(
            c,
            """SELECT w.name,w.main,w.status,w.isp,w.public_ip,w.ip,w.gateway,d.name AS firewall
            FROM wan_links w JOIN devices d ON d.id=w.device
            WHERE d.tenant=:t AND d.site=:s ORDER BY w.main DESC,d.name,w.position""",
            t=tenant,
            s=site,
        )
        .mappings()
        .all()
    )
    by_address = {r["address"]: r for r in rows}
    t = now()
    connections, used = [], set()
    # The one line of a site is also the one its connector goes out with. A firewall
    # behind the provider's own router cannot tell that address itself.
    outside = next(
        (r for r in rows if r["source"] == "connector" and t - r["last_seen"] <= 3600),
        None,
    )
    for link in links:
        row = by_address.get(link["public_ip"])
        if not link["public_ip"] and len(links) == 1:
            row = outside
        if row:
            used.add(row["address"])
        connections.append(
            _connection(c, row, hidden)
            | {
                "link": link["name"],
                "firewall": link["firewall"],
                "main": bool(link["main"]),
                "status": link["status"],
                "reported": link["isp"],
                "address": None
                if hidden
                else link["public_ip"] or (row and row["address"]),
                "gateway": None if hidden else link["gateway"],
                "private": bool(link["ip"] and not link["public_ip"]),
            }
        )
    # The address the connector goes out with, when no firewall link has it.
    for row in rows:
        if row["address"] in used or t - row["last_seen"] > 3600:
            continue
        connections.append(
            _connection(c, row, hidden)
            | {
                "link": None,
                "firewall": None,
                "main": not links,
                "status": None,
                "reported": None,
                "address": None if hidden else row["address"],
                "gateway": None,
                "private": False,
            }
        )
    asns = {x["asn"] for x in connections if x["asn"]}
    peers = []
    if asns and not user["scope"]:
        figures = wan_quality.standing(c, tenant)
        for name, row in sorted(current(c, tenant).items()):
            if row["asn"] in asns:
                peers.append(
                    {"site": name, "asn": row["asn"]} | (figures.get(name) or {})
                )
    earlier = [
        {
            "address": None if hidden else r["address"],
            "name": r["name"],
            "first_seen": r["first_seen"],
            "last_seen": r["last_seen"],
        }
        for r in rows
        if t - r["last_seen"] > 3600 and r["address"] not in used
    ][:5]
    return {
        "lookup": enabled(),
        "connections": connections,
        "same_provider": peers if len(peers) > 1 else [],
        "earlier": earlier,
    }


def plain(name):
    """The table writes "LEVEL3 - Level 3 Parent, LLC": keep the part people know."""
    return (name or "").split(" - ", 1)[-1] or None


def _connection(c, row, hidden):
    if not row:
        return {
            "asn": None,
            "name": None,
            "country": None,
            "range": None,
            "network": {},
            "logo": None,
            "logo_small": False,
        }
    network, logo, small = {}, None, False
    if row["asn"]:
        network = dict(threat_intel._get(c, f"isp:net:{row['asn']}")[0] or {})
        network.pop("logos", None)
        stored, at = threat_intel._get(c, f"isp:logo:{row['asn']}")
        logo = at if stored and stored.get("data") else None
        small = bool(logo and stored.get("small"))
    if network.get("type"):
        network["type"] = KINDS.get(network["type"], network["type"])
    return {
        "asn": row["asn"],
        "name": network.get("name") or plain(row["name"]),
        "registered": row["name"],
        "country": row["country"] or None,
        "range": None if hidden or not row["range_start"] else block(row),
        "since": row["first_seen"],
        "network": network,
        # When it was fetched, so a browser keeps it until there is a new one.
        "logo": logo,
        "logo_small": small,
    }


def block(row):
    """The provider's address block as a prefix when it is one, else first – last."""
    first = ipaddress.ip_address(row["range_start"])
    last = ipaddress.ip_address(row["range_end"])
    nets = list(ipaddress.summarize_address_range(first, last))
    return str(nets[0]) if len(nets) == 1 else f"{first} – {last}"
