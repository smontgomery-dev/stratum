"""Stratum Flare, a plugin: what one firewall sees, every firewall knows.

Firewalls report the internet addresses that scan or attack them (firewall_logs.py). Each
site with the plugin adds what its firewall saw to one list, and gets that list: as a file
that its firewall reads from the Stratum Relay and blocks (firewall_feeds.py, list
``flare``), and as findings when such an address gets in (threat_feeds.scan).

What gets an address on the list, where it stays until nobody saw it for ``STAY`` days (each
site can choose another number, flare_known.py). A connection from it that
any firewall with the plugin blocks counts as seen, on every port, so one that keeps coming
stays. The logs may be gone by then: ``flare_reports`` itself remembers.

- a scan:
  - connections to at least ``PORTS`` different services blocked by one site's firewall on
    one day. Only TCP, and only ports that name a service (``_service``): late answers of
    an ordinary web server arrive at high ports and would look like a port scan. Web and
    mail ports together count as one: a mail program that looks for its server tries most
    of them;
  - connections to the same service blocked at ``FIREWALLS`` or more sites on one day,
    also of different organizations. Not web and mail, which search engines, monitoring
    and mail servers try everywhere;
  - a TCP scan that the firewall itself found and named;
- an attack, at one organization:
  - password guessing: failed VPN or administrator sign-ins on one day, for at least
    ``ACCOUNTS`` different accounts and ``FAILURES`` in all. One account alone never
    counts, because that is somebody's phone with an old password;
  - at least ``ATTACKS`` events of intrusion prevention that the firewall calls high or
    critical. Not on mail ports, where a mail service only passes on what others wrote,
    and not floods, whose sender's address can be made up.

One wrong entry would cut an address off at every client, so these never get on it:

- internet addresses of the sites, and their networks;
- an address with a working VPN session, or a sign-in to Stratum, from before it was first
  noticed. One that only came afterwards may be a guess that worked, and spares nobody;
- delivery networks (Cloudflare, CloudFront), which pass on other people's visits;
- Microsoft 365 and Google's own services, from which nobody attacks but whose addresses
  somebody can write on a made-up scan;
- a service in use: an address that ``CLIENTS`` or more devices inside reached in the last
  ``USED``, so also over a weekend. The sender of a scan can be made up, so for scans one device is enough;
- the allowlist of Threat intelligence, public resolvers, and what somebody took off the
  list as a mistake (flare_hits.py, which also counts the hits);
- what a firewall blocked while Stratum itself looked at the site from outside
  (site_scans.py).

Logs are not proof: something inside one client could send made-up lines in the firewall's
name. The rules above and at most ``MOST`` addresses per organization limit what that
could do to the others.

Clients are kept apart. They see an address and why it is listed, never whose firewall
reported it. Only a platform administrator, who may open every organization anyway, does.

``flare_reports`` holds the result, worked out again every ``EVERY`` seconds from the
events. Nothing leaves this server except the file for the firewalls.
"""

import hashlib
import ipaddress
import json
import logging
import re

import db
import plugins
import security
import threat_sources
from db import run

log = logging.getLogger(__name__)

PLUGIN = "flare"
STATE = "_flare"
DAY = 86400
EVERY = 300
KNOWN = 30 * DAY  # people's own addresses are looked for this far back
STAY = 30  # days on the list after it was last seen
SCANS = 2 * DAY  # scans are looked for this far back
USED = 4 * DAY
FAILURES = 10
ACCOUNTS = 4
ATTACKS = 3
PORTS = 5
FIREWALLS = 3
CLIENTS = 5
MOST = {"attack": 1000, "scan": 5000}  # per organization
ROOM = threat_sources.FLARE_ROOM  # entries of the firewalls' file
SHOWN = 200
MAIL = (25, 465, 587)
# Services that listen above 1023. The list is short on purpose: the more of these ports
# it had, the sooner late answers to somebody's connections would look like a scan.
HIGH = (1433, 1521, 1723, 2323, 3306, 3389, 5060, 5432, 5555, 5900, 5985, 6379, 7547, 8080, 8443, 9200, 11211, 27017)  # fmt: skip
EVERYBODYS = {53, 80, 110, 143, 443, 993, 995, 8080, 8443, *MAIL}
GUESSED = "Password guessing"
HIT = "Attack on a firewall"
PORTSCAN = "Port scan"
SWEEP = "Same port tried at several firewalls"
FOUND = "Scan found by a firewall"

# From https://ip-ranges.amazonaws.com/ip-ranges.json, service CLOUDFRONT_ORIGIN_FACING,
# on 2026-12-29: the addresses CloudFront calls a web server from.
CLOUDFRONT = (
    "3.29.57.0/26 3.172.0.0/17 13.124.199.0/24 15.158.0.0/16 18.68.0.0/16 "
    "24.110.128.0/17 51.72.40.128/27 51.72.96.0/23 51.74.20.0/23 51.74.22.0/24 "
    "52.46.0.0/18 52.82.128.0/23 52.82.134.0/23 54.182.128.0/20 54.182.144.0/21 "
    "54.182.154.0/23 54.182.156.0/22 54.182.160.0/21 54.182.172.0/22 54.182.176.0/21 "
    "54.182.184.0/22 54.182.188.0/23 54.182.224.0/21 54.182.240.0/21 54.182.248.0/22 "
    "54.239.134.0/23 54.239.170.0/23 54.239.204.0/22 54.239.208.0/21 64.252.64.0/18 "
    "64.252.128.0/18 70.132.0.0/18 130.176.0.0/18 130.176.64.0/21 130.176.72.0/22 "
    "130.176.76.0/24 130.176.78.0/23 130.176.80.0/22 130.176.86.0/23 130.176.88.0/21 "
    "130.176.96.0/19 130.176.128.0/21 130.176.136.0/23 130.176.140.0/22 "
    "130.176.144.0/20 130.176.160.0/19 130.176.192.0/19 204.246.166.0/24 "
    "205.251.218.0/24"
)
# Exchange Online, SharePoint, Teams and sign-in, from "Microsoft 365 URLs and IP address
# ranges" on learn.microsoft.com, as of its edition of 2024-10-31. No customer's server has
# one of these.
MICROSOFT = (
    "13.107.6.152/31 13.107.6.171/32 13.107.6.192/32 13.107.9.192/32 13.107.18.10/31 "
    "13.107.18.15/32 13.107.128.0/22 13.107.136.0/22 13.107.140.6/32 20.20.32.0/19 "
    "20.190.128.0/18 20.231.128.0/19 23.103.160.0/20 40.92.0.0/15 40.96.0.0/13 "
    "40.104.0.0/15 40.107.0.0/16 40.108.128.0/17 40.126.0.0/18 52.96.0.0/14 "
    "52.100.0.0/14 52.104.0.0/14 52.108.0.0/14 52.112.0.0/14 52.122.0.0/15 "
    "52.238.78.88/32 52.238.119.141/32 52.244.37.168/32 52.244.160.207/32 104.47.0.0/17 "
    "104.146.128.0/17 131.253.33.215/32 132.245.0.0/16 150.171.32.0/22 150.171.40.0/22 "
    "204.79.197.215/32"
)
# In https://www.gstatic.com/ipranges/goog.json and not in cloud.json, which has the
# customers' servers, on 2026-12-29.
GOOGLE = (
    "35.191.0.0/16 64.233.160.0/19 66.102.0.0/20 66.249.64.0/19 72.14.192.0/18 "
    "74.125.0.0/16 108.170.192.0/18 108.177.0.0/17 142.250.0.0/15 172.217.0.0/16 "
    "172.253.0.0/16 173.194.0.0/16 192.178.0.0/15 209.85.128.0/17 216.58.192.0/19 "
    "216.239.32.0/19"
)
PASSING_ON = [
    *security.CLOUDFLARE,
    *(ipaddress.ip_network(n) for n in f"{CLOUDFRONT} {MICROSOFT} {GOOGLE}".split()),
]


# While Stratum looks at a site from outside, that site's blocked connections are its own.
_NOT_OURS = """NOT EXISTS (SELECT 1 FROM site_scans x WHERE x.tenant=e.tenant AND
    x.site=e.site AND x.kind='public' AND x.started<=e.{at}+600 AND
    COALESCE(x.finished,x.started+86400)+600>=e.{at})"""
_SCAN = re.compile(r"scan|sweep", re.IGNORECASE)
_NO_SENDER = re.compile(r"udp|icmp|flood", re.IGNORECASE)


# ------------------------------------------------------------------ what firewalls saw


def _account(value):
    """``CORP\\Ana``, ``ana@corp.example`` and ``ana`` are one account."""
    return value.strip().lower().rpartition("\\")[2].partition("@")[0]


class _Found(dict):
    """{(organization, address, kind): what its firewalls saw}

    ``also``: {(organization, address, site): (first, last)} of blocked tries that are too
    few for a report, at a service nobody uses by mistake (flare_known.py).
    ``fresh``: what the logs say, without what only the list remembers.
    ``again``: {(organization, address, site): last} of blocked connections."""

    def __init__(self):
        super().__init__()
        self.also: dict = {}
        self.fresh: dict = {}
        self.again: dict = {}

    def add(self, tenant, ip, kind, why, tries, sites, first, last):
        x = self.setdefault(
            (tenant, ip, kind),
            {"why": set(), "sites": set(), "tries": 0, "first": first, "last": last},
        )
        x["why"].add(why)
        x["sites"] |= set(sites)
        x["tries"] += int(tries)
        x["first"] = min(x["first"], first)
        x["last"] = max(x["last"], last)


def _guesses(c, found, tenant, sites, since):
    seen: dict[tuple, dict] = {}
    for r in run(
        c,
        """SELECT src,account,site,stamp,hits FROM firewall_events WHERE tenant=:t
        AND category IN ('vpn','auth') AND stamp>=:s AND action='failed'
        AND src IS NOT NULL AND account IS NOT NULL AND account<>''""",
        t=tenant,
        s=since,
    ):
        ip = threat_sources.public_ip(r.src)
        account = _account(r.account)
        if r.site not in sites or not ip or not account or account == "n/a":
            continue
        day = seen.setdefault(
            (ip, r.stamp // DAY),
            {"tries": 0, "accounts": set(), "sites": set(), "at": []},
        )
        day["tries"] += r.hits
        day["accounts"].add(account)
        day["sites"].add(r.site)
        day["at"].append(r.stamp)
    for (ip, _), d in seen.items():
        if len(d["accounts"]) >= ACCOUNTS and d["tries"] >= FAILURES:
            found.add(tenant, ip, "attack", GUESSED, d["tries"], d["sites"], min(d["at"]), max(d["at"]))  # fmt: skip


def _attacks(c, found, tenant, sites, since):
    hit: dict[str, list] = {}
    for r in run(
        c,
        f"""SELECT e.src,e.site,SUM(e.hits) AS tries,MIN(e.stamp) AS first,
        MAX(e.stamp) AS last FROM firewall_events e WHERE e.tenant=:t
        AND e.category='threat' AND e.stamp>=:s AND e.type='ips'
        AND e.severity IN ('high','critical') AND e.src IS NOT NULL
        AND (e.dport IS NULL OR e.dport NOT IN ({",".join(map(str, MAIL))}))
        AND {_NOT_OURS.format(at="stamp")} GROUP BY e.src,e.site""",
        t=tenant,
        s=since,
    ):
        if r.site in sites and (ip := threat_sources.public_ip(r.src)):
            hit.setdefault(ip, []).append(r)
    for ip, rows in hit.items():
        tries = sum(int(r.tries) for r in rows)
        if tries >= ATTACKS:
            found.add(tenant, ip, "attack", HIT, tries, {r.site for r in rows}, min(r.first for r in rows), max(r.last for r in rows))  # fmt: skip


def _named(c, found, tenant, sites, since):
    """Scans that a firewall found by itself."""
    for r in run(
        c,
        f"""SELECT e.src,e.site,e.name,SUM(e.hits) AS tries,MIN(e.stamp) AS first,
        MAX(e.stamp) AS last FROM firewall_events e WHERE e.tenant=:t
        AND e.category='threat' AND e.stamp>=:s AND e.type='anomaly' AND e.src IS NOT NULL
        AND {_NOT_OURS.format(at="stamp")} GROUP BY e.src,e.site,e.name""",
        t=tenant,
        s=since,
    ):
        name = r.name or ""
        if r.site not in sites or not _SCAN.search(name) or _NO_SENDER.search(name):
            continue
        if ip := threat_sources.public_ip(r.src):
            found.add(tenant, ip, "scan", FOUND, r.tries, {r.site}, r.first, r.last)


def _service():
    return f"(e.dport BETWEEN 1 AND 1023 OR e.dport IN ({','.join(map(str, HIGH))}))"


def _blocked(c, found, places, since):
    """Port scans and sweeps, from the connections that firewalls blocked."""
    wide: dict[
        tuple, dict
    ] = {}  # (address, day, port) -> {place: (tries, first, last)}
    for tenant, sites in places.items():
        for site in sorted(sites):
            tried: dict[tuple, list] = {}
            for r in run(
                c,
                f"""SELECT e.src,e.bucket/86400 AS day,e.dport,SUM(e.hits) AS tries,
                MIN(e.bucket) AS first,MAX(e.bucket) AS last FROM firewall_flows e
                WHERE e.tenant=:t AND e.site=:site AND e.bucket>=:s AND e.action='block'
                AND e.proto='tcp' AND {_service()} AND e.src NOT LIKE '10.%'
                AND e.src NOT LIKE '192.168.%' AND {_NOT_OURS.format(at="bucket")}
                GROUP BY e.src,e.bucket/86400,e.dport""",
                t=tenant,
                site=site,
                s=since,
            ):
                tried.setdefault((r.src, int(r.day)), []).append(r)
            for (src, day), rows in tried.items():
                if not (ip := threat_sources.public_ip(src)):
                    continue
                usual = {r.dport for r in rows if r.dport in EVERYBODYS}
                if len(rows) - len(usual) + bool(usual) >= PORTS:
                    found.add(tenant, ip, "scan", PORTSCAN, sum(int(r.tries) for r in rows), {site}, min(r.first for r in rows), max(r.last for r in rows))  # fmt: skip
                for r in rows:
                    if r.dport not in EVERYBODYS:
                        wide.setdefault((ip, day, r.dport), {})[tenant, site] = r
    for (ip, _, _), at in wide.items():
        if len(at) >= FIREWALLS:
            for (tenant, site), r in at.items():
                found.add(tenant, ip, "scan", SWEEP, r.tries, {site}, r.first, r.last)
        for (tenant, site), r in at.items():
            old = found.also.get((tenant, ip, site), (r.first, r.last))
            found.also[tenant, ip, site] = min(old[0], r.first), max(old[1], r.last)


# ------------------------------------------------------------------ who is spared


def _worked(c, found, now):
    """Those of ``found`` ({address: when first noticed}) from which somebody was in a VPN
    or signed in to Stratum before that."""
    out = set()
    for query in (
        """SELECT public_ip AS ip,MIN(started) AS at FROM vpn_sessions
        WHERE seen>=:s AND public_ip<>'' GROUP BY public_ip""",
        """SELECT ip,MIN(stamp) AS at FROM audit WHERE stamp>=:s AND ip IS NOT NULL AND
        action IN ('login','login (setup required)','login (cloudflare access)')
        GROUP BY ip""",
    ):
        for r in run(c, query, s=now - KNOWN):
            ip = threat_sources.public_ip(r.ip)
            if ip in found and r.at < found[ip]:
                out.add(ip)
    return out


def _reached(c, addresses, now):
    """{address: how many devices inside connected to it lately}"""
    import threat_feeds

    seen: dict[str, set] = {}
    for among, params in threat_feeds._among(c, "dst", sorted(addresses)):
        for r in run(
            c,
            f"""SELECT DISTINCT dst,tenant,src FROM firewall_flows
            WHERE bucket>=:s AND action='allow' AND {among}""",
            s=now - USED,
            **params,
        ):
            if not threat_sources.public_ip(r.src):
                seen.setdefault(r.dst, set()).add((r.tenant, r.src))
    return {ip: len(who) for ip, who in seen.items()}


def _ours(c):
    """Networks and addresses that belong to the sites, and the allowlist."""
    import firewall_feeds
    import flare_hits
    import threat_feeds

    out = {*threat_feeds.allowlist(c)["ips"], *map(str, firewall_feeds._own(c))}
    out |= flare_hits.false(c)[0]
    for (text,) in run(c, "SELECT networks FROM sites WHERE networks IS NOT NULL"):
        # A site may use public addresses inside. One without a real network spares nobody.
        nets = {
            n for n in map(threat_sources.public_net, re.split(r"[\s,;]+", text)) if n
        }
        out |= {n for n in nets if ipaddress.ip_network(n).prefixlen >= 8}
    return threat_feeds._Allow({"ips": sorted(out)})


def _spared(ip, ours):
    address = ipaddress.ip_address(ip)
    return (
        ip in threat_sources.NEVER_IPS
        or ours.ip(address)
        or any(address in n for n in PASSING_ON)
    )


def places(c):
    """{organization: its sites with the plugin}"""
    out = {}
    for (tenant,) in run(c, "SELECT id FROM organizations").all():
        if sites := plugins.sites(c, tenant, PLUGIN):
            out[tenant] = sites
    return out


def _again(c, places, now):
    """{(organization, address, site): when it was last blocked there}, for what is listed."""
    out = {}
    for tenant, sites in places.items():
        for site in sorted(sites):
            for r in run(
                c,
                """SELECT e.src,MAX(e.bucket) AS last FROM firewall_flows e
                JOIN (SELECT DISTINCT address FROM flare_reports) r ON r.address=e.src
                WHERE e.tenant=:t AND e.site=:s AND e.bucket>=:n AND e.action='block'
                GROUP BY e.src""",
                t=tenant,
                s=site,
                n=now - DAY,
            ):
                out[tenant, r.src, site] = r.last
    return out


def _remember(c, found, places, now):
    """Add what is on the list already to what the logs still show."""
    found.fresh = {
        k: {**x, "why": set(x["why"]), "sites": set(x["sites"])}
        for k, x in found.items()
    }
    found.again = _again(c, places, now)
    seen: dict[str, int] = {}
    for (_, ip, _), last in found.again.items():
        seen[ip] = max(seen.get(ip, 0), last)
    for r in run(c, "SELECT * FROM flare_reports").all():
        sites = set(json.loads(r.sites)) & set(places.get(r.tenant, ()))
        if not sites:  # none of them takes part any more
            continue
        key, last = (r.tenant, r.address, r.kind), max(r.last_seen, seen.get(r.address, 0))  # fmt: skip
        x = found.setdefault(
            key,
            {"why": set(), "sites": set(), "tries": 0, "first": r.first_seen, "last": last},
        )  # fmt: skip
        x["why"] |= set(r.reasons.split("\n"))
        x["sites"] |= sites
        x["tries"] = max(x["tries"], r.tries)
        x["first"], x["last"] = min(x["first"], r.first_seen), max(x["last"], last)


def collect(c, now=None):
    """What belongs on the list now, by organization, address and kind."""
    import flare_known

    now = now or db.now()
    here = places(c)
    found = _Found()
    for tenant, sites in here.items():
        _guesses(c, found, tenant, sites, now - KNOWN)
        _attacks(c, found, tenant, sites, now - KNOWN)
        _named(c, found, tenant, sites, now - SCANS)
    _blocked(c, found, here, (now // DAY - 2) * DAY)
    _remember(c, found, here, now)
    # First and last over all organizations: who was here before it began is spared.
    first: dict[str, int] = {}
    for (_, ip, _), x in found.items():
        first[ip] = min(first.get(ip, x["first"]), x["first"])
    out = _Found()
    if not first:
        return out
    ours, worked, reached = _ours(c), _worked(c, first, now), _reached(c, first, now)
    since = now - flare_known.longest(c) * DAY
    room: dict[tuple, int] = {}
    for key, x in sorted(found.items(), key=lambda kv: (-kv[1]["last"], kv[0])):
        tenant, ip, kind = key
        if (
            x["last"] < since
            or ip in worked
            or reached.get(ip, 0) >= (1 if kind == "scan" else CLIENTS)
            or _spared(ip, ours)
        ):
            continue
        used = room.get((tenant, kind), 0)
        if used < MOST[kind]:
            room[tenant, kind] = used + 1
            out[key] = x
    kept = {ip for _, ip, _ in out}
    out.also = {k: x for k, x in found.also.items() if k[1] in kept}
    out.fresh = {k: x for k, x in found.fresh.items() if k in out}
    out.again = {k: x for k, x in found.again.items() if k[1] in kept}
    return out


# ------------------------------------------------------------------ making the list


def _state(c):
    import threat_feeds

    body, version = threat_feeds._get(c, STATE)
    return body or {}, version


def _claim(now):
    """Only one server makes the list. Returns whether it is this one, now."""
    import threat_feeds

    with db.engine.begin() as c:
        body, version = _state(c)
        if now - body.get("tried", 0) < EVERY:
            return False
        body["tried"] = now
        if not version:
            if not run(c, "SELECT 1 FROM flare_reports LIMIT 1").first() and not places(c):  # fmt: skip
                return False
            threat_feeds._put(c, STATE, body, now)
            return True
        return bool(
            run(
                c,
                "UPDATE threat_intel SET body=:b,fetched=:f WHERE name=:n AND fetched=:v",
                n=STATE,
                b=json.dumps(body),
                f=max(now, version + 1),
                v=version,
            ).rowcount
        )


def stamp(c, **more):
    """The revision moves only with what clients see, not with every new attempt."""
    import threat_feeds

    said = sorted(
        (r.address, r.kind, r.reasons, r.grade)
        for r in run(
            c,
            """SELECT DISTINCT r.address,r.kind,r.reasons,COALESCE(g.grade,1) AS grade
            FROM flare_reports r LEFT JOIN flare_grades g ON g.address=r.address""",
        )
    )
    body, _ = _state(c)
    body.update(
        more, revision=hashlib.sha256(json.dumps(said).encode()).hexdigest()[:16]
    )
    threat_feeds._put(c, STATE, body)


def make(now=None):
    """Work the list out and write what changed. Returns how many addresses it has."""
    import flare_hits
    import flare_known
    import threat_feeds

    now = now or db.now()
    with db.engine.connect() as c:
        found = collect(c, now)
    rows = {
        key: {
            "r": "\n".join(sorted(x["why"])),
            "s": json.dumps(sorted(x["sites"])),
            "n": x["tries"],
            "f": x["first"],
            "l": x["last"],
        }
        for key, x in found.items()
    }
    with db.engine.begin() as c:
        # Read here: somebody may have taken one off since collect began.
        everybody, own = flare_hits.false(c)
        rows = {
            k: x for k, x in rows.items() if k[1] not in everybody and k[:2] not in own
        }
        here = places(c)
        for tenant, sites in here.items():
            flare_known.known(c, tenant, sorted(sites))
        seen = flare_known.note(
            c,
            {k: found.fresh[k] for k in rows if k in found.fresh},
            {
                k: x
                for k, x in found.also.items()
                if k[1] not in everybody and k[:2] not in own
            },
            here,
            now,
            found.again,
        )
        flare_known.grade(c, now)
        for (_, address, _), x in rows.items():
            x["w"] = seen.get(address, 1)
        old = {
            (r.tenant, r.address, r.kind): {
                "r": r.reasons,
                "s": r.sites,
                "n": r.tries,
                "f": r.first_seen,
                "l": r.last_seen,
                "w": r.seen,
            }
            for r in run(c, "SELECT * FROM flare_reports")
        }
        gone = [k for k in old if k not in rows]
        new = [k for k in rows if rows[k] != old.get(k)]
        if gone:
            c.execute(
                db.text(
                    "DELETE FROM flare_reports WHERE tenant=:t AND address=:a AND kind=:k"
                ),
                [{"t": t, "a": a, "k": k} for t, a, k in gone],
            )
        if new:
            # An organization that was deleted meanwhile takes its reports with it.
            c.execute(
                db.text(
                    """INSERT INTO flare_reports(tenant,address,kind,reasons,sites,tries,
                    first_seen,last_seen,listed,seen)
                    SELECT :t,:a,:k,:r,:s,:n,:f,:l,:now,:w
                    WHERE EXISTS (SELECT 1 FROM organizations WHERE id=:t)
                    ON CONFLICT(tenant,address,kind) DO UPDATE SET reasons=excluded.reasons,
                    sites=excluded.sites,tries=excluded.tries,
                    first_seen=excluded.first_seen,last_seen=excluded.last_seen,
                    seen=excluded.seen"""
                ),
                [
                    {"t": t, "a": a, "k": k, "now": now, **rows[t, a, k]}
                    for t, a, k in new
                ],
            )
        body, _ = _state(c)
        if body.pop("error", None):
            threat_feeds._put(c, STATE, body)
        stamp(c, made=now)
        flare_hits.count(c, here, now)
    return len({a for _, a, _ in rows})


def run_due(now=None):
    """Called by the worker every minute (threat_feeds.worker)."""
    import threat_feeds

    now = now or db.now()
    if not threat_feeds.enabled() or not _claim(now):
        return None
    try:
        return make(now)
    except Exception:
        with db.engine.begin() as c:
            body, _ = _state(c)
            body["error"] = now
            threat_feeds._put(c, STATE, body)
        raise


# ------------------------------------------------------------------ using it


def revision(c):
    return _state(c)[0].get("revision", "")


def latest(c):
    """{address: when it was last seen}"""
    return {
        r.address: r.last
        for r in run(
            c,
            "SELECT address,MAX(last_seen) AS last FROM flare_reports GROUP BY address",
        )
    }


_held: dict = {"key": None, "hits": {}}


def hits(c):
    """{address: [(list, reason)]} for threat_feeds."""
    key = (id(db.engine), revision(c))
    if _held["key"] == key:
        return _held["hits"]
    out: dict[str, dict] = {}
    for r in run(c, "SELECT address,kind,reasons FROM flare_reports"):
        feed = "flare" if r.kind == "attack" else "flare_scans"
        out.setdefault(r.address, {}).setdefault(feed, set()).update(r.reasons.split("\n"))  # fmt: skip
    value = {
        ip: [(f, ", ".join(sorted(why))) for f, why in sorted(by.items())]
        for ip, by in out.items()
    }
    _held.update(key=key, hits=value)
    return value


def good(c, ours):
    """All that is on the shared list, the highest threat first, then attackers, then the
    latest."""
    rows = run(
        c,
        """SELECT r.address,MIN(r.kind) AS kind,SUM(r.tries) AS tries,
        MIN(r.first_seen) AS first,MAX(r.last_seen) AS last,
        COALESCE(MAX(g.grade),1) AS grade FROM flare_reports r
        LEFT JOIN flare_grades g ON g.address=r.address
        GROUP BY r.address ORDER BY 6 DESC,2,5 DESC,1""",
    ).all()
    # The allowlist and the sites' addresses count at once, not with the next round.
    return [r for r in rows if not _spared(r.address, ours)]


def chosen(rows, choice, now=None):
    """Those of ``good`` that a site with this choice (flare_known.choice) blocks."""
    import flare_known

    floor, since = flare_known.FLOOR[choice[0]], (now or db.now()) - choice[1] * DAY
    return [r for r in rows if r.grade >= floor and r.last >= since]


# Sites with the same choice share a file. The one without a choice is called "flare", as
# before there was one.
FILE, OFF = "flare", "flare:off"


def file_name(choice):
    """The name of the file for a site. None: the plugin was turned off there. Its firewall
    then gets an empty list, because without an answer it would keep its last one. The same
    during the trial of a site."""
    import flare_known

    if choice is None or choice[0] == "none":
        return OFF
    return FILE if choice == flare_known.DEFAULT else f"flare:{choice[0]}:{choice[1]}"


def _choice(name):
    import flare_known

    if name == FILE:
        return flare_known.DEFAULT
    _, level, days = name.split(":")
    return level, int(days)


def files(c):
    """The names of the files that sites need."""
    import flare_known

    here = flare_known.choices(c)
    had = {
        (r.tenant, r.site) for r in run(c, "SELECT tenant,site FROM flare_sites")
    } - set(here)
    return {file_name(v) for v in here.values()} | ({OFF} if had else set())


def file_of(c, tenant, site):
    """The name of the file this site reads, or None when it never had the plugin."""
    import flare_known

    if plugins.on(c, tenant, PLUGIN, site):
        return file_name(flare_known.choice(c, tenant, site))
    had = run(
        c,
        "SELECT 1 FROM flare_sites WHERE tenant=:t AND site=:s",
        t=tenant,
        s=site,
    ).first()
    return OFF if had else None


def lines(c, name, room):
    """(lines, total) of one file."""
    if name == OFF:
        return [], 0
    first = chosen(good(c, _ours(c)), _choice(name))
    # In a fixed order, so that a new attempt alone does not change the file.
    return sorted(r.address for r in first[:room]), len(first)


def bases(c, names):
    """{file: what it depends on}"""
    nets = ",".join(sorted(map(str, _ours(c).nets)))
    said = f"{revision(c)}:{hashlib.sha256(nets.encode()).hexdigest()[:16]}"
    out = {}
    for name in names:
        out[name] = name
        if name != OFF:
            # What gets too old for these sites leaves without a new revision.
            r = run(
                c,
                """SELECT COUNT(*) AS n,COALESCE(SUM(first_seen),0) AS s FROM flare_reports
                WHERE last_seen>=:t""",
                t=db.now() - _choice(name)[1] * DAY,
            ).one()
            out[name] = f"{name}:{said}:{r.n}:{r.s}"
    return out


def hold(c):
    return None if _state(c)[0].get("made") else "The first list is being made."


# ------------------------------------------------------------------ the page


def _logs(c, tenant, site, now):
    """What this site's firewall sends that Flare can use."""
    seen = run(
        c,
        "SELECT MAX(last_seen) FROM firewalls WHERE tenant=:t AND site=:s",
        t=tenant,
        s=site,
    ).scalar()
    denied = run(
        c,
        """SELECT MAX(bucket) FROM firewall_flows WHERE tenant=:t AND site=:s
        AND bucket>=:n AND action='block' AND src NOT LIKE '10.%'
        AND src NOT LIKE '192.168.%' AND src NOT LIKE '172.%' AND src NOT LIKE 'f%'""",
        t=tenant,
        s=site,
        n=now - 7 * DAY,
    ).scalar()
    return {"last": seen, "blocked": denied}


def listing(user, site="", days=7):
    """The page: the list, what the own firewalls added, and how each site takes part."""
    import firewall_feeds
    import flare_guard
    import flare_hits
    import flare_known
    import flare_link
    import flare_meraki
    import flare_setup
    import flare_unifi
    import flare_watch
    import threat_feeds
    from tenancy import require_admin

    require_admin(user)
    site = user["scope"] or site
    platform = bool(user.get("platform_admin"))
    tenant, now = user["tenant"], db.now()
    with db.engine.connect() as c:
        plugins.require(c, user, PLUGIN, site)
        body, _ = _state(c)
        rows = good(c, _ours(c))
        choices = {
            s: v
            for (_, s), v in flare_known.choices(c, tenant).items()
            if site in ("", s)
        }
        held = {
            s: {r.address for r in chosen(rows, v, now)} for s, v in choices.items()
        }
        blocked = set().union(*held.values())
        unchosen = set(
            run(
                c,
                "SELECT site FROM flare_sites WHERE tenant=:t AND unchosen=1",
                t=tenant,
            ).scalars()
        )
        shown = rows[:SHOWN]
        here = plugins.sites(c, tenant, PLUGIN)
        want = {r.address for r in shown}
        reasons: dict[str, set] = {}
        by: dict[str, list] = {}
        mine = []
        names = {r.id: r.name for r in run(c, "SELECT id,name FROM organizations")}
        for r in run(c, "SELECT * FROM flare_reports ORDER BY last_seen DESC,address"):
            sites = json.loads(r.sites)
            if r.address in want:
                reasons.setdefault(r.address, set()).update(r.reasons.split("\n"))
                by.setdefault(r.address, []).append(
                    {"organization": names.get(r.tenant, r.tenant), "sites": sites}
                )
            if r.tenant == tenant and (not site or site in sites):
                mine.append(
                    {
                        "address": r.address,
                        "kind": r.kind,
                        "why": r.reasons.split("\n"),
                        "sites": [site] if site else sites,
                        "tries": r.tries,
                        "last": r.last_seen,
                    }
                )
        links = flare_link.links(c, tenant)
        said = flare_known.settings(c, tenant)
        gates = flare_setup.firewalls(c, tenant)
        kept = flare_meraki.states(c, tenant)
        unifi = flare_unifi.states(c, tenant)
        parts = [
            {
                **p,
                "logs": _logs(c, tenant, p["site"], now),
                "link": links.get(p["site"]),
                # A controller at another site is nothing for a user of this one.
                "firewalls": [
                    f
                    for f in gates.get(p["site"], [])
                    if not user["scope"] or "at" not in f
                ],
                "meraki": kept.get(p["site"], []),
                "unifi": unifi.get(p["site"], []),
                "level": said[tenant, p["site"]][0],
                "trial": flare_known.trial_state(c, tenant, p["site"], said, now),
                "days": choices[p["site"]][1],
                "blocks": len(held[p["site"]]),
                "unchosen": p["site"] in unchosen,
            }
            for p in firewall_feeds.places(c, tenant, site)
            if p["site"] in here
        ]
        labels = firewall_feeds.LABELS
        met = flare_hits.summary(c, user, site, days, rows, blocked, now)
        removed = flare_hits.removed(c, user)
        inside = flare_watch.page(c, tenant, site)
        missing = flare_guard.missing(c, tenant, site)
    return {
        "enabled": threat_feeds.enabled(),
        "made": body.get("made"),
        "failed": bool(body.get("error")),
        "every": EVERY,
        "total": len(blocked),
        "attackers": sum(r.kind == "attack" for r in rows),
        "scanners": sum(r.kind == "scan" for r in rows),
        "levels": {
            name: sum(r.grade == n for r in rows)
            for name, n in flare_known.LEVELS.items()
        },
        "room": ROOM,
        "listed": [
            {
                "address": r.address,
                "kind": r.kind,
                "level": flare_known.level(r.grade),
                "why": sorted(reasons.get(r.address, ())),
                "last": r.last,
                # Whose firewall it was is nobody else's business.
                **({"by": by.get(r.address, [])} if platform else {}),
            }
            for r in shown
        ],
        "mine": {"total": len(mine), "rows": mine[:SHOWN]},
        "hits": met,
        "inside": inside,
        "missing": missing,
        "removed": removed,
        "may_remove": not user["scope"],
        "sites": parts,
        "labels": labels,
        "platform": platform,
        "direct": bool(flare_link.origin()),
    }


def plugin_state(c, tenant, site):
    """How each Stratum Relay does with the list (plugins.py)."""
    import firewall_feeds

    out = []
    for p in firewall_feeds.places(c, tenant, site):
        if not p["flare"]:
            continue
        for b in p["boxes"]:
            readers = sum("flare" in r["lists"] for r in b["readers"])
            state, text = "waiting", b["text"]
            if b["state"] in ("offline", "failed"):
                state = b["state"]
            elif "flare" in b["held"]:
                state = "running" if readers else "command"
                text = (
                    f"{readers} firewall{'s read' if readers > 1 else ' reads'} the list."
                    if readers
                    else "Offers the list. Let your firewall read it: Security › Flare, Set up the firewall."
                )
            out.append(
                {"id": b["id"], "name": b["name"], "site": p["site"], "state": state, "text": text}
            )  # fmt: skip
    return out


def plugin_changed(c, _user, tenant, _key, before, after):
    """Remember where it was ever on (file_name)."""
    import flare_known
    import flare_meraki

    flare_known.known(c, tenant, sorted(after))
    for site in before ^ after:
        flare_meraki.soon(c, tenant, site)


def plugin_chosen(c, tenant, sites):
    """Somebody chose these sites themselves."""
    for site in sites:
        run(
            c,
            "UPDATE flare_sites SET unchosen=0 WHERE tenant=:t AND site=:s",
            t=tenant,
            s=site,
        )


def plugin_trial(c, tenant, sites, days):
    """These sites were just added, and begin by only counting."""
    import flare_known

    flare_known.trial(c, tenant, sites, days)
