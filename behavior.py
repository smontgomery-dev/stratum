"""Unusual behavior: what is normal for each device, and what it did that is not.

A worker adds up, per device and hour, the traffic Stratum already keeps: firewall logs
(``firewall_flows``) and NetFlow or sFlow (``flow_usage``). From that it learns, for each
device on its own, how much it sends to the internet, how many addresses it contacts and
which services it uses. Nothing here reads a device, and nothing is sent anywhere.

Four things are unusual (``RULES``):

- upload:   far more sent to the internet in an hour than ever before, or than ever at
            this time of the day,
- spread:   many more addresses inside the network than ever before,
- contacts: the same for addresses on the internet,
- service:  a device that always does the same few things uses another service.

They are shown as findings of Security › Suspicious clients (suspicious.py), raise the
"behavior" alert and join incidents. What is learned is the highest hour, not an average, so
a weekly backup is normal once it has been seen. The hours of a finding are not learned,
until an administrator marks it as expected. After that they are normal, and only
something bigger is a finding again.

A device is known by its MAC address, because its IP address may change. Only traffic that
passes a firewall or a device that sends flow records is seen. See docs/unusual-behavior.md.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import time
from collections import Counter, defaultdict
from functools import lru_cache
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

import client_identity
import db
import flow_analysis
import history
import threat_feeds
from db import now, run
from talkers import run_many
from tenancy import audit, require_admin, require_clients, scope

LOG = logging.getLogger(__name__)
HOUR, DAY = 3600, 86400
EVERY = 300
AGAIN = 2 * HOUR  # added up again each time, because reports come in late
FULL = 12 * HOUR  # and now and then this much, for what a site sent after an outage
PART = 6 * HOUR  # added up at once
BUDGET = 60  # seconds one turn may take: the first one has weeks to read
LEARN = 7 * DAY  # a device is known after this long,
DAYS = 3  # and when it was active on this many days
EPISODE = DAY  # the same again within this time is the same finding
SHOWN = 7 * DAY
CALM = DAY  # an alert is over after this
FEW = 8  # services of a device that always does the same
NEAR = 1  # hours around the same time of the day
MANY = 10  # new alerts of one site at once
TOP = 5

MB, GB = 10**6, 10**9
# floor: less is never unusual. times: how much more than ever before.
LEVELS = {
    "low": {"upload": (2 * GB, 10), "spread": (60, 6), "contacts": (1000, 8)},
    "normal": {"upload": (500 * MB, 5), "spread": (25, 4), "contacts": (400, 5)},
    "high": {"upload": (100 * MB, 3), "spread": (15, 3), "contacts": (200, 3)},
}
LARGE = 10 * GB
CROWD = 100  # addresses that are many for any device, also for one that is new
RULES = {
    "upload": "unusual_upload",
    "spread": "unusual_spread",
    "contacts": "unusual_contacts",
    "service": "unusual_service",
}
KIND = {v: k for k, v in RULES.items()}
# These do one job, so another one stands out.
FIXED = {"phone-voip", "printer", "media", "iot"}
# Services used to take over other computers.
RISKY = {
    f"{proto}/{port}"
    for proto, ports in {
        "tcp": (22, 23, 135, 139, 445, 2323, 3389, 5900, 5985, 5986),
        "udp": (3389,),
    }.items()
    for port in ports
}
USUAL = {
    "tcp/53", "tcp/80", "tcp/123", "tcp/443", "tcp/853", "tcp/8080", "tcp/8443",
    "udp/53", "udp/80", "udp/123", "udp/443", "udp/853", "udp/3478",
}  # fmt: skip


class Setup(BaseModel):
    model_config = ConfigDict(extra="forbid")
    site: str = Field(min_length=1, max_length=80)
    enabled: bool
    sensitivity: Literal["low", "normal", "high"] = "normal"


# ------------------------------------------------------------------ adding up


@lru_cache(maxsize=100_000)
def side(address):
    """in, out, or None for what is not one device (multicast, broadcast, loopback)."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return None
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if (
        ip.is_multicast
        or ip.is_unspecified
        or ip.is_loopback
        or ip.is_link_local
        or str(ip) == "255.255.255.255"
    ):
        return None
    return "out" if threat_feeds._public_ip(address) else "in"


class Host:
    """What one device did in one hour."""

    __slots__ = ("blocked", "inside", "known", "outside", "sent", "to", "used")

    def __init__(self):
        self.inside: dict[str, set] = defaultdict(set)  # address -> services
        self.outside: dict[str, set] = defaultdict(set)
        self.sent: Counter = Counter()  # source of the figure -> bytes
        self.known: Counter = Counter()
        self.to: Counter = Counter()  # (source, address) -> bytes sent
        self.used: Counter = Counter()  # service -> connections that got through
        self.blocked: set = set()  # addresses that a firewall never let it reach

    def bytes(self):
        """Sent to the internet, or None when nobody could tell the direction. A firewall
        and a switch may both have counted the same traffic: the larger is right."""
        return max((self.sent[s] for s in self.known), default=None)


FIREWALL = """SELECT site,hour,src,dst,proto,dport,MAX(ok) AS ok,MAX(hits) AS hits,
    MAX(bytes) AS bytes,MAX(sent) AS sent FROM (
    SELECT site,firewall,bucket-bucket%3600 AS hour,src,dst,proto,dport,
    MAX(CASE WHEN action='allow' THEN 1 ELSE 0 END) AS ok,SUM(hits) AS hits,
    SUM(CASE WHEN action='allow' THEN bytes ELSE 0 END) AS bytes,
    SUM(CASE WHEN action='allow' THEN sent ELSE 0 END) AS sent
    FROM firewall_flows WHERE tenant=:t AND bucket>=:a AND bucket<:b
    GROUP BY site,firewall,bucket-bucket%3600,src,dst,proto,dport) x
    GROUP BY site,hour,src,dst,proto,dport"""
FLOWS = """SELECT site,hour,client,server,proto,port,up,MAX(bytes) AS bytes FROM (
    SELECT e.site AS site,u.exporter,u.bucket-u.bucket%3600 AS hour,u.client,u.server,
    u.proto,u.port,u.up,SUM(u.bytes) AS bytes FROM flow_usage u
    JOIN flow_exporters e ON e.id=u.exporter WHERE e.tenant=:t AND u.step=300
    AND u.bucket>=:a AND u.bucket<:b AND u.echo=0 AND u.client<>''
    GROUP BY e.site,u.exporter,u.bucket-u.bucket%3600,u.client,u.server,u.proto,u.port,u.up) x
    GROUP BY site,hour,client,server,proto,port,up"""


def read(c, tenant, a, b):
    """{(site, hour, address): Host} from ``a`` until before ``b``."""
    hosts: dict[tuple, Host] = defaultdict(Host)

    def contact(site, hour, src, dst, proto, port, ok):
        here, there = side(src), side(dst)
        if here != "in" or not there:
            return
        host = hosts[site, hour, src]
        service = f"{proto}/{port}" if port else proto
        (host.inside if there == "in" else host.outside)[dst].add(service)
        if ok:
            host.used[f"{there}:{service}"] += 1

    def moved(source, site, hour, host, far, size):
        if side(host) == "in" and side(far) == "out":
            h = hosts[site, hour, host]
            h.sent[source] += size
            h.known[source] += 1
            h.to[source, far] += size

    reached = defaultdict(set)
    span = {"t": tenant, "a": a, "b": b}
    for r in run(c, FIREWALL, **span):
        contact(r.site, r.hour, r.src, r.dst, r.proto, r.dport, r.ok)
        if r.ok:
            reached[r.site, r.hour, r.src].add(r.dst)
        size, sent = int(r.bytes), int(r.sent)
        if sent:  # else the log has no direction, or nothing was let through
            moved("firewall", r.site, r.hour, r.src, r.dst, sent)
            moved("firewall", r.site, r.hour, r.dst, r.src, max(0, size - sent))
    for r in run(c, FLOWS, **span):
        proto = threat_feeds._PROTO.get(r.proto, str(r.proto))
        size = int(r.bytes)
        if r.up:
            # Seen leaving is enough: a scan gets few answers.
            contact(r.site, r.hour, r.client, r.server, proto, r.port, False)
            moved("flows", r.site, r.hour, r.client, r.server, size)
        else:
            contact(r.site, r.hour, r.client, r.server, proto, r.port, True)
            reached[r.site, r.hour, r.client].add(r.server)
            moved("flows", r.site, r.hour, r.server, r.client, size)
    for key, host in hosts.items():
        host.blocked = (set(host.inside) | set(host.outside)) - reached[key]
    return hosts


def owners(c, tenant):
    """{(site, IP): (MAC, since when)}. The newest source that knows an address wins."""
    out: dict[tuple, tuple] = {}
    for sql in (
        """SELECT site,ip,mac,0 AS since FROM client_identities WHERE tenant=:t
        AND ip IS NOT NULL ORDER BY last_seen""",
        """SELECT site,ip,mac,since FROM ip_sightings WHERE tenant=:t ORDER BY last_seen""",
    ):
        for r in run(c, sql, t=tenant):
            if mac := client_identity.mac_text(r.mac):
                out[r.site, r.ip] = (mac, r.since)
    return out


def client_of(who, site, ip, hour):
    """The device that had this address in this hour: its MAC address, or the address."""
    mac, since = who.get((site, ip), (None, 0))
    return mac if mac and since < hour + HOUR else ip


def _service(name):
    """Whether a service has a name. Programs pick the others at random."""
    port = name.rpartition("/")[2]
    if name.partition(":")[2] in RISKY:
        return True
    return port.isdecimal() and (
        int(port) < 1024 or int(port) in flow_analysis.SERVICES
    )


def store(c, tenant, sites, hosts, who, a, b):
    """Write the hours from ``a`` until before ``b`` again, and what services were used."""
    run(
        c,
        "DELETE FROM behavior_hours WHERE tenant=:t AND bucket>=:a AND bucket<:b",
        t=tenant,
        a=a,
        b=b,
    )
    rows: dict[tuple, dict] = {}
    services: dict[tuple, list] = {}
    for (site, hour, ip), host in hosts.items():
        if site not in sites:
            continue
        client = client_of(who, site, ip, hour)
        sent = host.bytes()
        row = rows.setdefault(
            (site, client, hour),
            {"t": tenant, "s": site, "c": client, "b": hour, "sent": None, "i": 0, "o": 0},
        )  # fmt: skip
        # A device may have had two addresses in this hour.
        if sent is not None:
            row["sent"] = (row["sent"] or 0) + sent
        row["i"] = max(row["i"], len(host.inside))
        row["o"] = max(row["o"], len(host.outside))
        for name in host.used:
            if _service(name):
                seen = services.setdefault((site, client, name), [hour, hour])
                seen[0], seen[1] = min(seen[0], hour), max(seen[1], hour)
    run_many(
        c,
        """INSERT INTO behavior_hours(tenant,site,client,bucket,sent,inside,outside)
        VALUES(:t,:s,:c,:b,:sent,:i,:o)""",
        list(rows.values()),
    )
    run_many(
        c,
        """INSERT INTO behavior_services(tenant,site,client,service,first_seen,last_seen)
        VALUES(:t,:s,:c,:n,:f,:l) ON CONFLICT(tenant,site,client,service) DO UPDATE SET
        first_seen=CASE WHEN excluded.first_seen<behavior_services.first_seen
        THEN excluded.first_seen ELSE behavior_services.first_seen END,
        last_seen=CASE WHEN excluded.last_seen>behavior_services.last_seen
        THEN excluded.last_seen ELSE behavior_services.last_seen END""",
        [
            {"t": tenant, "s": site, "c": client, "n": name, "f": first, "l": last}
            for (site, client, name), (first, last) in sorted(services.items())
        ],
    )


# ------------------------------------------------------------------ what is normal


def sensitivity(c, tenant):
    """{site: level or None when it is off}, for sites that chose."""
    return {
        r.site: r.sensitivity if r.enabled else None
        for r in run(
            c,
            "SELECT site,enabled,sensitivity FROM behavior_sites WHERE tenant=:t",
            t=tenant,
        )
    }


def _expected(c, tenant):
    return set(
        run(
            c,
            "SELECT finding FROM suspicious_expected WHERE tenant=:t AND rule LIKE 'unusual%'",
            t=tenant,
        ).scalars()
    )


def past(c, tenant, site, client, ip, since, hour):
    """The hours of a device before this one, those under its IP address alone included."""
    return run(
        c,
        """SELECT bucket,MAX(sent) AS sent,MAX(inside) AS inside,MAX(outside) AS outside
        FROM behavior_hours WHERE tenant=:t AND site=:s AND bucket<:h
        AND (client=:who OR (client=:ip AND bucket>=:since)) GROUP BY bucket ORDER BY bucket""",
        t=tenant,
        s=site,
        h=hour,
        who=client,
        ip=ip,
        since=since,
    ).all()


def normal(rows, column, hour, skip=()):
    """(highest hour, highest at this time of the day, known) of a device. ``skip``: spans
    of hours that nobody called normal. Known: enough was seen to compare with."""
    values = [
        (r.bucket, getattr(r, column))
        for r in rows
        if getattr(r, column) is not None
        and not any(a <= r.bucket <= b for a, b in skip)
    ]
    known = (
        bool(values)
        and values[0][0] <= hour - LEARN
        and len({b // DAY for b, _ in values}) >= DAYS
    )
    clock = hour // HOUR % 24
    same = [
        v for b, v in values if min((b // HOUR - clock) % 24, (clock - b // HOUR) % 24) <= NEAR
    ]  # fmt: skip
    return max((v for _, v in values), default=0), max(same, default=0), known


class Judge:
    """Compares the newest hours of one organization with what is normal."""

    def __init__(self, c, tenant, sites, who, t):
        self.c, self.tenant, self.sites, self.who, self.t = c, tenant, sites, who, t
        self.levels = sensitivity(c, tenant)
        self.expected = _expected(c, tenant)
        self.began = {
            r.site: r.first
            for r in run(
                c,
                "SELECT site,MIN(bucket) AS first FROM behavior_hours WHERE tenant=:t GROUP BY site",
                t=tenant,
            )
        }
        self.kinds = {
            (r.site, r.mac): r.category
            for r in run(
                c,
                "SELECT site,mac,category FROM client_identities WHERE tenant=:t",
                t=tenant,
            )
        }
        self.held: dict[tuple, list] = defaultdict(list)
        for r in run(
            c,
            "SELECT * FROM behavior_findings WHERE tenant=:t ORDER BY first_hour",
            t=tenant,
        ).mappings():
            self.held[r["site"], r["client"], r["rule"]].append(dict(r))
        self.own = self._own()

    def _own(self):
        """Addresses of Stratum itself and of approved scanners: they look at everything."""
        import auto_quarantine
        import decoys

        servers = set(auto_quarantine._server_addresses(self.t))
        relays = {
            r.lan_address
            for r in run(
                self.c,
                """SELECT lan_address FROM site_connectors WHERE tenant=:t
                AND revoked IS NULL AND lan_address IS NOT NULL""",
                t=self.tenant,
            )
        }
        approved = decoys._scanners(self.c, self.tenant)
        return servers | relays, approved

    def _scans(self, site, ip):
        own, approved = self.own
        if ip in own:
            return True
        address = ipaddress.ip_address(ip)
        return any(
            address.version == net.version and address in net
            for net in approved.get(site, ())
        )

    def look(self, site, hour, ip, host):
        level = self.levels.get(site, "normal")
        if site not in self.sites or not level:
            return
        limits = LEVELS[level]
        sent, inside, outside = host.bytes() or 0, len(host.inside), len(host.outside)
        client = client_of(self.who, site, ip, hour)
        scans = self._scans(site, ip)
        over = {
            "upload": sent >= limits["upload"][0],
            "spread": inside >= limits["spread"][0] and not scans,
            "contacts": outside >= limits["contacts"][0] and not scans,
        }
        new = set() if scans else self._new_services(site, client, ip, hour, host)
        if not any(over.values()) and not new:
            return
        since = self.who.get((site, ip), (None, 0))[1]
        rows = past(self.c, self.tenant, site, client, ip, since, hour)
        about = (site, client, ip, hour)
        fixed = self.kinds.get((site, client)) in FIXED
        if over["upload"]:
            self._upload(about, rows, host, sent, limits["upload"][1], fixed)
        for kind, count, column in (
            ("spread", inside, "inside"),
            ("contacts", outside, "outside"),
        ):
            if over[kind]:
                self._many(about, rows, host, kind, column, count, limits[kind])
        if new and rows and rows[0].bucket <= hour - LEARN:
            for name in sorted(new):
                self._service(about, host, name, fixed)

    def _skip(self, site, client, rule):
        """Hours of findings that nobody called normal."""
        return [
            (f["first_hour"], f["last_hour"])
            for f in self.held[site, client, rule]
            if f["finding"] not in self.expected
        ]

    def _upload(self, about, rows, host, sent, times, fixed):
        site, client, _, hour = about
        most, usual, known = normal(
            rows, "sent", hour, self._skip(site, client, RULES["upload"])
        )
        if not known or sent < times * usual:
            return
        amount = sent >= times * most
        severity = "low"
        if amount and (fixed or sent >= LARGE):
            severity = "high"
        elif amount and sent >= GB:
            severity = "medium"  # people do send a few hundred megabytes now and then
        elif fixed:
            severity = "medium"
        # Of both counts of the same traffic, the one the figure is from.
        best = max(host.known, key=lambda s: host.sent[s])
        to = [(a, n) for (s, a), n in host.to.items() if s == best]
        to.sort(key=lambda x: (-x[1], x[0]))
        self._found(
            "upload",
            about,
            severity,
            {
                "value": sent,
                "most": most,
                "usual": usual,
                "time": not amount,
                "to": to[:TOP],
                "more": max(0, len(to) - TOP),
            },
        )

    def _many(self, about, rows, host, kind, column, count, limit):
        site, client, _, hour = about
        most, usual, known = normal(
            rows, column, hour, self._skip(site, client, RULES[kind])
        )
        fresh = False
        if not known:
            # Somebody plugged in a computer and looks around: there is nothing to compare
            # with, but no device needs this many. Not while the whole site is new.
            fresh = (
                kind == "spread"
                and count >= max(CROWD, limit[0])
                and self.began.get(site, hour) <= hour - LEARN
            )
            if not fresh:
                return
        elif count < limit[1] * most:
            return
        peers = getattr(host, column)
        ports = Counter(s for used in peers.values() for s in used)
        risky = sum(1 for used in peers.values() if used & RISKY)
        severity = "high" if risky * 2 >= count else "medium"
        if kind == "contacts" and severity == "medium":
            web = sum(1 for used in peers.values() if used & USUAL)
            severity = "low" if web * 2 >= count else "medium"
        self._found(
            kind,
            about,
            severity,
            {
                "value": count,
                "most": most,
                "usual": usual,
                "new": fresh,
                "ports": ports.most_common(TOP),
                "blocked": len(host.blocked & set(peers)),
                "to": sorted(peers, key=_order)[:TOP],
                "more": max(0, count - TOP),
            },
        )

    def _new_services(self, site, client, ip, hour, host):
        """Services this device never used before, when it always used the same few."""
        used = {
            n for n in host.used
            if _service(n) and (n.partition(":")[2] in RISKY or n[:4] == "out:" and n[4:] not in USUAL)
        }  # fmt: skip
        if not used:
            return set()
        known = {
            r.service: r
            for r in run(
                self.c,
                """SELECT service,MIN(first_seen) AS first,MAX(last_seen) AS last
                FROM behavior_services WHERE tenant=:t AND site=:s AND client IN (:who,:ip)
                GROUP BY service""",
                t=self.tenant,
                s=site,
                who=client,
                ip=ip,
            )
        }
        for name in used:  # one that is a finding already goes on
            for f in self.held[site, client, RULES["service"]]:
                if json.loads(f["detail"])["service"] == name and f["last_seen"] < hour + HOUR:  # fmt: skip
                    self._write(f, last_hour=hour)
        # What is a finding is not normal, and must not hide the next one.
        odd = {
            json.loads(f["detail"])["service"]
            for f in self.held[site, client, RULES["service"]]
            if f["finding"] not in self.expected
        }
        before = [r for n, r in known.items() if r.first < hour - HOUR and n not in odd]
        settled = before and all(r.first <= hour - LEARN for r in before)
        if not settled or len(before) > FEW:
            return set()
        return {n for n in used if known.get(n) and known[n].first >= hour - HOUR}

    def _service(self, about, host, name, fixed):
        there, _, service = name.partition(":")
        risky = service in RISKY
        if not fixed and not risky:
            return
        site, client, _, _ = about
        if any(
            json.loads(f["detail"])["service"] == name
            for f in self.held[site, client, RULES["service"]]
        ):
            return
        peers = host.inside if there == "in" else host.outside
        to = sorted((a for a, used in peers.items() if service in used), key=_order)
        self._found(
            "service",
            about,
            "medium" if risky else "low",
            {
                "value": host.used[name],
                "service": name,
                "to": to[:TOP],
                "more": max(0, len(to) - TOP),
            },
            name,
        )

    def _found(self, kind, about, severity, detail, mark=""):
        site, client, ip, hour = about
        rule = RULES[kind]
        held = self.held[site, client, rule]
        detail["hour"] = hour
        for f in reversed(held if kind != "service" else []):
            if hour - f["last_hour"] > EPISODE:
                break
            if f["finding"] in self.expected:
                if f["first_hour"] <= hour <= f["last_hour"]:
                    return  # this hour was called normal
                continue
            values = {
                "first_hour": min(hour, f["first_hour"]),
                "last_hour": max(hour, f["last_hour"]),
            }
            if detail["value"] >= json.loads(f["detail"])["value"]:
                values["detail"] = json.dumps(detail)
            if _rank(severity) > _rank(f["severity"]):
                values["severity"] = severity
            self._write(f, **values)
            return
        finding = f"{rule}:{site}:{client}:{mark + ':' if mark else ''}{hour}"
        row = {
            "tenant": self.tenant,
            "finding": finding,
            "site": site,
            "rule": rule,
            "client": client,
            "mac": client if client != ip else None,
            "ip": ip,
            "severity": severity,
            "detail": json.dumps(detail),
            "first_hour": hour,
            "last_hour": hour,
            "found": self.t,
            "last_seen": min(self.t, hour + HOUR - 1),
        }
        if run(
            self.c,
            f"""INSERT INTO behavior_findings({",".join(row)})
            VALUES({",".join(":" + k for k in row)}) ON CONFLICT(tenant,finding) DO NOTHING""",
            **row,
        ).rowcount:
            held.append(row)

    def _write(self, f, **values):
        values["last_seen"] = max(
            f["last_seen"], min(self.t, values["last_hour"] + HOUR - 1)
        )
        f.update(values)
        run(
            self.c,
            f"""UPDATE behavior_findings SET {",".join(f"{k}=:{k}" for k in values)}
            WHERE tenant=:tenant AND finding=:finding""",
            tenant=self.tenant,
            finding=f["finding"],
            **values,
        )


def _rank(severity):
    return ("low", "medium", "high").index(severity)


def _order(address):
    ip = ipaddress.ip_address(address)
    return ip.version, int(ip)


# ------------------------------------------------------------------ the worker


def _claim(t):
    """[(tenant, done, full)] whose turn it is. One worker gets each."""
    with db.engine.begin() as c:
        run(
            c,
            """INSERT INTO behavior_turns(tenant,due,done,full_at)
            SELECT id,0,0,0 FROM organizations WHERE id NOT IN (SELECT tenant FROM behavior_turns)
            ON CONFLICT(tenant) DO NOTHING""",
        )
        rows = run(
            c,
            "UPDATE behavior_turns SET due=:n WHERE due<=:t RETURNING tenant,done,full_at",
            t=t,
            n=t + EVERY,
        ).all()
    return [(r.tenant, r.done, r.full_at <= t - PART) for r in rows]


def _oldest(c, tenant, t):
    """Where to begin: the first hour that is whole in what is kept, or None."""
    found = [
        run(
            c, "SELECT MIN(bucket) FROM firewall_flows WHERE tenant=:t", t=tenant
        ).scalar(),
        run(
            c,
            """SELECT MIN(u.bucket) FROM flow_usage u JOIN flow_exporters e ON e.id=u.exporter
            WHERE e.tenant=:t AND u.step=300""",
            t=tenant,
        ).scalar(),
    ]
    found = [f for f in found if f]
    if not found:
        return None
    first = max(min(found), t - history.seconds("behavior"))
    return first - first % HOUR


def turn(tenant, done=0, full=False, t=None):
    """Add up what is new, then compare its hours with what is normal. Also hours that
    were missed or came in late, and never the history a first turn reads."""
    t = t or now()
    stop = time.monotonic() + BUDGET
    end = t - t % HOUR + HOUR
    with db.engine.connect() as c:
        first = _oldest(c, tenant, t)
    if first is None:
        return
    a = first
    if done:
        a = max(first, min(done, end - (FULL if full else AGAIN)))
    judged = max(a, end - DAY) if done else end - AGAIN
    while a < end:
        b = min(a + PART, end)
        with db.engine.begin() as c:
            sites = set(
                run(c, "SELECT name FROM sites WHERE tenant=:t", t=tenant).scalars()
            )
            who = owners(c, tenant)
            hosts = read(c, tenant, a, b)
            store(c, tenant, sites, hosts, who, a, b)
            if b > judged:
                judge = Judge(c, tenant, sites, who, t)
                for (site, hour, ip), host in sorted(hosts.items(), key=lambda x: x[0]):
                    if hour >= judged:
                        judge.look(site, hour, ip, host)
            run(
                c,
                """UPDATE behavior_turns SET done=:d,
                full_at=CASE WHEN :f=1 THEN :t ELSE full_at END WHERE tenant=:tenant""",
                d=b - HOUR if b == end else b,
                f=int(full and b == end),
                t=t,
                tenant=tenant,
            )
        a = b
        if time.monotonic() > stop:
            return  # it goes on from here in the next turn


def work(t=None):
    import dbfailover

    if dbfailover.mode() != "primary":
        return  # the fallback only collects
    t = t or now()
    for tenant, done, full in _claim(t):
        try:
            turn(tenant, done, full, t)
        except Exception:
            LOG.exception("Learning the behavior of devices failed.")


async def worker():
    while True:
        try:
            await asyncio.to_thread(work)
        except Exception:
            LOG.exception("Learning the behavior of devices failed.")
        await asyncio.sleep(30)


def prune(c, t):
    """From history.prune."""
    cut = {"cut": t - history.seconds("behavior")}
    gone = run(c, "DELETE FROM behavior_hours WHERE bucket<:cut", **cut).rowcount
    gone += run(c, "DELETE FROM behavior_services WHERE last_seen<:cut", **cut).rowcount
    run(
        c,
        """DELETE FROM suspicious_expected WHERE rule LIKE 'unusual%' AND EXISTS(
        SELECT 1 FROM behavior_findings f WHERE f.tenant=suspicious_expected.tenant
        AND f.finding=suspicious_expected.finding AND f.last_seen<:cut)""",
        **cut,
    )
    gone += run(c, "DELETE FROM behavior_findings WHERE last_seen<:cut", **cut).rowcount
    return gone


# ------------------------------------------------------------------ findings


def size(n):
    for unit, step in (("TB", 10**12), ("GB", GB), ("MB", MB), ("KB", 1000)):
        if n >= step:
            return f"{n / step:.1f}".rstrip("0").rstrip(".") + f" {unit}"
    return f"{n} bytes"


def _named(service):
    """in:tcp/445 as people say it."""
    proto, _, port = service.rpartition(":")[2].partition("/")
    number = {"tcp": 6, "udp": 17}.get(proto)
    if not number or not port.isdecimal():
        return proto.upper()
    return flow_analysis.service_name("", number, int(port))


def words(rule, detail):
    """One sentence on what was seen, without addresses."""
    kind, n = KIND[rule], detail["value"]
    if kind == "upload":
        if detail["time"]:
            return (
                f"{size(n)} sent to the internet in one hour. At this time of the day it was "
                f"{size(detail['usual'])} at most."
            )
        return f"{size(n)} sent to the internet in one hour. Before, {size(detail['most'])} at most."
    if kind == "service":
        where = "inside the network" if detail["service"][:3] == "in:" else "on the internet"  # fmt: skip
        return f"First use of {_named(detail['service'])} {where}. It always used the same few services."
    where = "inside the network" if kind == "spread" else "on the internet"
    if detail.get("new"):
        return f"{n:,} addresses {where} contacted in one hour, by a device that is new here."
    return f"{n:,} addresses {where} contacted in one hour. Before, {detail['most']:,} at most."


def current(c, user, site="", since=0):
    """The findings in scope that were seen since then, with their details read."""
    return [
        dict(r, detail=json.loads(r["detail"]))
        for r in run(
            c,
            """SELECT f.* FROM behavior_findings f LEFT JOIN behavior_sites s
            ON s.tenant=f.tenant AND s.site=f.site WHERE f.tenant=:tenant
            AND (:scope='' OR f.site=:scope) AND (:site='' OR f.site=:site)
            AND f.last_seen>=:since AND COALESCE(s.enabled,1)=1
            ORDER BY f.last_seen DESC,f.finding LIMIT 2000""",
            site=site or "",
            since=since,
            **scope(user),
        ).mappings()
    ]


def evidence(c, tenant, f):
    """(label, value) pairs for Suspicious clients. "Where to" names addresses, which
    people without the right to see clients do not get."""
    d, kind = f["detail"], KIND[f["rule"]]
    out = [("What happened", words(f["rule"], d))]
    addresses = [x[0] if isinstance(x, list) else x for x in d["to"]]
    names = flow_analysis.host_names(c, tenant, f["site"], addresses)

    def shown(x):
        address, amount = x if isinstance(x, list) else (x, None)
        name = names.get(address)
        text = f"{name} ({address})" if name and name != address else address
        return text + (f": {size(amount)}" if amount else "")

    if d["to"]:
        more = f" and {d['more']:,} more" if d["more"] else ""
        out.append(("Where to", ", ".join(map(shown, d["to"])) + more))
    if kind in ("spread", "contacts"):
        out.append(("Services", ", ".join(f"{_named(p)} ({n:,})" for p, n in d["ports"])))  # fmt: skip
        if d["blocked"]:
            out.append(("Blocked or no answer", f"{d['blocked']:,} of {d['value']:,}"))
    hours = (f["last_hour"] - f["first_hour"]) // HOUR + 1
    if hours > 1 and kind != "service":
        out.append(("Went on for", f"{hours} hours"))
    return out


def _names(c, tenant, found):
    """{(site, client): name} for alerts and incidents."""
    by_site = defaultdict(set)
    for f in found:
        by_site[f["site"]].add(f["ip"])
    named = {s: flow_analysis.host_names(c, tenant, s, ips) for s, ips in by_site.items()}  # fmt: skip
    return {
        (f["site"], f["client"]): named[f["site"]].get(f["ip"]) or f["ip"]
        for f in found
    }


HEAD = {
    "upload": "Unusual upload",
    "spread": "Unusually many devices contacted",
    "contacts": "Unusually many internet addresses contacted",
    "service": "Unusual service",
}


def alerts(c, tenant, site, old=None):
    """key, label, down, words for the rule "behavior" (alerts.py)."""
    t = now()
    told = {k for k, down in (old or {}).items() if down and k[0] != "~"}
    done = _expected(c, tenant)
    user = {"tenant": tenant, "scope": ""}
    found = [
        f
        for f in current(c, user, site, t - CALM)
        if f["severity"] != "low" and f["finding"] not in done
    ]
    names = _names(c, tenant, found)
    fresh = [f for f in found if f["finding"] not in told]
    fresh.sort(key=lambda f: (-_rank(f["severity"]), -f["found"]))
    late = {f["finding"] for f in fresh[MANY:]}
    for f in found:
        if f["finding"] not in late:
            label = f"{names[f['site'], f['client']]} · {HEAD[KIND[f['rule']]]}"
            text = f" · {words(f['rule'], f['detail'])} More in Security › Suspicious clients."
            yield f["finding"], label, True, (text, "")
    if late:
        yield (
            "many",
            "Unusual behavior",
            True,
            (f" · of {len(late)} more devices. See Security › Suspicious clients.", ""),
        )
    here = {f["finding"] for f in found} | ({"many"} if late else set())
    for key in sorted(told - here):
        rule = HEAD.get(KIND.get(key.partition(":")[0], ""), "Unusual behavior")
        yield key, rule, False, ("", " · over")


def incident_events(c, tenant, since, until):
    """What incidents.py groups with other alarms."""
    done = _expected(c, tenant)
    found = [
        f
        for f in current(c, {"tenant": tenant, "scope": ""}, "", since)
        if f["finding"] not in done and f["last_seen"] <= until
    ]
    for f in found:
        yield {
            "site": f["site"],
            "key": f["finding"],
            "at": min(f["found"], f["last_seen"]),
            "last": f["last_seen"],
            "severity": f["severity"],
            "title": HEAD[KIND[f["rule"]]],
            "text": words(f["rule"], f["detail"]),
            "ip": f["ip"],
            "mac": f["mac"],
            "page": "suspicious",
        }


# ------------------------------------------------------------------ console


def overview(user, site=""):
    """Per site: whether it is on, what it hears, and how far the learning is."""
    require_clients(user)
    if user["scope"] and site and site != user["scope"]:
        raise HTTPException(403, "Site unavailable")
    t = now()
    params = {"site": site or "", **scope(user)}
    where = "tenant=:tenant AND (:scope='' OR site=:scope) AND (:site='' OR site=:site)"
    with db.engine.connect() as c:
        chosen = {
            r["site"]: r
            for r in run(
                c, f"SELECT * FROM behavior_sites WHERE {where}", **params
            ).mappings()
        }
        heard = {
            r.site: r
            for r in run(
                c,
                f"""SELECT site,COUNT(*) AS devices,MIN(first) AS first,MAX(last) AS last,
                SUM(CASE WHEN first<=:ago AND days>=:days THEN 1 ELSE 0 END) AS known,
                MAX(measured) AS measured FROM (
                SELECT site,client,MIN(bucket) AS first,MAX(bucket) AS last,
                COUNT(DISTINCT bucket/86400) AS days,
                MAX(CASE WHEN sent IS NULL THEN 0 ELSE 1 END) AS measured
                FROM behavior_hours WHERE {where} GROUP BY site,client) x GROUP BY site""",
                ago=t - LEARN,
                days=DAYS,
                **params,
            )
        }
        names = run(
            c,
            """SELECT name FROM sites WHERE tenant=:tenant AND (:scope='' OR name=:scope)
            AND (:site='' OR name=:site) ORDER BY name""",
            **params,
        ).scalars().all()  # fmt: skip
    out = []
    for name in names:
        row, h = chosen.get(name), heard.get(name)
        out.append(
            {
                "site": name,
                "enabled": bool(row["enabled"]) if row else True,
                "sensitivity": row["sensitivity"] if row else "normal",
                "devices": h.devices if h else 0,
                "known": int(h.known) if h else 0,
                "since": h.first if h else None,
                "last": h.last if h else None,
                "ready": h.first + LEARN if h else None,
                "measured": bool(h and h.measured),
            }
        )
    return {
        "sites": out,
        "learn_days": LEARN // DAY,
        "keep_days": int(history.days("behavior")),
        "levels": {
            k: {kind: {"floor": f, "times": n} for kind, (f, n) in v.items()}
            for k, v in LEVELS.items()
        },
        "generated": t,
    }


def save(user, data: Setup):
    require_admin(user)
    if user["scope"] and data.site != user["scope"]:
        raise HTTPException(403, "Site unavailable")
    with db.engine.begin() as c:
        if not run(
            c,
            "SELECT 1 FROM sites WHERE tenant=:t AND name=:s",
            t=user["tenant"],
            s=data.site,
        ).first():
            raise HTTPException(404, "Site unavailable")
        run(
            c,
            """INSERT INTO behavior_sites(tenant,site,enabled,sensitivity,changed,actor)
            VALUES(:t,:s,:e,:v,:n,:a) ON CONFLICT(tenant,site) DO UPDATE SET
            enabled=excluded.enabled,sensitivity=excluded.sensitivity,
            changed=excluded.changed,actor=excluded.actor""",
            t=user["tenant"],
            s=data.site,
            e=int(data.enabled),
            v=data.sensitivity,
            n=now(),
            a=user["name"],
        )
        audit(
            c,
            user,
            "Unusual behavior alerts",
            f"{data.sensitivity} sensitivity" if data.enabled else "off",
            data.site,
        )
    return {"ok": True}


COLUMN = {"upload": "sent", "spread": "inside", "contacts": "outside"}


def chart(user, finding):
    """The two weeks around a finding, hour by hour. Names nobody."""
    require_clients(user)
    with db.engine.connect() as c:
        f = (
            run(
                c,
                """SELECT * FROM behavior_findings WHERE tenant=:tenant AND finding=:f
            AND (:scope='' OR site=:scope)""",
                f=finding,
                **scope(user),
            )
            .mappings()
            .first()
        )
        if not f or f["rule"] == RULES["service"]:
            raise HTTPException(404, "That finding is not current")
        column, d = COLUMN[KIND[f["rule"]]], json.loads(f["detail"])
        since = owners(c, user["tenant"]).get((f["site"], f["ip"]), (None, 0))[1]
        rows = past(
            c, user["tenant"], f["site"], f["client"], f["ip"], since, now() + HOUR
        )
    start = max(f["last_hour"] - 14 * DAY, 0)
    points = [
        [r.bucket, int(getattr(r, column))]
        for r in rows
        if r.bucket >= start and getattr(r, column) is not None
    ]
    return {
        "unit": "bytes" if column == "sent" else "addresses",
        "from": max(start, points[0][0]) if points else start,
        "until": max([f["last_hour"], *(p[0] for p in points)]) + HOUR,
        "points": points,
        "normal": d["usual"] if d.get("time") else d["most"],
        "same_time": bool(d.get("time")),
        "found": [f["first_hour"], f["last_hour"]],
    }
