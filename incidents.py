"""Overview › Incidents: alarms that belong together, as one incident per site.

A worker reads what the other parts of Stratum already found (``SOURCES``) once a minute
and copies it into incidents: the internet connection, devices and links, connectors,
intrusion detection, threat lists, DNS lookups and more. An event joins an incident when
something ties the two together (``_link``): the same client, the same device, an outage
that began with the site's internet connection, or, as the weakest tie, only the time.
The tie is kept with the event and shown, because close in time does not mean related.
Nothing here names a cause.

A module can add its own findings without a change here: a function
``incident_events(c, tenant, since, until)`` in a module of ``HOOKS`` yields dicts with
``site``, ``key`` (stable for the same finding), ``at`` and ``last`` (first and last
sighting), ``severity`` (high, medium, low), ``title``, ``text``, ``ip`` and ``mac``.
Optional: ``device``, ``port`` and ``page``, and ``ended`` for something that lasts: None
while it goes on, and it is over once no answer has it any more. It is asked every few minutes. Findings of
low severity join an incident and never start one.

DNS lookups and detections are about people, so everything here is for administrators.
See docs/incidents.md.
"""

from __future__ import annotations

import asyncio
import importlib
import json
import logging
import secrets
import time
from collections import defaultdict
from typing import Annotated, Literal

from fastapi import HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import inspect

import db
import history
from db import now, run
from tenancy import audit, require_admin

LOG = logging.getLogger(__name__)
MINUTE, HOUR, DAY = 60, 3600, 86400
EVERY = MINUTE
READ = 2 * HOUR  # how far back a turn reads
FULL = 2 * DAY  # and once an hour, for what a site reported late
SLOW = 300  # how often the sources that read many rows are asked
RELATED = 1800  # the same client or device within this time
CLOSE = 600  # close in time, counted from when the incident began
LONGEST = DAY  # an incident takes in nothing that began later than this
MOST = 2000  # events in one incident
AGAIN = 600  # a finding seen this long after its incident was resolved is a new one
QUIET = 1800  # an incident of outages is resolved by itself this long after the last
CALM = 300  # its alert is over sooner than that
SETTLE = 120  # what belongs together arrives within this time, then the alert goes out
BLIP = 60  # an internet outage shorter than this does not start an incident
BURST = 200  # blocked connections of one client in 10 minutes, and
TIMES = 10  # this many times its usual number
SHOWN = 500
MANY = 4  # the same thing this often within minutes is one entry
TOGETHER = 300
SPANS = (24, 168, 720, 2160, 8760)

RANK = {"high": 3, "medium": 2, "low": 1}
STATUSES = ("open", "acknowledged", "resolved")

# Modules that bring their own findings, once they have the function.
HOOKS = (
    "dns_lookups",
    "dns_blocking",
    "threat_feeds",
    "site_scans",
    "decoys",
    "call_quality",
    "behavior",
    "flare_watch",
    "flare_guard",
)
# What is over by itself. An incident with anything else waits for a person.
RECOVERS = ("internet", "wan", "issue", "connector", "synthetic", "flare_guard")
# Everyone at the site notices these.
WIDE = ("internet",)


def _event(source, site, ref, at, title, severity, **more):
    return {
        "source": source,
        "site": site,
        "ref": str(ref)[:300],
        "at": int(at),
        "last": int(more.pop("last", None) or at),
        "title": title[:300],
        "severity": severity,
        "lasting": "ended" in more,
        "ended": None,
        "text": "",
        "ip": None,
        "mac": None,
        "device": None,
        "port": "",
        "page": "",
        **more,
    }


# ------------------------------------------------------------------ the sources


def _internet(c, tenant, since, t):
    said = {
        "answered": "The provider's gateway still answered.",
        "silent": "The provider's gateway did not answer either.",
    }
    for r in run(
        c,
        "SELECT site,started,ended,gateway FROM site_outages WHERE tenant=:t AND ended>=:s",
        t=tenant,
        s=since,
    ):
        yield _event(
            "internet", r.site, r.started, r.started, "Internet down",
            "high" if r.ended - r.started >= BLIP else "low",
            last=r.ended,
            # The row grows with every ten seconds that were down.
            ended=None if r.ended >= t - 300 else r.ended,
            text=said.get(r.gateway, ""), page="internet",
        )  # fmt: skip


def _wan(c, tenant, since, t):
    for r in run(
        c,
        """SELECT w.device,w.name,w.main,w.since,w.isp,d.site FROM wan_links w
        JOIN devices d ON d.id=w.device WHERE d.tenant=:t AND w.status='down'
        AND d.offline_at IS NULL""",
        t=tenant,
    ):
        yield _event(
            "wan", r.site, f"{r.device}/{r.name}/{r.since}", r.since, "Internet link down",
            "high" if r.main else "medium", last=t, ended=None, device=r.device,
            port=r.name, text=r.isp or "", page="internet",
        )  # fmt: skip


# Slow wear and remarks join an incident. They are not one.
MILD = {"cable_errors", "link_slow", "optic_weak", "ups_overload", "meraki_alert", "fabric_mismatch"}
# One port, not the whole device.
PART = {"link_down", "err_disabled", "ups_battery"}


def _issues(c, tenant, since, t):
    import issues
    import timeline

    for r in run(
        c,
        """SELECT i.id,i.device,d.site,i.kind,i.subject,i.severity,i.detail,i.opened,i.closed
        FROM issues i JOIN devices d ON d.id=i.device
        WHERE d.tenant=:t AND (i.closed IS NULL OR i.closed>=:s)""",
        t=tenant,
        s=since,
    ):
        if r.kind in MILD:
            severity = "low"
        elif r.kind in PART or r.severity != "critical":
            severity = "medium"
        else:
            severity = "high"
        port = r.subject if r.kind in timeline.PORTS else ""
        yield _event(
            "issue", r.site, r.id, r.opened, issues.KINDS.get(r.kind, ("", r.kind))[1],
            severity, last=r.closed or t, ended=r.closed, device=r.device, port=port,
            text=". ".join(x for x in ("" if port else r.subject, r.detail) if x),
            page="monitoring",
        )  # fmt: skip


def _restarts(c, tenant, since, t):
    for r in run(
        c,
        """SELECT r.device,r.booted,d.site FROM device_restarts r JOIN devices d
        ON d.id=r.device WHERE d.tenant=:t AND r.booted>=:s AND r.booted<=:n""",
        t=tenant,
        s=since,
        n=t,
    ):
        yield _event(
            "restart", r.site, f"{r.device}/{r.booted}", r.booted, "Device restarted",
            "low", device=r.device, page="timeline",
        )  # fmt: skip


def _connectors(c, tenant, since, t):
    for r in run(
        c,
        """SELECT id,site,name,last_seen FROM site_connectors WHERE tenant=:t
        AND revoked IS NULL AND last_seen<:cut""",
        t=tenant,
        cut=t - 2 * MINUTE,
    ):
        yield _event(
            "connector", r.site, f"{r.id}/{r.last_seen}", r.last_seen,
            "Stratum Relay offline", "medium", last=t, ended=None, text=r.name,
            page="connectors",
        )  # fmt: skip


def _synthetics(c, tenant, since, t):
    import synthetics

    for r in run(
        c,
        """SELECT s.*,k.name,k.every FROM synthetic_state s JOIN synthetic_checks k
        ON k.id=s.check_id WHERE s.tenant=:t AND s.state='failed' AND s.fails>=:n
        AND k.enabled=1""",
        t=tenant,
        n=synthetics.FAILS,
    ).mappings():
        if synthetics.stale(r, r["every"], t):
            continue
        yield _event(
            "synthetic", r["site"], f"{r['check_id']}/{r['since']}", r["since"],
            f"Check failing: {r['name']}", "medium", last=t, ended=None,
            text=synthetics.explain(r["code"], json.loads(r["detail"])), page="synthetics",
        )  # fmt: skip


def _intrusion(c, tenant, since, t):
    """What one client did, as the page puts it: one event for all rules of a topic."""
    import intrusion
    import intrusion_words

    found: dict[tuple, list] = defaultdict(list)
    for r in run(
        c,
        f"""SELECT m.site,m.client,m.topic,m.severity,m.host,m.name,m.first_seen,m.last_seen
        FROM intrusion_matches m WHERE m.tenant=:t AND m.last_seen>=:s
        AND {intrusion.VIEWS[""]} ORDER BY m.last_seen DESC,m.sid,m.host LIMIT 5000""",
        t=tenant,
        s=since,
    ).mappings():
        found[r["site"], r["client"], r["topic"]].append(r)
    names = intrusion._names(
        c, tenant, [{"site": site, "client": client} for site, client, _ in found]
    )
    for (site, client, topic), rows in found.items():
        severity = max((r["severity"] for r in rows), key=lambda s: RANK.get(s, 0))
        hosts = [r["host"] for r in rows if r["host"]]
        words = intrusion_words.tell(
            topic, severity, names.get((site, client)) or client, hosts, rows[0]["name"]
        )
        yield _event(
            "intrusion", site, f"{topic}/{client}", min(r["first_seen"] for r in rows),
            words["head"], severity, last=max(r["last_seen"] for r in rows), ip=client,
            text=f"Rule: {rows[0]['name']}"
            + (f" and {len(rows) - 1} more" if len(rows) > 1 else ""),
            page="intrusion",
        )  # fmt: skip


def _lan(c, tenant, since, t):
    import lan_threats

    for r in run(
        c,
        """SELECT * FROM arp_threats WHERE tenant=:t AND ignored IS NULL AND severity<>'low'
        AND (closed IS NULL OR closed>=:s)""",
        t=tenant,
        s=since,
    ).mappings():
        if not lan_threats.settled(r):
            continue
        yield _event(
            "arp", r["site"], f"{r['id']}/{r['first_seen']}", r["first_seen"],
            f"Possible ARP spoofing of {r['ip']}" if r["ip"] else "Possible ARP spoofing",
            r["severity"], last=r["last_seen"], ended=r["closed"], mac=r["mac"],
            text=lan_threats.KINDS.get(r["kind"], ""), page="lan-threats",
        )  # fmt: skip
    known = lan_threats._known(c, tenant)
    bound = lan_threats._bound(c, tenant)
    for r in lan_threats._sources(c, tenant, ""):
        if not r["last_seen"] or r["last_seen"] < t - lan_threats.ACTIVE:
            continue
        if lan_threats._status(r, known, bound)[0] != "unknown":
            continue
        answers = set(r["evidence"]) - {"blocked", "place"}
        yield _event(
            "dhcp", r["site"], r["id"], r["first_seen"] or r["last_seen"],
            "Unknown DHCP server", "high" if answers else "low", last=r["last_seen"],
            ended=None, ip=r["ip"], mac=r["mac"], page="lan-threats",
            text="It answers clients." if answers else "A switch blocked it.",
        )  # fmt: skip


def _quarantines(c, tenant, since, t):
    """What was done about a client, next to what it did."""
    for r in run(
        c,
        """SELECT id,site,mac,ip,started,actor,reason FROM quarantines WHERE tenant=:t
        AND started>=:s""",
        t=tenant,
        s=since,
    ):
        yield _event(
            "quarantine", r.site, r.id, r.started, "Client put in quarantine", "low",
            ip=r.ip, mac=r.mac, page="quarantine",
            text=". ".join(x for x in (f"By {r.actor}" if r.actor else "", r.reason) if x),
        )  # fmt: skip


def _threats(c, tenant, since, t):
    """Firewall logs that name a listed address or domain, from the lists of
    threat_feeds. Not used once that module brings its own findings."""
    import threat_feeds

    if hasattr(threat_feeds, "incident_events"):
        return
    user = {"tenant": tenant, "scope": ""}
    found = threat_feeds.scan(c, user, "", t - since)
    groups: dict[tuple, list] = defaultdict(list)
    for f in found["flows"]:
        groups[f["direction"], f["site"], f["internal"]].append(
            (f, f["external"], f["action"] == "block")
        )
    for q in found["dns"]:
        if q["internal"]:
            groups["dns", q["site"], q["internal"]].append((q, q["name"], bool(q["blocked"])))  # fmt: skip
    titles = {
        "out": "Connected to a known bad address",
        "in": "Reached from a known bad address",
        "dns": "Looked up a known bad name",
    }
    for (way, site, client), rows in groups.items():
        worst, lists, names = "low", set(), []
        for f, name, blocked in rows:
            hits = threat_feeds.describe(f["hits_list"])
            lists |= {h["name"] for h in hits}
            names.append(name)
            level = hits[0]["severity"]
            if blocked:
                level = (
                    "medium" if hits[0]["category"] in threat_feeds.BEACON else "low"
                )
            worst = max(worst, level, key=RANK.__getitem__)
        names = sorted(set(names))
        stopped = all(blocked for *_, blocked in rows)
        last = max(f["last"] for f, *_ in rows)
        yield _event(
            "threat", site, f"{way}/{client}", last, titles[way], worst,
            ip=client, page="suspicious",
            text=", ".join(names[:3])
            + (f" and {len(names) - 3} more" if len(names) > 3 else "")
            + f". On {', '.join(sorted(lists)[:3])}."
            + (" Blocked." if stopped else ""),
        )  # fmt: skip


def _blocked(c, tenant, since, t):
    """A client whose connections a firewall suddenly blocks by the hundreds."""
    import threat_feeds

    rows = run(
        c,
        """SELECT site,src,bucket,SUM(hits) AS hits FROM firewall_flows WHERE tenant=:t
        AND action='block' AND bucket>=:s GROUP BY site,src,bucket HAVING SUM(hits)>=:n""",
        t=tenant,
        s=max(since, t - READ),
        n=BURST,
    ).all()
    for r in rows:
        if threat_feeds._public_ip(r.src):
            continue  # the internet knocks at every firewall
        usual = run(
            c,
            """SELECT SUM(hits) FROM firewall_flows WHERE tenant=:t AND site=:s AND src=:i
            AND action='block' AND bucket>=:a AND bucket<:b""",
            t=tenant,
            s=r.site,
            i=r.src,
            a=r.bucket - DAY,
            b=r.bucket,
        ).scalar()
        if r.hits < TIMES * int(usual or 0) / 144:
            continue
        yield _event(
            "blocked", r.site, f"{r.src}/{r.bucket}", r.bucket, "Burst of blocked connections",
            "low", last=r.bucket, ip=r.src, page="firewall",
            text=f"{int(r.hits):,} within 10 minutes.",
        )  # fmt: skip


def _hook(name):
    def read(c, tenant, since, t):
        try:
            found = getattr(importlib.import_module(name), "incident_events", None)
        except ModuleNotFoundError as e:
            if e.name != name:
                raise
            return
        if not found:
            return
        for x in found(c, tenant, since, t):
            more = {k: x[k] for k in ("ip", "mac", "device") if x.get(k)}
            more |= {k: str(x.get(k) or "") for k in ("text", "port", "page")}
            if "ended" in x:
                more["ended"] = x["ended"]
            severity = x["severity"] if x["severity"] in RANK else "low"
            yield _event(name, x["site"], x["key"], x["at"], x["title"], severity,
                         last=x["last"], **more)  # fmt: skip

    return read


SOURCES = {
    "internet": _internet,
    "wan": _wan,
    "issue": _issues,
    "restart": _restarts,
    "connector": _connectors,
    "synthetic": _synthetics,
    "intrusion": _intrusion,
    "lan": _lan,
    "quarantine": _quarantines,
    "threat": _threats,
    "blocked": _blocked,
    **{name: _hook(name) for name in HOOKS},
}
SELDOM = ("threat", "blocked", *HOOKS)
# Where the events of a reader are kept under another name.
NAMED = {"lan": ("arp", "dhcp")}
OUTAGES = ("internet", "wan", "connector", "synthetic")


def _outage(e):
    """Something that stopped working, not something that somebody did."""
    import issues

    return e["source"] in OUTAGES or (
        e["source"] == "issue"
        and e["title"]
        in {issues.KINDS[k][1] for k in ("device_down", "link_down", "neighbor_down")}
    )


# ------------------------------------------------------------------ what belongs together


def _end(e, t):
    return t if e["live"] else e["ended"] or e["last"]


def _gap(e, x, t):
    """Seconds between an event that began at e["at"] and the time that x lasted."""
    return max(x["at"] - e["at"], e["at"] - _end(x, t), 0)


def _same_client(e, x):
    if e["mac"] and x["mac"]:
        return e["mac"] == x["mac"]
    return bool(e["ip"] and e["ip"] == x["ip"])


def _link(e, x, begun, t):
    """(strength, seconds, how) of the tie between a new event and one of an incident
    that began at ``begun``, or None. The strongest is 0."""
    gap = _gap(e, x, t)
    if gap <= RELATED and abs(e["at"] - begun) <= LONGEST:
        if _same_client(e, x):
            return 0, gap, "client"
        if e["device"] and e["device"] == x["device"]:
            return 1, gap, "device"
    if (
        gap <= CLOSE
        and abs(e["at"] - begun) <= LONGEST
        and (x["source"] in WIDE and _outage(e) or e["source"] in WIDE and _outage(x))
    ):
        return 2, gap, "site"
    if abs(e["at"] - begun) <= CLOSE:
        return 3, abs(e["at"] - begun), "time"
    return None


# ------------------------------------------------------------------ the worker


def _read(tenant, since, t, seldom):
    """({source: events}) of every source that answered. One that fails is left out, so
    that nothing of it is taken as over."""
    out = {}
    for name, reader in SOURCES.items():
        if name in SELDOM and not seldom:
            continue
        try:
            with db.engine.connect() as c:
                out[name] = list(reader(c, tenant, since, t))
        except Exception:
            LOG.exception("Incidents could not read %s.", name)
    return out


class Book:
    """The recent incidents of one organization while a turn runs."""

    def __init__(self, c, tenant, t):
        self.c, self.tenant, self.t = c, tenant, t
        self.cases: dict[str, dict] = {}
        self.events: dict[str, list] = defaultdict(list)
        self.known: dict[tuple, list] = defaultdict(list)
        self.touched: set[str] = set()
        for r in run(
            c,
            """SELECT * FROM incidents WHERE tenant=:t AND (last_at>=:s OR ended IS NULL
            OR status<>'resolved')""",
            t=tenant,
            s=t - FULL - DAY,
        ).mappings():
            self.cases[r["id"]] = dict(r)
        for r in run(
            c,
            """SELECT e.* FROM incident_events e JOIN incidents i ON i.id=e.incident
            WHERE i.tenant=:t AND (i.last_at>=:s OR i.ended IS NULL OR i.status<>'resolved')
            ORDER BY e.at""",
            t=tenant,
            s=t - FULL - DAY,
        ).mappings():
            self._hold(dict(r))
        self.sites = set(
            run(c, "SELECT name FROM sites WHERE tenant=:t", t=tenant).scalars()
        )
        self.devices = {
            r.id: r
            for r in run(c, "SELECT id,name,site,address FROM devices WHERE tenant=:t", t=tenant)
        }  # fmt: skip
        self.addressed = {(r.site, r.address): r.id for r in self.devices.values()}
        self.macs = None

    def _hold(self, e):
        self.events[e["incident"]].append(e)
        self.known[e["site"], e["source"], e["ref"]].append(e)

    def about(self, e):
        """Fill in whose address it is, so that a client is known by either."""
        if e["device"] not in self.devices:
            e["device"] = None
        if not e["device"] and e["ip"]:
            e["device"] = self.addressed.get((e["site"], e["ip"]))
        if e["mac"]:
            e["mac"] = e["mac"].lower()
        elif e["ip"]:
            if self.macs is None:
                self.macs = {
                    (r.site, r.ip): r.mac
                    for r in run(
                        self.c,
                        """SELECT site,ip,mac FROM client_identities WHERE tenant=:t
                        AND ip IS NOT NULL AND last_seen>=:s ORDER BY last_seen""",
                        t=self.tenant,
                        s=self.t - DAY,
                    )
                }
            e["mac"] = self.macs.get((e["site"], e["ip"]))
        e["device_name"] = self.devices[e["device"]].name if e["device"] else ""

    def seen(self, e, since):
        """Bring a known finding up to date. False when it is a new event."""
        held = self.known.get((e["site"], e["source"], e["ref"]))
        if not held:
            if e["lasting"]:
                return e["at"] < since
            if e["last"] < since:
                return True
            # A row that adds up says when it began and was last seen, not what was
            # between. One that began long ago is taken from when it was seen now.
            if e["last"] - e["at"] > HOUR:
                e["at"] = e["last"]
            return False
        old = held[-1]
        case = self.cases[old["incident"]]
        if not e["lasting"]:
            if e["last"] <= max(x["last"] for x in held):
                return True
            decided = case["decided"] if case["status"] == "resolved" else None
            if e["last"] - old["last"] > RELATED or (
                decided and e["last"] > decided + AGAIN
            ):
                e["at"] = e["at"] if e["at"] > old["last"] else e["last"]
                return False
        live = int(e["lasting"] and e["ended"] is None)
        fresh = {
            "last": old["last"] if live else e["last"],
            "ended": e["ended"],
            "live": live,
            "severity": max(e["severity"], old["severity"], key=RANK.__getitem__),
            "detail": e["text"][:500] or old["detail"],
            "title": e["title"],
        }
        if any(old[k] != v for k, v in fresh.items()):
            self.change(old, fresh)
        return True

    def change(self, old, fresh):
        old |= fresh
        run(
            self.c,
            """UPDATE incident_events SET last=:last,ended=:ended,live=:live,
            severity=:severity,detail=:detail,title=:title WHERE id=:id""",
            **{
                k: old[k]
                for k in ("last", "ended", "live", "severity", "detail", "title", "id")
            },
        )
        self.touched.add(old["incident"])

    def over(self, answered):
        """What went on and is in no answer any more has ended."""
        there = {
            (e["site"], e["source"], e["ref"])
            for events in answered.values()
            for e in events
            if e["lasting"] and e["ended"] is None
        }
        read = {s for name in answered for s in NAMED.get(name, (name,))}
        for events in list(self.events.values()):
            for e in events:
                key = (e["site"], e["source"], e["ref"])
                if e["live"] and e["source"] in read and key not in there:
                    self.change(e, {"live": 0, "ended": self.t, "last": self.t})

    def place(self, e):
        """The incident an event belongs to, or a new one. Low ones only join."""
        best = None
        for uid, case in self.cases.items():
            if case["site"] != e["site"] or len(self.events[uid]) >= MOST:
                continue
            # What a person closed takes in what was reported late, nothing newer.
            if case["status"] == "resolved" and e["last"] > case["decided"]:
                continue
            for x in self.events[uid]:
                tie = _link(e, x, case["started"], self.t)
                if tie and (best is None or tie[:2] < best[0][:2]):
                    best = tie, uid, x
        if best:
            tie, uid, x = best
            why = {"how": tie[2], "seconds": tie[1], "to": x["id"]}
        elif e["severity"] == "low":
            return
        else:
            uid, why = self.open(e), {"how": "first"}
        self.add(uid, e, why)

    def open(self, e, status="open"):
        uid = secrets.token_hex(8)
        self.cases[uid] = {
            "id": uid, "tenant": self.tenant, "site": e["site"], "status": status,
            "severity": e["severity"], "title": e["title"], "events": 0,
            "started": e["at"], "last_at": e["last"], "ended": None,
            "created": self.t, "raised": None,
            "decided": self.t if status == "resolved" else None, "decided_by": None,
        }  # fmt: skip
        run(
            self.c,
            """INSERT INTO incidents(id,tenant,site,status,severity,title,events,started,
            last_at,ended,created,raised,decided,decided_by) VALUES(:id,:tenant,:site,:status,
            :severity,:title,:events,:started,:last_at,:ended,:created,:raised,:decided,:decided_by)""",
            **self.cases[uid],
        )
        return uid

    def add(self, uid, e, why):
        row = {
            "id": secrets.token_hex(8),
            "incident": uid,
            "tenant": self.tenant,
            "live": int(e["lasting"] and e["ended"] is None),
            "detail": e["text"][:500],
            "why": json.dumps(why),
            **{
                k: e[k]
                for k in ("site", "source", "ref", "at", "last", "ended", "severity", "title",
                          "ip", "mac", "device", "device_name", "port", "page")
            },
        }  # fmt: skip
        if row["live"]:
            row["last"] = row[
                "at"
            ]  # its end is not known, and it is not written every minute
        run(
            self.c,
            f"""INSERT INTO incident_events({",".join(row)})
            VALUES({",".join(":" + k for k in row)})""",
            **row,
        )
        self._hold(row)
        self.touched.add(uid)
        case = self.cases[uid]
        case["started"] = min(case["started"], e["at"])

    def settle(self):
        """Work out title, severity and times again, and close what is over."""
        for uid, case in self.cases.items():
            events = self.events[uid]
            if uid not in self.touched and case["status"] == "resolved":
                continue
            if not events:
                continue
            severity = max((e["severity"] for e in events), key=RANK.__getitem__)
            lead = min(
                (e for e in events if e["severity"] == severity),
                key=lambda e: (e["at"], not e["source"] in WIDE),
            )
            live = any(e["live"] for e in events)
            last = max(e["ended"] or e["last"] for e in events)
            fresh = {
                "severity": severity,
                "title": titled(lead),
                "events": len(events),
                "started": min(e["at"] for e in events),
                "last_at": last,
                "ended": None if live else last,
                "raised": case["raised"],
                "status": case["status"],
                "decided": case["decided"],
                "decided_by": case["decided_by"],
            }
            if (
                RANK[severity] > RANK[case["severity"]]
                and severity == "high"
                and self.t - case["created"] >= SETTLE
            ):
                fresh["raised"] = self.t
            if (
                case["status"] != "resolved"
                and not live
                and self.t - last >= QUIET
                and _by_itself(events)
            ):
                fresh |= {"status": "resolved", "decided": self.t, "decided_by": None}
                _log(
                    self.c, uid, None, "resolved", "Everything in it recovered.", self.t
                )
            if any(case[k] != v for k, v in fresh.items()):
                case |= fresh
                run(
                    self.c,
                    f"UPDATE incidents SET {','.join(f'{k}=:{k}' for k in fresh)} WHERE id=:id",
                    id=uid,
                    **fresh,
                )


def _by_itself(events):
    return all(e["source"] in RECOVERS or e["severity"] == "low" for e in events)


def titled(e):
    where = " ".join(x for x in (e["device_name"], e["port"]) if x)
    return (f"{e['title']}: {where}" if where else e["title"])[:300]


def _log(c, incident, actor, action, body, t):
    run(
        c,
        """INSERT INTO incident_log(id,incident,at,actor,action,body)
        VALUES(:i,:n,:t,:a,:k,:b)""",
        # Two in one second keep their order.
        i=f"{time.time_ns():016x}{secrets.token_hex(4)}",
        n=incident,
        t=t,
        a=actor,
        k=action,
        b=body,
    )


def _claim(t):
    """[(tenant, since, full, seldom)] whose turn it is. One worker gets each."""
    with db.engine.begin() as c:
        for tenant in run(
            c,
            """SELECT DISTINCT s.tenant FROM sites s LEFT JOIN incident_turns i
            ON i.tenant=s.tenant WHERE i.tenant IS NULL ORDER BY s.tenant""",
        ).scalars().all():  # fmt: skip
            run(
                c,
                """INSERT INTO incident_turns(tenant,due,since) VALUES(:t,0,:s)
                ON CONFLICT(tenant) DO NOTHING""",
                t=tenant,
                s=t - DAY,
            )
        rows = run(
            c,
            """UPDATE incident_turns SET due=:n WHERE due<=:t
            RETURNING tenant,since,full_at,slow_at""",
            t=t,
            n=t + EVERY,
        ).all()
        turns = [
            (r.tenant, r.since, r.full_at <= t - HOUR, r.slow_at <= t - SLOW)
            for r in rows
        ]
        for tenant, _, full, seldom in turns:
            for column, now_due in (("full_at", full), ("slow_at", seldom)):
                if now_due:
                    run(
                        c,
                        f"UPDATE incident_turns SET {column}=:n WHERE tenant=:t",
                        n=t,
                        t=tenant,
                    )
    return turns


def turn(tenant, begun, full=False, t=None, seldom=True):
    """Read everything once and sort it into incidents."""
    t = t or now()
    answered = _read(tenant, t - (FULL if full else READ), t, seldom or full)
    with db.engine.begin() as c:
        # A turn that takes longer than a minute must not meet the next one.
        run(c, "UPDATE incident_turns SET due=due WHERE tenant=:t", t=tenant)
        book = Book(c, tenant, t)
        fresh = []
        for events in answered.values():
            for e in events:
                if e["site"] not in book.sites or e["at"] > t + MINUTE:
                    continue
                e["live"] = int(e["lasting"] and e["ended"] is None)
                if not book.seen(e, begun):
                    book.about(e)
                    fresh.append(e)
        book.over(answered)
        # In order of time, and what cannot start an incident after what can.
        fresh.sort(key=lambda e: (e["severity"] == "low", e["at"], e["source"] not in WIDE, e["ref"]))  # fmt: skip
        for e in fresh:
            book.place(e)
        book.settle()


def work(t=None):
    t = t or now()
    for tenant, since, full, seldom in _claim(t):
        try:
            turn(tenant, since, full, t, seldom)
        except Exception:
            LOG.exception("Grouping incidents failed.")


async def worker():
    while True:
        try:
            await asyncio.to_thread(work)
        except Exception:
            LOG.exception("Grouping incidents failed.")
        await asyncio.sleep(15)


def prune(c, cut):
    """From history.prune. What still goes on stays."""
    return run(
        c, "DELETE FROM incidents WHERE last_at<:cut AND ended IS NOT NULL", cut=cut
    ).rowcount


# ------------------------------------------------------------------ alerts (alerts.py)


def alerts(c, tenant, site, old=None):
    """key, label, down, words: one alert per incident, a second when it becomes serious
    later, and one when it is over."""
    t = now()
    told = {k.removeprefix("~").partition("/")[0] for k in old or {}}
    marks = {f"i{n}": k for n, k in enumerate(sorted(told))}
    for r in run(
        c,
        f"""SELECT * FROM incidents WHERE tenant=:t AND site=:s
        AND (status<>'resolved' {f"OR id IN ({','.join(':' + k for k in marks)})" if marks else ""})
        ORDER BY started,id""",
        t=tenant,
        s=site,
        **marks,
    ).mappings():
        uid = r["id"]
        if uid not in told and (r["severity"] == "low" or t - r["created"] < SETTLE):
            continue
        rows = (
            run(
                c,
                "SELECT source,severity,title FROM incident_events WHERE incident=:i ORDER BY at,id",
                i=uid,
            )
            .mappings()
            .all()
        )
        # An outage that is over needs nobody. A detection is over when somebody
        # dealt with it, or after a quiet day.
        calm = CALM if _by_itself(rows) else DAY
        down = r["status"] != "resolved" and (
            r["ended"] is None or t - r["ended"] < calm
        )
        if uid not in told and not down:
            continue
        over = (
            f" · resolved by {r['decided_by']}"
            if r["status"] == "resolved" and r["decided_by"]
            else " · over"
        )
        more = r["events"] - 1
        also = (
            f" · and {more} related {'event' if more == 1 else 'events'}"
            if more
            else ""
        )
        yield uid, r["title"], down, (f"{also} · More in Overview › Incidents.", over)
        if r["raised"]:
            yield (
                f"{uid}/high",
                r["title"],
                down,
                (" · an incident became serious. More in Overview › Incidents.", over),
            )


# ------------------------------------------------------------------ reading


def _scope(user, site):
    if site and user["scope"] and site != user["scope"]:
        raise HTTPException(403, "Site unavailable")
    return {"t": user["tenant"], "s": user["scope"] or site or ""}


COLUMNS = (
    "id,site,status,severity,title,events,started,last_at,ended,decided,decided_by"
)


def summary(user, site=""):
    """For the sidebar and the Security overview."""
    require_admin(user)
    with db.engine.connect() as c:
        r = run(
            c,
            """SELECT COALESCE(SUM(CASE WHEN status='open' THEN 1 ELSE 0 END),0) AS waiting,
            COALESCE(SUM(CASE WHEN status='acknowledged' THEN 1 ELSE 0 END),0) AS acknowledged,
            COALESCE(SUM(CASE WHEN status<>'resolved' AND severity='high' THEN 1 ELSE 0 END),0) AS high,
            COALESCE(SUM(CASE WHEN status<>'resolved' AND severity='medium' THEN 1 ELSE 0 END),0) AS medium,
            MAX(last_at) AS latest FROM incidents WHERE tenant=:t AND (:s='' OR site=:s)""",
            **_scope(user, site),
        ).one()
    return {
        "open": int(r.waiting),
        "acknowledged": int(r.acknowledged),
        "high": int(r.high),
        "medium": int(r.medium),
        "last": r.latest,
    }


def listing(user, site="", status="", hours=168):
    """Unresolved incidents whenever they began, and resolved ones of the period."""
    require_admin(user)
    if hours not in SPANS:
        raise HTTPException(422, f"Choose {', '.join(map(str, SPANS))} hours")
    if status not in ("", "unresolved", *STATUSES):
        raise HTTPException(422, "Unknown status")
    where = _scope(user, site)
    with db.engine.connect() as c:
        rows = [
            dict(r)
            for r in run(
                c,
                f"""SELECT {COLUMNS} FROM incidents WHERE tenant=:t AND (:s='' OR site=:s)
                AND (status<>'resolved' OR last_at>=:cut)
                AND (:w='' OR status=:w OR :w='unresolved' AND status<>'resolved')
                ORDER BY CASE status WHEN 'open' THEN 0 WHEN 'acknowledged' THEN 1 ELSE 2 END,
                CASE WHEN status='resolved' THEN 0 WHEN severity='high' THEN 0
                WHEN severity='medium' THEN 1 ELSE 2 END,started DESC,id LIMIT :n""",
                cut=now() - hours * HOUR,
                w=status,
                n=SHOWN + 1,
                **where,
            ).mappings()
        ]
        found = {r["id"]: r | {"titles": [], "sources": [], "clients": 0, "devices": 0} for r in rows[:SHOWN]}  # fmt: skip
        kinds: dict[str, dict] = defaultdict(dict)
        who: dict[str, tuple] = defaultdict(lambda: (set(), set()))
        for part in _chunks(list(found)):
            marks = {f"i{n}": k for n, k in enumerate(part)}
            for e in run(
                c,
                f"""SELECT incident,source,title,ip,mac,device FROM incident_events
                WHERE incident IN ({",".join(":" + k for k in marks)}) ORDER BY at,id""",
                **marks,
            ).mappings():
                held = kinds[e["incident"]]
                held[_kind(e)] = held.get(_kind(e), 0) + 1
                if e["device"]:
                    who[e["incident"]][1].add(e["device"])
                elif e["mac"] or e["ip"]:
                    who[e["incident"]][0].add(e["mac"] or e["ip"])
        for uid, r in found.items():
            r["titles"] = [{"title": k, "count": n} for k, n in kinds[uid].items()][:6]
            r["clients"], r["devices"] = len(who[uid][0]), len(who[uid][1])
            del r["sources"]
        checked = run(
            c, "SELECT due FROM incident_turns WHERE tenant=:t", t=where["t"]
        ).scalar()
    return {
        "incidents": list(found.values()),
        "more": len(rows) > SHOWN,
        "hours": hours,
        "checked": max(0, checked - EVERY) if checked else None,
        "kept": history.days("incidents"),
    }


def _kind(e):
    """The titles of detections name the client, so those are counted by source."""
    return "Detection" if e["source"] == "intrusion" else e["title"].partition(": ")[0]


def _chunks(values, size=400):
    for i in range(0, len(values), size):
        yield values[i : i + size]


def _own(c, user, uid):
    row = (
        run(
            c,
            """SELECT * FROM incidents WHERE id=:i AND tenant=:t
            AND (:s='' OR site=:s)""",
            i=uid,
            t=user["tenant"],
            s=user["scope"] or "",
        )
        .mappings()
        .first()
    )
    if row is None:
        raise HTTPException(404, "Incident unavailable")
    return dict(row)


def _span(seconds):
    if seconds < MINUTE:
        return f"{int(seconds)} seconds"
    if seconds < 5400:
        n = round(seconds / MINUTE)
        return f"{n} minute{'' if n == 1 else 's'}"
    if seconds < 2 * DAY:
        return f"{round(seconds / HOUR)} hours"
    return f"{round(seconds / DAY)} days"


def _why(e, case, by_id, names):
    """Why an event is in this incident, in a sentence. It never says "because of"."""
    why = json.loads(e["why"])
    how, x = why["how"], by_id.get(why.get("to"))
    if how == "first":
        return {"how": how, "text": "The incident began with this."}
    if how == "separate":
        return {
            "how": how,
            "text": f"{why['actor']} took this out of another incident.",
        }
    if how == "time":
        apart = e["at"] - case["started"]
        text = (
            f"{_span(apart)} after the incident began"
            if apart
            else "it is the earliest event"
        )
        return {
            "how": how,
            "text": f"Only close in time: {text}. Nothing else links them.",
        }
    if x is None:
        return {"how": how, "text": "Linked to an event that is no longer in this incident."}  # fmt: skip
    other, gap = f"“{titled(x)}”", why["seconds"]
    if gap:
        apart = f"within {_span(max(gap, MINUTE))} of"
    else:
        apart = (
            "during"
            if x["live"] or (x["ended"] or 0) > x["at"]
            else "at the same time as"
        )
    if how == "client":
        name = names.get(e["ip"]) or e["ip"] or e["mac"]
        return {"how": how, "text": f"Same client, {name}, {apart} {other}."}
    if how == "device":
        return {"how": how, "text": f"Same device, {e['device_name']}, {apart} {other}."}  # fmt: skip
    return {"how": how, "text": f"An outage at the same site, {apart} {other}."}


def _entries(events, case, by_id, names):
    """What began and what was over, in order. Many of the same are one entry."""
    steps = []
    for e in events:
        about = {
            k: e[k] for k in ("id", "source", "severity", "title", "device", "device_name",
                              "port", "ip", "mac", "page", "at", "last", "ended")
        } | {"live": bool(e["live"]), "text": e["detail"],
             "client_name": names.get(e["ip"], ""), "why": _why(e, case, by_id, names)}  # fmt: skip
        steps.append(about | {"step": "began", "when": e["at"]})
        if e["ended"] is not None and not e["live"] and e["ended"] > e["at"]:
            steps.append(about | {"step": "over", "when": e["ended"]})
    steps.sort(key=lambda s: (s["when"], s["step"] == "over", s["title"], s["id"]))
    groups: list[list[dict]] = []
    latest: dict[tuple, list[dict]] = {}
    for s in steps:
        # A tie of another kind is never hidden in a group.
        key = (s["step"], s["source"], s["title"], s["why"]["how"], s["live"])
        held = latest.get(key)
        if held and s["when"] - held[-1]["when"] <= TOGETHER:
            held.append(s)
        else:
            latest[key] = held = [s]
            groups.append(held)
    out = []
    for g in groups:
        if len(g) < MANY:
            out += [s | {"items": []} for s in g]
        else:
            out.append(g[0] | {"items": g})
    out.sort(key=lambda s: s["when"])
    return out


def _scans(c, case):
    """Stratum's own scans of the site meanwhile (site_scans.py): they can set off a
    detection or a firewall."""
    if not inspect(c).has_table("site_scans"):
        return []
    return [
        dict(r)
        for r in run(
            c,
            """SELECT kind,started,finished FROM site_scans WHERE tenant=:t AND site=:s
            AND started<=:b AND (finished IS NULL OR finished>=:a) ORDER BY started LIMIT 5""",
            t=case["tenant"],
            s=case["site"],
            a=case["started"] - CLOSE,
            b=case["ended"] or now(),
        ).mappings()
    ]


def detail(user, uid):
    import flow_analysis
    import timeline

    require_admin(user)
    with db.engine.connect() as c:
        case = _own(c, user, uid)
        rows = [
            dict(r)
            for r in run(
                c,
                "SELECT * FROM incident_events WHERE incident=:i ORDER BY at,id LIMIT :n",
                i=uid,
                n=SHOWN,
            ).mappings()
        ]
        by_id = {e["id"]: e for e in rows}
        names = flow_analysis.host_names(
            c, user["tenant"], case["site"], {e["ip"] for e in rows if e["ip"]}
        )
        there = set(
            run(
                c, "SELECT id FROM devices WHERE tenant=:t AND site=:s", t=user["tenant"], s=case["site"]
            ).scalars()
        )  # fmt: skip
        log = [
            dict(r)
            for r in run(
                c,
                "SELECT at,actor,action,body FROM incident_log WHERE incident=:i ORDER BY at,id",
                i=uid,
            ).mappings()
        ]
        nearby = [
            dict(r)
            for r in run(
                c,
                f"""SELECT {COLUMNS} FROM incidents WHERE tenant=:t AND site=:s AND id<>:i
                AND started<=:b AND (last_at>=:a OR ended IS NULL) ORDER BY started DESC LIMIT 5""",
                t=user["tenant"],
                s=case["site"],
                i=uid,
                a=case["started"] - HOUR,
                b=(case["ended"] or now()) + HOUR,
            ).mappings()
        ]
        problem = [{"kind": "outage", "at": case["started"], "site": case["site"],
                    "device": None, "items": []}]  # fmt: skip
        timeline._explain(c, user, case["site"], problem)
        scans = _scans(c, case)
    devices: dict[str, dict] = {}
    clients: dict[str, dict] = {}
    for e in rows:
        if e["device_name"]:
            held = devices.setdefault(
                e["device"],
                {"id": e["device"] if e["device"] in there else None, "name": e["device_name"], "events": 0, "live": False},
            )  # fmt: skip
        elif e["ip"] or e["mac"]:
            held = clients.setdefault(
                e["mac"] or e["ip"],
                {"ip": e["ip"], "mac": e["mac"], "name": names.get(e["ip"], ""), "events": 0, "live": False},
            )  # fmt: skip
        else:
            continue
        held["events"] += 1
        held["live"] = held["live"] or bool(e["live"])
    return {k: case[k] for k in COLUMNS.split(",")} | {
        "entries": _entries(rows, case, by_id, names),
        "devices": list(devices.values()),
        "clients": list(clients.values()),
        "ties": {h: sum(json.loads(e["why"])["how"] == h for e in rows) for h in ("client", "device", "site", "time")},
        "waits": not _by_itself(rows),
        "before": problem[0].get("before"),
        "log": log,
        "nearby": nearby,
        "scans": scans,
        "cut": case["events"] > SHOWN,
    }  # fmt: skip


# ------------------------------------------------------------------ what people do


Text = Annotated[str, Field(max_length=4000)]


class Status(BaseModel):
    status: Literal["open", "acknowledged", "resolved"]
    note: Text = ""


class Note(BaseModel):
    text: Annotated[str, Field(min_length=1, max_length=4000)]


class Separate(BaseModel):
    event: Annotated[str, Field(min_length=1, max_length=40)]


def decide(user, uid, data: Status):
    require_admin(user)
    t = now()
    with db.engine.begin() as c:
        case = _own(c, user, uid)
        if case["status"] == data.status:
            raise HTTPException(409, f"This incident is already {data.status}")
        run(
            c,
            "UPDATE incidents SET status=:s,decided=:t,decided_by=:a WHERE id=:i",
            s=data.status,
            t=t,
            a=user["name"],
            i=uid,
        )
        action = "reopened" if data.status == "open" else data.status
        _log(c, uid, user["name"], action, data.note.strip(), t)
        if data.status == "acknowledged":
            # The phone app shows the alert as acknowledged too (mobile.py).
            run(
                c,
                """INSERT INTO alert_acks(tenant,ref,actor,stamp) VALUES(:t,:r,:a,:n)
                ON CONFLICT(tenant,ref) DO UPDATE SET actor=:a,stamp=:n""",
                t=user["tenant"],
                r=f"incident/{uid}",
                a=user["name"],
                n=t,
            )
        audit(c, user, f"Incident {action}", case["title"], case["site"])
    return {"ok": True}


def acknowledged(c, tenant, ref, actor, t):
    """From the phone app: whoever acknowledges the alert acknowledges the incident."""
    uid = ref.split("/")[1]
    if run(
        c,
        """UPDATE incidents SET status='acknowledged',decided=:n,decided_by=:a
        WHERE id=:i AND tenant=:t AND status='open'""",
        n=t,
        a=actor,
        i=uid,
        t=tenant,
    ).rowcount:
        _log(c, uid, actor, "acknowledged", "", t)


def note(user, uid, data: Note):
    require_admin(user)
    text = data.text.strip()
    if not text:
        raise HTTPException(422, "Write a note first")
    with db.engine.begin() as c:
        case = _own(c, user, uid)
        _log(c, uid, user["name"], "note", text, now())
        audit(c, user, "Incident note added", case["title"], case["site"])
    return {"ok": True}


def separate(user, uid, data: Separate):
    """Take an event out that has nothing to do with the rest. It gets an incident of
    its own, so that it is neither lost nor put back."""
    require_admin(user)
    t = now()
    with db.engine.begin() as c:
        # The worker sorts the same rows, one of the two at a time.
        run(c, "UPDATE incident_turns SET due=due WHERE tenant=:t", t=user["tenant"])
        _own(c, user, uid)
        book = Book(c, user["tenant"], t)
        if uid not in book.cases:
            # Older than what the worker looks at.
            raise HTTPException(409, "This incident is too old to change")
        case, events = book.cases[uid], book.events[uid]
        e = next((x for x in events if x["id"] == data.event), None)
        if e is None:
            raise HTTPException(404, "Event unavailable")
        if len(events) == 1:
            raise HTTPException(409, "This is the only event of the incident")
        # What is only here through this event goes with it.
        moving = {e["id"]}
        links = {x["id"]: json.loads(x["why"]) for x in events}
        while more := {
            i
            for i, w in links.items()
            if i not in moving and w["how"] != "time" and w.get("to") in moving
        }:
            moving |= more
        if len(moving) == len(events):
            raise HTTPException(
                409, "Everything in this incident is linked to this event"
            )
        moved = [x for x in events if x["id"] in moving]
        title = titled(e)
        # What starts no incident of its own does not wait for anyone here either.
        worst = max((x["severity"] for x in moved), key=RANK.__getitem__)
        new = book.open(e, "resolved" if worst == "low" else "open")
        why = json.dumps({"how": "separate", "actor": user["name"]})
        for x in moved:
            x["incident"] = new
            if x is e:
                x["why"] = why
            run(
                c,
                "UPDATE incident_events SET incident=:n,why=:w WHERE id=:i",
                n=new,
                w=x["why"],
                i=x["id"],
            )
        book.events[uid] = [x for x in events if x["id"] not in moving]
        book.events[new] = moved
        book.touched |= {uid, new}
        book.settle()
        _log(c, uid, user["name"], "separated", title, t)
        _log(c, new, user["name"], "separated", f"Taken out of “{case['title']}”.", t)
        audit(c, user, "Incident event separated", title, case["site"])
    return {"ok": True, "incident": new}
