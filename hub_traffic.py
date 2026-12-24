"""Connector traffic: which site connector sends the hub the most.

Every exchange a site connector makes with the hub is counted here, in ten-minute
buckets per connector (``connector_traffic``, migration 067): how many exchanges,
roughly how many bytes they carried, and how many syslog lines, SNMP traps, firewall
log lines and device results were in them. Nothing from the lines themselves is
kept, only the counts.

The console's Connector traffic page ranks sites and connectors by this, so an
operator can see which site is making the most noise: a switch logging at debug, a
trap storm, or a firewall sending every allowed connection.
"""

from __future__ import annotations

import json
import secrets
from collections import Counter

from fastapi import HTTPException

import db
import history
from db import now, run

BUCKET = 600
RESULT_KINDS = ("check", "poll", "scan", "action")


def counts(message: dict, firewall_lines: int = 0) -> dict:
    """What one exchange carried. firewall_lines: syslog records routed to firewall_logs."""
    records = message.get("syslog")
    records = records if isinstance(records, list) else []
    traps = sum(
        1 for r in records if isinstance(r, dict) and ("trap" in r or "sealed" in r)
    )
    results = sum(
        1
        for kind in RESULT_KINDS
        if message.get(kind) is not None and message.get(kind) != "busy"
    )
    try:
        size = len(json.dumps(message, separators=(",", ":"), default=str))
    except (TypeError, ValueError):
        size = 0
    return {
        "bytes": size,
        "syslog": max(0, len(records) - traps - firewall_lines),
        "traps": traps,
        "firewall": max(0, firewall_lines),
        "results": results,
    }


class Tally:
    """What this server refused of the packets one connector passed on. A connector has
    no secrets, so it counts a trap or a RADIUS packet with a wrong password as received
    (site_receiver.Activity). fold() puts that right. In memory, like the connector's own
    counts, and it starts again when those do."""

    SENDERS = 512

    def __init__(self):
        self.since = None
        self.kinds: dict[str, dict] = {}

    def heard(self, kind, source, reason=None, moment=None):
        """One packet that was read here. reason: why it was refused."""
        moment = now() if moment is None else moment
        held = self.kinds.setdefault(
            kind, {**self._new(), "minutes": {}, "senders": {}}
        )
        senders = held["senders"]
        if source not in senders and len(senders) >= self.SENDERS:
            senders.pop(next(iter(senders)))
        for x in (held, senders.setdefault(source, self._new())):
            if reason is None:
                x["last"] = moment
            else:
                x["refused"] += 1
                x["last_refused"] = moment
                x["reasons"][reason[:60]] += 1
        if reason is not None:
            minutes = held["minutes"]
            minutes[moment // 60] = minutes.get(moment // 60, 0) + 1
            while len(minutes) > 60:
                minutes.pop(next(iter(minutes)))

    @staticmethod
    def _new():
        return {"refused": 0, "last": None, "last_refused": None, "reasons": Counter()}

    def reasons(self, kind) -> dict:
        return dict(self.kinds[kind]["reasons"]) if kind in self.kinds else {}

    def bad(self, kind) -> dict:
        """{address: packets refused}"""
        senders = self.kinds.get(kind, {}).get("senders", {})
        return {a: x["refused"] for a, x in senders.items() if x["refused"]}

    def fold(self, kinds: dict, since, moment: int):
        """Correct a connector's report (listeners.clean) with what was refused here."""
        if since != self.since:
            if self.since is not None:
                self.kinds.clear()
            self.since = since
        for kind, mine in self.kinds.items():
            held = kinds.get(kind)
            if not held or not mine["refused"]:
                continue
            self._move(held, mine)
            reasons = Counter(held["reasons"])
            reasons.update(mine["reasons"])
            held["reasons"] = dict(reasons.most_common(8))
            for sender in held["senders"]:
                x = mine["senders"].get(sender["address"])
                if x and x["refused"]:
                    self._move(sender, x)
                    sender["reason"] = x["reasons"].most_common(1)[0][0]
            for minute, count in mine["minutes"].items():
                back = moment // 60 - minute + 1
                if 0 < back <= min(len(held["minutes"]), len(held["missed"])):
                    count = min(count, held["minutes"][-back])
                    held["minutes"][-back] -= count
                    held["missed"][-back] += count

    @staticmethod
    def _move(held, mine):
        count = min(mine["refused"], held["received"])
        held["received"] -= count
        held["refused"] += count
        held["last"] = mine["last"]
        held["last_refused"] = max(held["last_refused"] or 0, mine["last_refused"])


TALLY: dict[str, Tally] = {}


def tally(connector: str) -> Tally:
    return TALLY.setdefault(connector, Tally())


def record(c, remote: dict, measured: dict, stamp: int | None = None) -> None:
    """Add one exchange to the connector's current bucket (inside the exchange's transaction)."""
    stamp = now() if stamp is None else stamp
    bucket = stamp - stamp % BUCKET
    run(
        c,
        """INSERT INTO connector_traffic(tenant,site,connector,bucket,exchanges,bytes,syslog,traps,firewall,results)
        VALUES(:t,:s,:conn,:b,1,:bytes,:syslog,:traps,:firewall,:results)
        ON CONFLICT(connector,bucket) DO UPDATE SET exchanges=connector_traffic.exchanges+1,
        bytes=connector_traffic.bytes+excluded.bytes,syslog=connector_traffic.syslog+excluded.syslog,
        traps=connector_traffic.traps+excluded.traps,firewall=connector_traffic.firewall+excluded.firewall,
        results=connector_traffic.results+excluded.results""",
        t=remote["tenant"],
        s=remote["site"],
        conn=remote["id"],
        b=bucket,
        **measured,
    )
    if secrets.randbelow(500) == 0:
        prune(c)


def prune(c) -> None:
    run(
        c,
        "DELETE FROM connector_traffic WHERE bucket<:cut",
        cut=now() - history.seconds("connectors"),
    )


SUMS = """SUM(t.exchanges) AS exchanges,SUM(t.bytes) AS bytes,SUM(t.syslog) AS syslog,
SUM(t.traps) AS traps,SUM(t.firewall) AS firewall,SUM(t.results) AS results"""


def summary(user: dict, site: str = "", hours: int = 24) -> dict:
    """Sites and connectors ranked by what they sent in the window, with a timeline."""
    if user["scope"] and site and site != user["scope"]:
        raise HTTPException(403, "Site unavailable")
    hours = max(1, min(int(hours), 24 * 1830))
    since = now() - hours * 3600
    # Bars of 10 minutes for a day, wider ones for longer periods.
    wide = BUCKET * max(1, hours // 24)
    since -= since % wide
    params = {
        "tenant": user["tenant"],
        "scope": user["scope"] or "",
        "site": site or "",
        "since": since,
    }
    where = (
        "t.tenant=:tenant AND (:scope='' OR t.site=:scope) AND (:site='' OR t.site=:site) "
        "AND t.bucket>=:since"
    )
    with db.engine.connect() as c:

        def rows(sql):
            return [dict(r) for r in run(c, sql, **params).mappings()]

        sites = rows(
            f"""SELECT t.site,{SUMS},COUNT(DISTINCT t.connector) AS connectors
            FROM connector_traffic t WHERE {where} GROUP BY t.site ORDER BY SUM(t.bytes) DESC"""
        )
        connectors = rows(
            f"""SELECT t.connector AS id,t.site,MAX(s.name) AS name,MAX(s.last_seen) AS last_seen,{SUMS}
            FROM connector_traffic t LEFT JOIN site_connectors s ON s.id=t.connector
            WHERE {where} GROUP BY t.connector,t.site ORDER BY SUM(t.bytes) DESC LIMIT 50"""
        )
        timeline = rows(
            f"""SELECT t.bucket-t.bucket%{wide} AS bucket,t.site,SUM(t.bytes) AS bytes,
            SUM(t.syslog+t.traps+t.firewall) AS lines
            FROM connector_traffic t WHERE {where} GROUP BY 1,t.site ORDER BY 1"""
        )
    for group in (sites, connectors):
        for row in group:
            for key in ("exchanges", "bytes", "syslog", "traps", "firewall", "results"):
                row[key] = int(row[key] or 0)
            row["lines"] = row["syslog"] + row["traps"] + row["firewall"]
    total = sum(s["bytes"] for s in sites)
    for s in sites:
        s["share"] = round(s["bytes"] / total, 4) if total else 0
    return {
        "hours": hours,
        "days": int(history.days("connectors")),
        "bucket": wide,
        "sites": sites,
        "connectors": connectors,
        "timeline": [
            {
                "bucket": int(t["bucket"]),
                "site": t["site"],
                "bytes": int(t["bytes"] or 0),
                "lines": int(t["lines"] or 0),
            }
            for t in timeline
        ],
    }
