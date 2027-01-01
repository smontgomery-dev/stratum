"""Security › DNS lookups: which client asked for which name, and which of those names are
on a threat list.

The DHCP/DNS agent on a Windows DNS server reads every answer the server gives
(dns_watch.py) and reports sums per hour, client and name through the site connector
(client_identity.exchange calls ``take``). Names are compared with the threat lists of
threat_feeds.py when they arrive, and again for the last 7 days whenever a list changes
(``worker``). A listed name becomes one finding per client in ``dns_threats``, which the
page, the alert rule "dns" and Suspicious clients (``flagged``) use.

Who looks up what is personal: the page is for administrators, an administrator can turn
the reading off per server, and rows are kept as long as Settings › History says.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import re
import secrets
from collections.abc import Iterable

from fastapi import HTTPException
from pydantic import BaseModel, Field

import db
import dns_watch
import history
import threat_feeds
from db import now, run
from talkers import run_many
from tenancy import audit, require_admin

LOG = logging.getLogger("stratum.dns_lookups")

ROWS = 60_000  # lookups taken from one exchange
OLDEST = 2 * 86400  # a report held back by an outage may be this old
REMATCH = 7 * 86400  # looked at again when a threat list changes
QUIET = 900
PAGE = 100
COUNTED = 10_000
SPANS = (1, 24, 168, 720)
SEEN = 200  # batches remembered per agent
MANY = 20  # findings of one site with an alert of their own
REVISION = (
    "_dns_lookups"  # threat_intel row: the lists the stored lookups were compared with
)
WEAKER = {"high": "medium", "medium": "low", "low": "low"}
RANK = {"high": 3, "medium": 2, "low": 1}
_TYPES = re.compile(r"^[A-Z0-9,]{1,80}$")


# ------------------------------------------------------------------ threat lists


def _bare(name: str) -> str:
    """A folded name ("*.example.com") counts as the domain it was folded into."""
    return name.removeprefix("*.")


def match_domains(c, names: Iterable[str]) -> dict[str, list]:
    """{name: hits} for the listed names only."""
    wanted = {n: _bare(n) for n in names}
    if not wanted or not threat_feeds.enabled():
        return {}
    found = threat_feeds.match_domains(c, sorted(set(wanted.values())))
    return {n: found[b] for n, b in wanted.items() if found.get(b)}


def match_ips(c, addresses: Iterable[str]) -> dict[str, list]:
    wanted = sorted(set(addresses))
    if not wanted or not threat_feeds.enabled():
        return {}
    return {a: h for a, h in threat_feeds.match_ips(c, wanted).items() if h}


def revision(c) -> str:
    """Changes whenever a threat list does, or the rule for what is a finding."""
    return f"{threat_feeds.revision(c)}.{threat_feeds.RULES}"


def _severity(hits) -> str:
    """Low for hits that are not enough for a finding (threat_feeds.alerting): the
    lookup stays on the page, and raises no alert."""
    if not threat_feeds.alerting(hits):
        return "low"
    found = threat_feeds.describe(hits)
    return max(
        (h["severity"] for h in found), key=lambda s: RANK.get(s, 0), default="low"
    )


# ------------------------------------------------------------------ intake


def _client(value, server: str) -> str | None:
    if value == "self":
        value = server
    try:
        ip = ipaddress.ip_address(str(value))
    except ValueError:
        return None
    return None if ip.is_unspecified or ip.is_multicast else str(ip)


def _row(raw, server: str, t: int) -> dict | None:
    """One reported sum, checked: an agent's server may be taken over."""
    if not isinstance(raw, list) or len(raw) != 9:
        return None
    hour, client, name, hits, failed, types, own, first, last = raw
    numbers = (hour, hits, failed, own, first, last)
    if any(type(n) is not int for n in numbers) or not 0 < hits < 10**9:
        return None
    client = _client(client, server)
    if client is None or not isinstance(name, str) or not dns_watch._NAME.match(name):
        return None
    if not isinstance(types, str) or not _TYPES.match(types):
        return None
    last = min(last, t)
    if last < t - OLDEST:
        return None
    first = max(min(first, last), last - 7200)
    return {
        "bucket": last - last % 3600 if hour > t else hour - hour % 3600,
        "client": client,
        "name": name.lower(),
        "hits": hits,
        "failed": max(0, min(failed, hits)),
        "types": types,
        "own": int(bool(own)),
        "first": first,
        "last": last,
    }


def _macs(c, tenant, site, clients: Iterable[str]) -> dict[str, str]:
    """Whose address each client has now. An IPv6 address made from the MAC names it."""
    found: dict[str, str] = {}
    wanted = set(clients)
    for r in run(
        c,
        """SELECT ip,mac FROM client_identities WHERE tenant=:t AND site=:s
        AND ip IS NOT NULL ORDER BY last_seen""",
        t=tenant,
        s=site,
    ):
        if r.ip in wanted:
            found[r.ip] = r.mac
    for client in wanted - set(found):
        raw = ipaddress.ip_address(client).packed
        if len(raw) == 16 and raw[11:13] == b"\xff\xfe":
            mac = bytes([raw[8] ^ 2]) + raw[9:11] + raw[13:]
            found[client] = mac.hex(":")
    return found


def _joined(old: str, new: str) -> str:
    return ",".join(sorted({*old.split(","), *new.split(",")} - {""})[:8])


def fresh(c, server: str, batch) -> bool:
    """Whether this batch is new. A connector sends one again when the answer to its
    exchange got lost."""
    if not isinstance(batch, str) or not 0 < len(batch) <= 32:
        return False
    seen = json.loads(
        run(c, "SELECT lookups_seen FROM dhcp_servers WHERE id=:i", i=server).scalar()
        or "[]"
    )
    if batch in seen:
        return False
    run(
        c,
        "UPDATE dhcp_servers SET lookups_seen=:v WHERE id=:i",
        v=json.dumps([*seen, batch][-SEEN:]),
        i=server,
    )
    return True


def take(c, server: dict, rows: list, answers: dict, address: str = "") -> int:
    """Store what one agent reported. ``server``: its id, tenant and site."""
    if not wanted(c, server["id"]):
        return 0  # turned off a moment ago
    t = now()
    merged: dict[tuple, dict] = {}
    for raw in rows[:ROWS]:
        row = _row(raw, address, t)
        if not row:
            continue
        key = (row["bucket"], row["client"], row["name"])
        held = merged.get(key)
        if held:
            held["hits"] += row["hits"]
            held["failed"] += row["failed"]
            held["types"] = _joined(held["types"], row["types"])
            held["first"] = min(held["first"], row["first"])
            held["last"] = max(held["last"], row["last"])
        else:
            merged[key] = row
    if not merged:
        return 0
    where = {"t": server["tenant"], "s": server["site"], "v": server["id"]}
    macs = _macs(c, where["t"], where["s"], {r["client"] for r in merged.values()})
    found = [
        {**where, **merged[k], "mac": macs.get(merged[k]["client"])}
        for k in sorted(merged)
    ]
    # New types of a name in the same hour are joined by the database. Two that overlap
    # in part can leave one twice, so log() reads them as a set.
    run_many(
        c,
        """INSERT INTO dns_lookups(tenant,site,server,bucket,client,name,mac,types,hits,failed,own,first_seen,last_seen)
        VALUES(:t,:s,:v,:bucket,:client,:name,:mac,:types,:hits,:failed,:own,:first,:last)
        ON CONFLICT(server,bucket,client,name) DO UPDATE SET
        hits=dns_lookups.hits+excluded.hits,failed=dns_lookups.failed+excluded.failed,
        mac=COALESCE(excluded.mac,dns_lookups.mac),
        types=CASE WHEN ','||dns_lookups.types||',' LIKE '%,'||excluded.types||',%'
          OR LENGTH(dns_lookups.types)>80 THEN dns_lookups.types
          WHEN ','||excluded.types||',' LIKE '%,'||dns_lookups.types||',%' THEN excluded.types
          ELSE dns_lookups.types||','||excluded.types END,
        first_seen=CASE WHEN dns_lookups.first_seen<excluded.first_seen THEN dns_lookups.first_seen ELSE excluded.first_seen END,
        last_seen=CASE WHEN dns_lookups.last_seen>excluded.last_seen THEN dns_lookups.last_seen ELSE excluded.last_seen END""",
        found,
    )
    outside = [r for r in found if not r["own"]]
    listed = match_domains(c, {r["name"] for r in outside})
    points = _points(c, answers, {r["name"] for r in outside} - set(listed))
    _record(c, outside, listed, points)
    return len(found)


def _points(c, answers, names) -> dict[str, tuple[str, list]]:
    """{name: (address, hits)} for names whose addresses are listed."""
    held: dict[str, list[str]] = {}
    if isinstance(answers, dict):
        for name, ips in list(answers.items())[:ROWS]:
            if name in names and isinstance(ips, list):
                held[name] = [str(ip)[:45] for ip in ips[: dns_watch.ANSWERS]]
    bad = match_ips(c, {ip for ips in held.values() for ip in ips})
    return {
        name: (ip, bad[ip])
        for name, ips in held.items()
        for ip in ips[::-1]
        if ip in bad
    }


def _record(c, rows, listed, points):
    """Findings for the rows whose name, or the address behind it, is on a list."""
    grouped: dict[tuple, dict] = {}
    for r in rows:
        address, hits = None, listed.get(r["name"])
        if not hits:
            address, hits = points.get(r["name"]) or (None, None)
        if not hits:
            continue
        severity = _severity(hits)
        key = (r["t"], r["s"], r["client"], r["name"])
        held = grouped.get(key)
        if held:
            held["hits"] += r["hits"]
            held["failed"] += r["failed"]
            held["first"] = min(held["first"], r["first"])
            held["last"] = max(held["last"], r["last"])
            continue
        grouped[key] = {
            "i": secrets.token_hex(8),
            "address": address,
            # Many harmless names can share an address, so it says less.
            "severity": WEAKER.get(severity, "low") if address else severity,
            "list": json.dumps([list(h) for h in hits][:20]),
            **{
                k: r[k]
                for k in ("t", "s", "v", "client", "name", "mac", "hits", "failed", "first", "last")
            },
        }  # fmt: skip
    run_many(
        c,
        """INSERT INTO dns_threats(id,tenant,site,server,client,name,mac,address,severity,hits_list,hits,failed,first_seen,last_seen)
        VALUES(:i,:t,:s,:v,:client,:name,:mac,:address,:severity,:list,:hits,:failed,:first,:last)
        ON CONFLICT(tenant,site,client,name) DO UPDATE SET
        hits=dns_threats.hits+excluded.hits,failed=dns_threats.failed+excluded.failed,
        severity=excluded.severity,hits_list=excluded.hits_list,address=excluded.address,
        mac=COALESCE(excluded.mac,dns_threats.mac),server=excluded.server,
        first_seen=CASE WHEN dns_threats.first_seen<excluded.first_seen THEN dns_threats.first_seen ELSE excluded.first_seen END,
        last_seen=CASE WHEN dns_threats.last_seen>excluded.last_seen THEN dns_threats.last_seen ELSE excluded.last_seen END""",
        [grouped[k] for k in sorted(grouped)],
    )


def state(c, server: str, watch, t: int):
    """Keep what the agent says about reading lookups."""
    if not isinstance(watch, dict):
        return
    word = watch.get("state")
    if word not in ("on", "off", "failed"):
        return
    lost = watch.get("lost")
    text = {
        "state": word,
        "text": str(watch.get("text") or "")[:300],
        "lost": lost if type(lost) is int and lost > 0 else 0,
    }
    run(
        c,
        "UPDATE dhcp_servers SET lookups_state=:v,lookups_at=:t WHERE id=:i",
        v=json.dumps(text),
        t=t,
        i=server,
    )


def wanted(c, server: str) -> bool:
    return bool(
        run(c, "SELECT lookups FROM dhcp_servers WHERE id=:i", i=server).scalar()
    )


def agents(c, tenant, site) -> list[str]:
    """The agents that should read lookups, for the hello of dhcp_role."""
    return [
        r.id
        for r in run(
            c,
            """SELECT id FROM dhcp_servers WHERE tenant=:t AND site=:s
            AND paired IS NOT NULL AND lookups=1 ORDER BY id""",
            t=tenant,
            s=site,
        )
    ]


# ------------------------------------------------------------------ when the lists change


def rematch(c) -> int:
    """Compare the last 7 days with the threat lists again. Findings of names that no
    list holds any more end here too."""
    since = now() - REMATCH
    names = [
        r.name
        for r in run(
            c,
            "SELECT DISTINCT name FROM dns_lookups WHERE bucket>=:s AND own=0",
            s=since,
        )
    ]
    listed: dict[str, list] = {}
    for i in range(0, len(names), 5000):
        listed.update(match_domains(c, names[i : i + 5000]))
    held = {
        (r.tenant, r.site, r.client, r.name): r
        for r in run(
            c,
            "SELECT id,tenant,site,client,name,address,severity,hits_list FROM dns_threats",
        )
    }
    known = match_domains(c, {k[3] for k in held})
    still = match_ips(c, {r.address for r in held.values() if r.address})
    for r in held.values():
        hits, severity = known.get(r.name), None
        if hits:
            address, severity = None, _severity(hits)
        elif r.address and still.get(r.address):
            address, hits = r.address, still[r.address]
            severity = WEAKER.get(_severity(hits), "low")
        else:
            run(c, "DELETE FROM dns_threats WHERE id=:i", i=r.id)
            continue
        text = json.dumps([list(h) for h in hits][:20])
        if (address, severity, text) != (r.address, r.severity, r.hits_list):
            run(
                c,
                "UPDATE dns_threats SET address=:a,severity=:v,hits_list=:l WHERE id=:i",
                a=address,
                v=severity,
                l=text,
                i=r.id,
            )
    added = 0
    fresh_names = sorted(listed)
    for i in range(0, len(fresh_names), 400):
        part = {f"n{j}": n for j, n in enumerate(fresh_names[i : i + 400])}
        rows = [
            dict(r)
            for r in run(
                c,
                f"""SELECT tenant AS t,site AS s,MAX(server) AS v,client,name,MAX(mac) AS mac,
                SUM(hits) AS hits,SUM(failed) AS failed,MIN(first_seen) AS first,MAX(last_seen) AS last
                FROM dns_lookups WHERE bucket>=:since AND own=0
                AND name IN ({",".join(":" + k for k in part)}) GROUP BY tenant,site,client,name""",
                since=since,
                **part,
            ).mappings()
        ]
        new = [r for r in rows if (r["t"], r["s"], r["client"], r["name"]) not in held]
        for r in new:
            r["hits"], r["failed"] = int(r["hits"]), int(r["failed"])
        _record(c, new, listed, {})
        added += len(new)
    return added


def refresh():
    """One turn of the worker."""
    prune()
    with db.engine.connect() as c:
        current = revision(c)
        before = run(
            c, "SELECT body FROM threat_intel WHERE name=:n", n=REVISION
        ).scalar()
    if before == json.dumps(current):
        return
    if not threat_feeds.enabled():
        return
    with db.engine.begin() as c:
        added = rematch(c)
        run(
            c,
            """INSERT INTO threat_intel(name,body,fetched) VALUES(:n,:b,:t)
            ON CONFLICT(name) DO UPDATE SET body=excluded.body,fetched=excluded.fetched""",
            n=REVISION,
            b=json.dumps(current),
            t=now(),
        )
    if added:
        LOG.info("New threat lists name %d earlier DNS lookups.", added)


async def worker():
    while True:
        await asyncio.sleep(60)
        try:
            await asyncio.to_thread(refresh)
        except Exception:
            LOG.exception("Comparing DNS lookups with the threat lists failed.")


# ------------------------------------------------------------------ for other modules


def resolvers(c, tenant) -> set[tuple[str, str]]:
    """(site, address) of DNS servers. One that asks another passes on what its own
    clients ask, so a listed name does not say that the server is infected."""
    found = {
        (r.site, r.address)
        for r in run(
            c,
            """SELECT site,address FROM dhcp_servers WHERE tenant=:t AND dns_role IS NOT NULL
            AND address IS NOT NULL""",
            t=tenant,
        )
    }
    return found


def _where(user, site, alias):
    from client_identity import _scope

    _scope(user, site)
    return (
        f"{alias}.tenant=:tenant AND (:scope='' OR {alias}.site=:scope) AND (:site='' OR {alias}.site=:site)",
        {"tenant": user["tenant"], "scope": user["scope"] or "", "site": site or ""},
    )


def flagged(c, user, site="", window=REMATCH) -> list[dict]:
    """Clients that looked up a listed name, for threat_feeds.scan: hits_list has the
    shape of Index.domain. Without DNS servers and without what is expected."""
    where, params = _where(user, site, "x")
    servers = resolvers(c, user["tenant"])
    out = []
    for r in run(
        c,
        f"""SELECT x.site,x.client,x.mac,x.name,x.hits,x.failed,x.last_seen,x.hits_list,x.address
        FROM dns_threats x WHERE {where} AND x.last_seen>=:since AND x.expected IS NULL
        AND x.address IS NULL ORDER BY x.last_seen DESC""",
        since=now() - window,
        **params,
    ).mappings():
        if (r["site"], r["client"]) in servers:
            continue
        out.append(
            {
                "site": r["site"],
                "client": r["client"],
                "mac": r["mac"],
                "name": r["name"],
                "hits": r["hits"],
                "blocked": int(r["failed"] >= r["hits"]),
                "last": r["last_seen"],
                "hits_list": [tuple(h) for h in json.loads(r["hits_list"])],
            }
        )
    return out


def incident_events(c, tenant, since, until):
    """Findings last seen in since..until at every site of the tenant, for the timeline
    of incidents.py. Without DNS servers and without what is expected."""
    servers = resolvers(c, tenant)
    for r in run(
        c,
        """SELECT id,site,client,mac,name,address,severity,hits_list,hits,first_seen,last_seen
        FROM dns_threats WHERE tenant=:t AND expected IS NULL
        AND last_seen>=:since AND last_seen<=:until ORDER BY last_seen""",
        t=tenant,
        since=since,
        until=until,
    ):
        if (r.site, r.client) in servers:
            continue
        lists = ", ".join(dict.fromkeys(x["name"] for x in _lists(r.hits_list)))
        points = f" points to {r.address}, which" if r.address else ""
        times = "once" if r.hits == 1 else f"{r.hits} times"
        yield {
            "site": r.site,
            "key": r.id,
            "at": r.first_seen,
            "last": r.last_seen,
            "severity": r.severity,
            "title": "Looked up a name on a threat list",
            "text": f"{r.name}{points} is on {lists}. Asked {times}.",
            "ip": r.client,
            "mac": r.mac,
            "page": "dnslookups",
        }


def alerts(c, tenant, site, old=None):
    """key, label, down, words: one alert per client that looks up listed names, over
    after a quiet day (alert rule "dns"). Only high and medium findings."""
    servers = resolvers(c, tenant)
    recent = now() - 86400
    clients: dict[str, list] = {}
    for r in run(
        c,
        """SELECT client,mac,name,severity,last_seen FROM dns_threats WHERE tenant=:t AND site=:s
        AND expected IS NULL AND severity<>'low' AND last_seen>=:since ORDER BY first_seen""",
        t=tenant,
        s=site,
        since=now() - 7 * 86400,
    ):
        if (site, r.client) not in servers:
            clients.setdefault(r.client, []).append(r)
    names = _named(c, tenant, site)
    gone = {k for k, down in (old or {}).items() if down and k[0] != "~"}
    for client, rows in list(clients.items())[:MANY]:
        label = names.get((site, client)) or client
        more = f" and {len(rows) - 1} more" if len(rows) > 1 else ""
        gone.discard(client)
        yield (
            client,
            f"{label} looked up a name on a threat list",
            max(r.last_seen for r in rows) >= recent,
            (
                f" · {rows[-1].name}{more}. More in Security › DNS lookups",
                " · not seen for a day",
            ),
        )
    if len(clients) > MANY:
        gone.discard("more")
        yield (
            "more",
            f"{len(clients) - MANY} more clients looked up names on a threat list",
            True,
            (" · See Security › DNS lookups", ""),
        )
    for key in sorted(gone):
        yield key, f"{key}: DNS lookups", False, ("", " · dealt with")


def of_client(c, tenant, site, ip, mac, since) -> dict:
    """The lookups of one client, for its profile."""
    if not ip and not mac:
        return {"names": [], "threats": []}
    params = {"t": tenant, "s": site, "ip": ip or "", "mac": mac or "", "since": since}
    # The MAC follows a client to another address. Rows without one go by address.
    who = (
        "((mac IS NOT NULL AND mac=:mac) OR (client=:ip AND (mac IS NULL OR :mac='')))"
    )
    return {
        "names": [
            dict(r)
            for r in run(
                c,
                f"""SELECT name,SUM(hits) AS hits,SUM(failed) AS failed,MAX(last_seen) AS last
                FROM dns_lookups WHERE tenant=:t AND site=:s AND bucket>=:since AND own=0 AND {who}
                GROUP BY name ORDER BY SUM(hits) DESC,name LIMIT 15""",
                **params,
            ).mappings()
        ],
        "threats": [
            {**dict(r), "lists": _lists(r["hits_list"]), "hits_list": None}
            for r in run(
                c,
                f"""SELECT name,address,severity,hits_list,hits,failed,last_seen AS last FROM dns_threats
                WHERE tenant=:t AND site=:s AND last_seen>=:since AND expected IS NULL AND {who}
                ORDER BY last_seen DESC LIMIT 15""",
                **{**params, "since": since - 6 * 86400},
            ).mappings()
        ],
    }


# ------------------------------------------------------------------ console


def _lists(text) -> list[dict]:
    return threat_feeds.describe([tuple(h) for h in json.loads(text)])


def _named(c, tenant, site="") -> dict[tuple[str, str], str]:
    """(site, address) -> what people call the client: nickname, host name, DNS name."""
    params = {"t": tenant, "s": site or ""}
    out: dict[tuple[str, str], str] = {}
    for sql in (
        "SELECT site,ip,name FROM client_dns_names WHERE tenant=:t AND (:s='' OR site=:s)",
        """SELECT site,ip,hostname AS name FROM client_identities WHERE tenant=:t
        AND (:s='' OR site=:s) AND ip IS NOT NULL AND hostname IS NOT NULL ORDER BY last_seen""",
        """SELECT i.site,i.ip,a.name FROM client_aliases a JOIN client_identities i
        ON i.tenant=a.tenant AND i.site=a.site AND i.mac=a.mac WHERE a.tenant=:t
        AND (:s='' OR a.site=:s) AND i.ip IS NOT NULL ORDER BY i.last_seen""",
    ):
        for r in run(c, sql, **params):
            out[(r.site, r.ip)] = r.name
    return out


def _servers(c, user, site) -> list[dict]:
    where, params = _where(user, site, "d")
    t = now()
    out = []
    for r in run(
        c,
        f"""SELECT d.id,d.site,d.name,d.address,d.last_seen,d.dns_role,d.lookups,d.lookups_state,
        d.lookups_at,d.agent FROM dhcp_servers d WHERE {where} AND d.paired IS NOT NULL
        ORDER BY d.site,d.name""",
        **params,
    ).mappings():
        said = json.loads(r["lookups_state"] or "{}")
        alive = bool(r["last_seen"] and r["last_seen"] > t - QUIET)
        if not r["dns_role"]:
            word = "none"  # a DHCP server only
        elif not r["lookups"]:
            word = "off"
        elif not alive:
            word = "quiet"
        elif said.get("state") == "on" and (r["lookups_at"] or 0) > t - QUIET:
            word = "reading"
        elif said.get("state") == "failed":
            word = "failed"
        else:
            word = "starting"  # its agent updates itself first, or was just turned on
        out.append(
            {
                "id": r["id"],
                "site": r["site"],
                "name": r["name"],
                "address": r["address"],
                "state": word,
                "text": said.get("text") or None if word == "failed" else None,
                "lost": said.get("lost") or 0,
                "last_seen": r["last_seen"],
            }
        )
    return out


def _span(hours) -> tuple[int, int]:
    hours = hours if hours in SPANS else 24
    since = now() - hours * 3600
    return hours, since - since % 3600


def summary(user, site="") -> dict:
    """A few numbers for the overview of the Security section, over 24 hours."""
    require_admin(user)
    _, since = _span(24)
    with db.engine.connect() as c:
        servers = [s for s in _servers(c, user, site) if s["state"] != "none"]
        where, params = _where(user, site, "x")
        total = run(
            c,
            f"""SELECT COUNT(DISTINCT x.site||' '||x.client) AS clients,SUM(x.hits) AS hits
            FROM dns_lookups x WHERE {where} AND x.bucket>=:since""",
            since=since,
            **params,
        ).first()
        bad = run(
            c,
            f"""SELECT COUNT(DISTINCT x.name) AS names,COUNT(DISTINCT x.site||' '||x.client) AS clients
            FROM dns_threats x WHERE {where} AND x.last_seen>=:since AND x.expected IS NULL
            AND x.severity<>'low'""",
            since=since,
            **params,
        ).first()
        # Low is a match that is not enough for a finding (threat_feeds.alerting):
        # it stays on the page of DNS lookups and is no alert.
        alerts = [
            dict(r)
            for r in run(
                c,
                f"""SELECT x.id,x.site,x.client,x.name,x.severity FROM dns_threats x
                WHERE {where} AND x.last_seen>=:since AND x.expected IS NULL
                AND x.severity<>'low' ORDER BY x.last_seen DESC,x.id LIMIT 500""",
                since=since,
                **params,
            ).mappings()
        ]
    return {
        "servers": len(servers),
        "reporting": sum(s["state"] == "reading" for s in servers),
        "clients": total.clients or 0,
        "lookups": int(total.hits or 0),
        "malicious": bad.names or 0,
        "malicious_clients": bad.clients or 0,
        "alerts": alerts,
        "since": since,
    }


def overview(user, site="", hours=24) -> dict:
    require_admin(user)
    hours, since = _span(hours)
    with db.engine.connect() as c:
        where, params = _where(user, site, "x")
        params["since"] = since

        def rows(sql):
            return [dict(r) for r in run(c, sql, **params).mappings()]

        scope = f"{where} AND x.bucket>=:since"
        names = _named(c, user["tenant"], site)
        relays = resolvers(c, user["tenant"])
        total = rows(
            f"""SELECT SUM(x.hits) AS hits,SUM(x.failed) AS failed,COUNT(DISTINCT x.name) AS names,
            COUNT(DISTINCT x.site||' '||x.client) AS clients FROM dns_lookups x WHERE {scope}"""
        )[0]
        width = 3600 if hours <= 24 else 86400 // 4 if hours <= 168 else 86400
        timeline = rows(
            f"""SELECT x.bucket-x.bucket%{width} AS at,SUM(x.hits) AS hits,SUM(x.failed) AS failed
            FROM dns_lookups x WHERE {scope} GROUP BY x.bucket-x.bucket%{width} ORDER BY 1"""
        )
        top = rows(
            f"""SELECT x.name,SUM(x.hits) AS hits,SUM(x.failed) AS failed,
            COUNT(DISTINCT x.site||' '||x.client) AS clients FROM dns_lookups x
            WHERE {scope} AND x.own=0 GROUP BY x.name ORDER BY SUM(x.hits) DESC,x.name LIMIT 15"""
        )
        clients = rows(
            f"""SELECT x.site,x.client,MAX(x.mac) AS mac,SUM(x.hits) AS hits,SUM(x.failed) AS failed,
            COUNT(DISTINCT x.name) AS names FROM dns_lookups x WHERE {scope}
            GROUP BY x.site,x.client ORDER BY SUM(x.hits) DESC,x.client LIMIT 15"""
        )
        threats = rows(
            f"""SELECT x.id,x.site,x.client,x.mac,x.name,x.address,x.severity,x.hits_list,x.hits,
            x.failed,x.first_seen,x.last_seen,x.expected,x.expected_by,x.note,d.name AS server
            FROM dns_threats x LEFT JOIN dhcp_servers d ON d.id=x.server
            WHERE {where} AND x.last_seen>=:since ORDER BY x.last_seen DESC LIMIT 500"""
        )
        servers = _servers(c, user, site)
        # A firewall that logs DNS is on other pages. Said here, so nobody thinks
        # that its lookups are lost.
        fw, _ = _where(user, site, "q")
        firewall = rows(
            f"""SELECT SUM(q.hits) AS hits,MAX(q.bucket) AS last FROM firewall_dns q
            WHERE {fw} AND q.bucket>=:since"""
        )[0]
    for item in clients + threats:
        item["called"] = names.get((item["site"], item["client"]))
        item["relay"] = (item["site"], item["client"]) in relays
    for item in threats:
        item["lists"] = _lists(item.pop("hits_list"))
    threats.sort(key=lambda x: (-RANK.get(x["severity"], 0), -x["last_seen"]))
    return {
        "hours": hours,
        "since": since,
        "until": now(),
        "width": width,
        "days": history.days("dns"),
        "feeds": threat_feeds.enabled(),
        "servers": servers,
        "firewall": {"hits": int(firewall["hits"] or 0), "last": firewall["last"]},
        "total": {k: int(v or 0) for k, v in total.items()},
        "timeline": timeline,
        "names": top,
        "clients": clients,
        "threats": threats,
    }


class Query(BaseModel):
    site: str = Field(default="", max_length=120)
    hours: int = 24
    words: str = Field(default="", max_length=120)
    client: str = Field(default="", max_length=45)
    mac: str = Field(default="", max_length=17)
    own: bool = False
    failed: bool = False
    offset: int = Field(default=0, ge=0, le=COUNTED)


def log(user, q: Query) -> dict:
    """Every lookup, newest first: one row per client, name and hour."""
    require_admin(user)
    _, since = _span(q.hours)
    with db.engine.connect() as c:
        where, params = _where(user, q.site, "x")
        sql = f"{where} AND x.bucket>=:since"
        params["since"] = since
        names = _named(c, user["tenant"], q.site)
        if not q.own:
            sql += " AND x.own=0"
        if q.failed:
            sql += " AND x.failed>0"
        if q.client or q.mac:
            sql += " AND (x.client=:client OR (:mac<>'' AND x.mac=:mac))"
            params.update(client=q.client.strip(), mac=q.mac.strip().lower())
        words = q.words.strip().lower()
        if words:
            like = "%" + re.sub(r"([!%_])", r"!\1", words) + "%"
            called = sorted({ip for (_, ip), n in names.items() if words in n.lower()})
            part = {f"c{i}": ip for i, ip in enumerate(called[:200])}
            also = (
                f" OR x.client IN ({','.join(':' + k for k in part)})" if part else ""
            )
            sql += f" AND (x.name LIKE :like ESCAPE '!' OR x.client LIKE :like ESCAPE '!' OR x.mac LIKE :like ESCAPE '!'{also})"
            params.update(part, like=like)
        total = run(
            c,
            f"SELECT COUNT(*) FROM (SELECT 1 AS one FROM dns_lookups x WHERE {sql} LIMIT {COUNTED}) y",
            **params,
        ).scalar()
        rows = [
            dict(r)
            for r in run(
                c,
                f"""SELECT x.site,x.client,x.mac,x.name,x.types,x.hits,x.failed,x.own,x.first_seen,
                x.last_seen,d.name AS server FROM dns_lookups x LEFT JOIN dhcp_servers d ON d.id=x.server
                WHERE {sql} ORDER BY x.last_seen DESC,x.client,x.name LIMIT {PAGE + 1} OFFSET {q.offset}""",
                **params,
            ).mappings()
        ]
        listed = match_domains(c, {r["name"] for r in rows if not r["own"]})
    for r in rows:
        r["called"] = names.get((r["site"], r["client"]))
        r["types"] = _joined(r["types"], "")
        r["listed"] = bool(listed.get(r["name"]))
    return {
        "rows": rows[:PAGE],
        "total": total,
        "capped": total >= COUNTED,
        "next": q.offset + PAGE if len(rows) > PAGE else None,
    }


class Expected(BaseModel):
    expected: bool
    note: str = Field(default="", max_length=200)


def expect(user, uid: str, data: Expected) -> bool:
    """Say that a finding is fine, or take that back."""
    require_admin(user)
    with db.engine.begin() as c:
        where, params = _where(user, "", "x")
        row = run(
            c,
            f"SELECT x.id,x.site,x.client,x.name FROM dns_threats x WHERE x.id=:i AND {where}",
            i=uid,
            **params,
        ).first()
        if not row:
            raise HTTPException(404, "Finding unavailable")
        run(
            c,
            "UPDATE dns_threats SET expected=:e,expected_by=:b,note=:n WHERE id=:i",
            e=now() if data.expected else None,
            b=user["name"] if data.expected else None,
            n=data.note.strip() or None if data.expected else None,
            i=uid,
        )
        audit(
            c,
            user,
            "mark DNS lookup as expected"
            if data.expected
            else "watch DNS lookup again",
            f"{row.name} by {row.client}",
            row.site,
        )
    return True


class Reading(BaseModel):
    enabled: bool


def switch(user, uid: str, data: Reading) -> bool:
    """Turn the reading of lookups on one DNS server on or off."""
    require_admin(user)
    from client_identity import _owned

    with db.engine.begin() as c:
        row = _owned(c, user, uid)
        run(
            c,
            "UPDATE dhcp_servers SET lookups=:v,lookups_state=NULL WHERE id=:i",
            v=int(data.enabled),
            i=uid,
        )
        audit(
            c,
            user,
            "read DNS lookups" if data.enabled else "stop reading DNS lookups",
            row.name,
            row.site,
        )
    return True


def clear(user, uid: str) -> bool:
    """Delete the stored lookups and findings of one DNS server."""
    require_admin(user)
    from client_identity import _owned

    with db.engine.begin() as c:
        row = _owned(c, user, uid)
        drop(c, uid)
        audit(c, user, "delete stored DNS lookups", row.name, row.site)
    return True


def prune(t=None) -> int:
    cut = (t or now()) - history.seconds("dns")
    with db.engine.begin() as c:
        gone = run(c, "DELETE FROM dns_lookups WHERE bucket<:cut", cut=cut).rowcount
        gone += run(c, "DELETE FROM dns_threats WHERE last_seen<:cut", cut=cut).rowcount
        import dns_blocking  # it reads this module

        gone += dns_blocking.prune(c, cut)
    return gone


def drop(c, server: str):
    run(c, "DELETE FROM dns_lookups WHERE server=:i", i=server)
    run(c, "DELETE FROM dns_threats WHERE server=:i", i=server)
