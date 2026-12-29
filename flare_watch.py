"""Stratum Flare looks inside: who in a client's own network tries to reach a listed address.

A listed address that knocks from outside is everyday noise. A device inside that wants to
reach one is not: it may be infected. ``incident_events`` hands that to incidents.py, one
finding for each device, with its name, whether the firewall stopped it or not:

- high when a connection to an attacker got through;
- medium for everything else.

What is no try of the device itself is left out: a late answer to somebody who knocked
first (their high port, and the same address tried to get in at that site), and ICMP.

An address below the threat level that the site blocks counts too. An address that one of the site's
administrators took off as a false positive does not.
"""

import db
import flare
import plugins
import threat_sources
from db import run

SHOWN = 3  # addresses named in a finding
WINDOW = 2 * flare.DAY


def tries(c, tenant, site, since):
    """{device inside: [its connections to listed addresses]} at one site."""
    import flare_hits
    import flare_known

    # As long as this site wants an address on its list.
    stay = db.now() - flare_known.choice(c, tenant, site)[1] * flare.DAY
    everybody, own = flare_hits.false(c)
    ours = flare._ours(c)
    listed = """(SELECT address,MIN(kind) AS kind FROM flare_reports
        GROUP BY address HAVING MAX(last_seen)>=:d)"""
    rows = run(
        c,
        f"""SELECT e.src,e.dst,e.proto,e.dport,e.action,r.kind,SUM(e.hits) AS hits,
        MIN(e.bucket) AS first,MAX(e.bucket) AS last FROM firewall_flows e
        JOIN {listed} r ON r.address=e.dst WHERE e.tenant=:t AND e.site=:s
        AND e.bucket>=:n GROUP BY e.src,e.dst,e.proto,e.dport,e.action,r.kind""",
        t=tenant,
        s=site,
        n=since,
        d=stay,
    ).all()
    if not rows:
        return {}
    knocked = set(
        run(
            c,
            f"""SELECT DISTINCT e.src FROM firewall_flows e JOIN {listed} r
            ON r.address=e.src WHERE e.tenant=:t AND e.site=:s AND e.bucket>=:n""",
            t=tenant,
            s=site,
            n=since - flare.DAY,
            d=stay,
        ).scalars()
    )
    out: dict[str, list] = {}
    for r in rows:
        port = r.dport or 0
        if (
            threat_sources.public_ip(r.src)  # the firewall itself, or behind NAT
            or r.proto not in ("tcp", "udp")
            or (port > 1023 and port not in flare.HIGH and r.dst in knocked)
            or r.dst in everybody
            or (tenant, r.dst) in own
            or flare._spared(r.dst, ours)
        ):
            continue
        out.setdefault(r.src, []).append(r)
    return out


def _finding(site, ip, rows, name, since):
    passed = [r for r in rows if r.action != "block"]
    worst = any(r.kind == "attack" for r in passed)
    title = "A device inside " + (
        "connected to an address on Stratum Flare's list"
        if passed
        else "tried to reach an address on Stratum Flare's list (blocked)"
    )
    # What got through and attackers first.
    rows = sorted(
        rows, key=lambda r: (r.action == "block", r.kind != "attack", -r.last, r.dst)
    )
    seen: dict[str, str] = {}
    for r in rows:
        what = "attacker" if r.kind == "attack" else "scanner"
        port = f" on {r.proto}/{r.dport}" if r.dport else ""
        seen.setdefault(r.dst, f"{r.dst}{port} ({what})")
    said = list(seen.values())
    more = len(said) - SHOWN
    tried = sum(int(r.hits) for r in rows)
    return {
        "site": site,
        "key": f"{site}|{ip}",
        "at": min(max(r.first, since) for r in rows),
        "last": max(r.last for r in rows),
        "severity": "high" if worst else "medium",
        "title": f"{title}: {name}" if name else title,
        "text": f"{ip} to {', '.join(said[:SHOWN])}"
        + (f" and {more} more" if more > 0 else "")
        + f". {tried:,} {'connection' if tried == 1 else 'connections'}"
        + (
            ", all blocked."
            if not passed
            else "."
            if len(passed) == len(rows)
            else ", some of them blocked."
        )
        + " It may be infected. Look at what runs on it.",
        "ip": ip,
        "mac": None,
        "page": "flare",
    }


def incident_events(c, tenant, since, until):
    """For incidents.py: the devices inside that tried between ``since`` and ``until``."""
    import flow_analysis
    import threat_feeds

    if not threat_feeds.enabled():
        return []
    # Rows count ten minutes from their start.
    start = max(int(since), db.now() - WINDOW) - 600
    out = []
    for site in sorted(plugins.sites(c, tenant, flare.PLUGIN)):
        found = tries(c, tenant, site, start)
        if not found:
            continue
        names = flow_analysis.host_names(c, tenant, site, set(found))
        known = set(
            run(
                c,
                "SELECT address FROM devices WHERE tenant=:t AND site=:s",
                t=tenant,
                s=site,
            ).scalars()
        )
        for ip, rows in found.items():
            # incidents.py adds the name of a device that Stratum manages by itself.
            name = "" if ip in known else names.get(ip) or ip
            out.append(_finding(site, ip, rows, name, start))
    return [e for e in out if e["last"] <= int(until)]


def page(c, tenant, site=""):
    """For Security › Flare: the devices inside that tried in the last two days."""
    import flow_analysis

    out = []
    for at in sorted(plugins.sites(c, tenant, flare.PLUGIN)):
        if site and at != site:
            continue
        found = tries(c, tenant, at, db.now() - WINDOW)
        names = flow_analysis.host_names(c, tenant, at, set(found))
        for ip, rows in found.items():
            rows = sorted(rows, key=lambda r: (r.kind != "attack", -r.last, r.dst))
            to = {r.dst: r.kind for r in reversed(rows)}
            out.append(
                {
                    "site": at,
                    "ip": ip,
                    "name": names.get(ip, ""),
                    "to": [{"address": a, "kind": k} for a, k in reversed(to.items())][
                        :SHOWN
                    ],
                    "addresses": len(to),
                    "blocked": sum(int(r.hits) for r in rows if r.action == "block"),
                    "passed": sum(int(r.hits) for r in rows if r.action != "block"),
                    "last": max(r.last for r in rows),
                }
            )
    return sorted(out, key=lambda x: (-bool(x["passed"]), -x["last"], x["ip"]))[:50]
