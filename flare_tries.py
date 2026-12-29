"""What an address tried, for Security › Flare: the ports with their usual service, which of
the site's addresses it went for, when, whether anything got through, and what it was caught
at (password guesses, attacks that intrusion prevention stopped).

From the firewalls' own logs, for as long as Stratum keeps them (Settings › History). The
names of services are what usually listens on such a port: nobody looked at what was there.

An administrator sees the own sites, a platform administrator those of every client.
"""

import history
from db import run

PORTS = 60
TARGETS = 6
EVENTS = 20


def service(proto, port):
    import flow_analysis
    import site_scan_findings

    if proto not in ("tcp", "udp"):
        return ""
    known = site_scan_findings.SERVICES if proto == "tcp" else {}
    return known.get(port) or flow_analysis.SERVICES.get(port, "")


def read(c, ip, where, params, place, now):
    """``where`` and ``params`` say which sites, ``place`` turns a row into a site's name."""
    since = now - history.days("firewall") * 86400
    about = {"a": ip, "n": since, **params}
    ports: dict[tuple, dict] = {}
    places, targets = set(), set()
    first = last = None
    blocked = passed = 0
    for r in run(
        c,
        f"""SELECT tenant,site,dst,proto,dport,action,SUM(hits) AS hits,
        MIN(bucket) AS first,MAX(bucket) AS last FROM firewall_flows
        WHERE {where} AND src=:a AND bucket>=:n
        GROUP BY tenant,site,dst,proto,dport,action""",
        **about,
    ):
        x = ports.setdefault(
            (r.proto, r.dport or 0),
            {"blocked": 0, "passed": 0, "first": r.first, "last": r.last, "at": set()},
        )
        hits = int(r.hits)
        if r.action == "block":
            x["blocked"] += hits
            blocked += hits
        else:
            x["passed"] += hits
            passed += hits
        x["first"], x["last"] = min(x["first"], r.first), max(x["last"], r.last)
        x["at"].add((place(r), r.dst))
        places.add(place(r))
        targets.add((place(r), r.dst))
        first = min(first or r.first, r.first)
        last = max(last or r.last, r.last)
    events = [
        {
            "site": place(r),
            "what": r.name
            or ("Failed sign-in" if r.category in ("vpn", "auth") else r.category),
            # Which accounts it guessed. They may not exist.
            "account": r.account or "",
            "target": r.dst or "",
            "port": r.dport,
            "action": r.action or "",
            "tries": int(r.hits),
            "last": r.last,
        }
        for r in run(
            c,
            f"""SELECT tenant,site,category,name,account,dst,dport,action,SUM(hits) AS hits,
            MAX(stamp) AS last FROM firewall_events WHERE {where} AND src=:a AND stamp>=:n
            AND category IN ('vpn','auth','threat')
            GROUP BY tenant,site,category,name,account,dst,dport,action
            ORDER BY MAX(stamp) DESC,account LIMIT {EVENTS + 1}""",
            **about,
        )
    ]
    # What got through first, then what it tried most.
    order = sorted(ports.items(), key=lambda kv: (-kv[1]["passed"], -kv[1]["blocked"], kv[0]))  # fmt: skip
    return {
        "days": history.days("firewall"),
        "ports": [
            {
                "port": port or None,
                "proto": proto,
                "service": service(proto, port),
                "blocked": x["blocked"],
                "passed": x["passed"],
                "first": x["first"],
                "last": x["last"],
                "targets": [
                    {"site": s, "address": d} for s, d in sorted(x["at"])[:TARGETS]
                ],
                "more": max(0, len(x["at"]) - TARGETS),
            }
            for (proto, port), x in order[:PORTS]
        ],
        "count": len(ports),
        "targets": len(targets),
        "sites": sorted(places),
        "blocked": blocked,
        "passed": passed,
        "first": first,
        "last": last,
        "events": events[:EVENTS],
        "more_events": len(events) > EVENTS,
    }
