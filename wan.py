"""Internet links of a site: primary WAN address, and how stable the link has been.

Firewalls and gateways report their WAN links with each poll: SNMP firewalls
through drivers.SnmpFirewall (``wan``), UniFi consoles and Meraki MX through their
own samples. This module keeps the latest state of each link and adds every poll
to a 10-minute bucket (migration 084), which Network-wide › Internet connection
and the site map read.

Nothing here contacts a device or an outside service. A poll that did not reach
the firewall adds nothing, so time without an answer shows as a gap and is never
counted as up.
"""

from __future__ import annotations

import ipaddress

import db
import history
from db import now, run

BUCKET = 600
# A link not reported for this long (interface renamed, firewall replaced) is dropped.
FORGET = 7 * 86400
LIMIT = 8
LOSSY = 5  # percent of probes lost from which a link counts as degraded
# Meraki: a ready backup works, a link still connecting does not yet.
STATES = {"standby": "up", "connecting": "down"}
COUNTED = (
    "polls",
    "up",
    "drops",
    "latency_sum",
    "latency_polls",
    "jitter_sum",
    "jitter_polls",
    "loss_sum",
    "loss_polls",
)


def public(value):
    """The address when it is reachable from the internet, without its prefix length."""
    try:
        found = ipaddress.ip_address(str(value or "").split("/")[0])
    except ValueError:
        return None
    return str(found) if found.is_global else None


def _whole(value, times=1, high=2**62):
    if isinstance(value, bool) or not isinstance(value, int | float) or value < 0:
        return None
    return min(round(value * times), high)


def links(result):
    """The links of one poll result, main one first."""
    unifi = result.get("unifi")
    if isinstance(unifi, dict):
        found = [
            dict(w, name=f"{w['site']} · {w['name']}" if w.get("site") else w["name"])
            | {"source": "gateway"}
            for w in unifi.get("wan") or []
        ]
    else:
        found = list(result.get("wan") or [])
    rows, seen = [], set()
    for link in found[:LIMIT]:
        name = str(link.get("name") or "")[:80]
        if not name or name in seen:
            continue
        seen.add(name)
        loss = link.get("loss_pct")
        status = str(link.get("status") or "unknown")
        if status == "not connected":  # A Meraki port with nothing in it.
            continue
        status = STATES.get(status, status)
        if status == "up" and loss is not None and loss >= LOSSY:
            status = "degraded"
        rows.append(
            {
                "name": name,
                "status": status,
                "ip": link.get("ip"),
                "public": public(link.get("public_ip")) or public(link.get("ip")),
                "gateway": link.get("gateway"),
                "isp": link.get("isp"),
                "source": link.get("source"),
                "latency": _whole(link.get("latency_ms"), 10),
                "jitter": _whole(link.get("jitter_ms"), 10),
                "loss": _whole(loss, 100),
                "rx": _whole(link.get("rx_bps")),
                "tx": _whole(link.get("tx_bps")),
                "speed": _whole(link.get("speed")),
                "main": bool(link.get("main")),
            }
        )
    # One main link: the device's own choice, else the first link that works.
    if rows:
        working = [r for r in rows if r["status"] in ("up", "degraded")]
        main = next((r for r in rows if r["main"]), (working or rows)[0])
        for r in rows:
            r["main"] = r is main
    return sorted(rows, key=lambda r: not r["main"])


def record(c, device, result, t):
    """Add one successful poll of a firewall, gateway or Meraki organization."""
    if result.get("status") not in ("online", "partial"):
        return
    if isinstance(result.get("meraki"), dict):
        children = dict(
            run(
                c,
                "SELECT member,id FROM devices WHERE parent=:p AND offline_at IS NULL",
                p=device,
            ).all()
        )
        for member in result["meraki"].get("devices") or []:
            child = children.get(member.get("serial"))
            if child and member.get("role") == "appliance":
                online = member.get("state") in ("online", "alerting")
                if online and member.get("uplinks"):
                    _store(c, child, links({"wan": member["uplinks"]}), t)
        return
    found = links(result)
    if found:
        _store(c, device, found, t)


def _store(c, device, found, t):
    known = {
        r.name: r
        for r in run(c, "SELECT name,status FROM wan_links WHERE device=:d", d=device)
    }
    bucket = t - t % BUCKET
    for position, link in enumerate(found):
        prior = known.get(link["name"])
        values = link | {
            "d": device,
            "t": t,
            "position": position,
            "main": int(link["main"]),
        }
        run(
            c,
            """INSERT INTO wan_links(device,name,position,main,status,since,first_seen,last_seen,
            ip,public_ip,gateway,isp,source,latency,jitter,loss,rx_bps,tx_bps,speed)
            VALUES(:d,:name,:position,:main,:status,:t,:t,:t,
            :ip,:public,:gateway,:isp,:source,:latency,:jitter,:loss,:rx,:tx,:speed)
            ON CONFLICT(device,name) DO UPDATE SET position=excluded.position,main=excluded.main,
            since=CASE WHEN (wan_links.status='down')=(excluded.status='down')
              THEN wan_links.since ELSE excluded.since END,
            status=excluded.status,last_seen=excluded.last_seen,ip=excluded.ip,
            public_ip=excluded.public_ip,gateway=excluded.gateway,isp=excluded.isp,source=excluded.source,
            latency=excluded.latency,jitter=excluded.jitter,loss=excluded.loss,
            rx_bps=excluded.rx_bps,tx_bps=excluded.tx_bps,speed=excluded.speed""",
            **values,
        )
        if link["status"] == "unknown":
            continue
        down = link["status"] == "down"
        # An answer from a dead link means nothing, so its figures are left out.
        latency, jitter, loss = (
            None if down else link[k] for k in ("latency", "jitter", "loss")
        )
        adds = ",".join(f"{n}=wan_history.{n}+excluded.{n}" for n in COUNTED)
        run(
            c,
            f"""INSERT INTO wan_history(bucket,device,name,latency_max,{",".join(COUNTED)})
            VALUES(:b,:d,:name,:latency_max,{",".join(":" + n for n in COUNTED)})
            ON CONFLICT(device,name,bucket) DO UPDATE SET {adds},
            latency_max=CASE WHEN excluded.latency_max>wan_history.latency_max
              THEN excluded.latency_max ELSE wan_history.latency_max END""",
            b=bucket,
            d=device,
            name=link["name"],
            polls=1,
            up=int(not down),
            drops=int(down and prior is not None and prior.status != "down"),
            latency_sum=latency or 0,
            latency_polls=int(latency is not None),
            latency_max=latency or 0,
            jitter_sum=jitter or 0,
            jitter_polls=int(jitter is not None),
            loss_sum=loss or 0,
            loss_polls=int(loss is not None),
        )
    run(
        c,
        "DELETE FROM wan_links WHERE device=:d AND last_seen<:cut",
        d=device,
        cut=t - FORGET,
    )
    run(
        c,
        "DELETE FROM wan_history WHERE device=:d AND bucket<:cut",
        d=device,
        cut=t - history.seconds("internet"),
    )


def _mean(total, count, unit):
    return round(total / count / unit, 1) if count else None


def _figures(rows, start, end):
    """Totals over history rows, and how long nobody could ask the firewall."""
    total = {n: sum(r[n] for r in rows) for n in COUNTED}
    covered = sum(r["covered"] for r in rows)
    # The bucket still filling is not a gap yet.
    asked = range(start - start % BUCKET, end - end % BUCKET, BUCKET)
    return {
        "availability": round(100 * total["up"] / total["polls"], 2)
        if total["polls"]
        else None,
        "drops": total["drops"],
        "latency_ms": _mean(total["latency_sum"], total["latency_polls"], 10),
        "latency_max_ms": max((r["latency_max"] for r in rows), default=0) / 10
        if total["latency_polls"]
        else None,
        "jitter_ms": _mean(total["jitter_sum"], total["jitter_polls"], 10),
        "loss_pct": round(total["loss_sum"] / total["loss_polls"] / 100, 2)
        if total["loss_polls"]
        else None,
        "gap_seconds": BUCKET * max(0, len(asked) - covered),
    }


def report(user, site="", hours=24):
    """Every link the user may see, with a timeline for the chosen site's links."""
    from fastapi import HTTPException

    if user["scope"] and site and site != user["scope"]:
        raise HTTPException(403, "Site unavailable")
    end = now()
    start = end - hours * 3600
    scope = {"t": user["tenant"], "scope": user["scope"] or ""}
    with db.engine.connect() as c:
        rows = [
            dict(r)
            for r in run(
                c,
                """SELECT w.*,d.name AS firewall,d.platform,d.site FROM wan_links w
                JOIN devices d ON d.id=w.device
                WHERE d.tenant=:t AND (:scope='' OR d.site=:scope) AND d.offline_at IS NULL
                ORDER BY d.site,w.main DESC,d.name,w.position""",
                **scope,
            ).mappings()
        ]
        # Added up by the database per step of the timeline: a year is 52,000 rows a link.
        step = _step(hours)
        recorded: dict = {}
        for r in run(
            c,
            f"""SELECT h.device,h.name,h.bucket-h.bucket%{step} AS bucket,
            {",".join(f"SUM(h.{n}) AS {n}" for n in COUNTED)},MAX(h.latency_max) AS latency_max,
            SUM(CASE WHEN h.polls>0 AND h.bucket<:full THEN 1 ELSE 0 END) AS covered
            FROM wan_history h JOIN devices d ON d.id=h.device
            WHERE d.tenant=:t AND (:scope='' OR d.site=:scope) AND h.bucket>=:start
            GROUP BY 1,2,3 ORDER BY 3""",
            start=start - start % BUCKET,
            full=end - end % BUCKET,
            **scope,
        ).mappings():
            whole = {k: v if k in ("device", "name") else int(v) for k, v in r.items()}
            recorded.setdefault((r["device"], r["name"]), []).append(whole)
    found = []
    for r in rows:
        past = recorded.get((r["device"], r["name"]), [])
        began = max(start, r["first_seen"])
        item = {
            k: r[k]
            for k in (
                "device",
                "firewall",
                "platform",
                "site",
                "name",
                "status",
                "since",
                "first_seen",
                "last_seen",
                "isp",
                "source",
                "rx_bps",
                "tx_bps",
                "speed",
            )
        }
        item |= {
            "main": bool(r["main"]),
            # Monitor-only accounts see how the link does, not its addresses.
            **{
                k: None if user.get("monitor_only") else r[k]
                for k in ("ip", "public_ip", "gateway")
            },
            "now": {
                "latency_ms": None if r["latency"] is None else r["latency"] / 10,
                "jitter_ms": None if r["jitter"] is None else r["jitter"] / 10,
                "loss_pct": None if r["loss"] is None else r["loss"] / 100,
            },
            **_figures(past, began, end),
        }
        if site and r["site"] == site:
            item["timeline"] = _timeline(past, start, end, hours)
        found.append(item)
    return {"hours": hours, "stamp": end, "links": found}


def _step(hours):
    return max(BUCKET, hours * 3600 // 144 // BUCKET * BUCKET)


def _timeline(past, start, end, hours):
    """At most 144 equal steps from oldest to newest; polls is 0 where nobody asked."""
    step = _step(hours)
    first = start - start % step
    steps: dict = {}
    for r in past:
        steps.setdefault(r["bucket"] - r["bucket"] % step, []).append(r)
    out = []
    for at in range(first, end, step):
        rows = steps.get(at, [])
        polls = sum(r["polls"] for r in rows)
        lat, loss = (sum(r[k] for r in rows) for k in ("latency_polls", "loss_polls"))
        out.append(
            {
                "at": at,
                "seconds": step,
                "polls": polls,
                "up": sum(r["up"] for r in rows),
                "latency_ms": _mean(sum(r["latency_sum"] for r in rows), lat, 10),
                "loss_pct": _mean(sum(r["loss_sum"] for r in rows), loss, 100),
            }
        )
    return out
