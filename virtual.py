"""Virtualization hosts: virtual switches, virtual machines and their traffic.

A driver of a platform with the role ``host`` (drivers.EsxiHost and others) reads a
host at each poll. This module keeps the latest report per host and the traffic of
every virtual and physical adapter (migration 089), which Infrastructure › Virtual
hosts reads. Nothing here contacts a host. The names say ``esxi`` because ESXi came
first: the tables, the ``_esxi`` result and ``latest.esxi`` serve every platform.

An ESXi host keeps 20-second averages for an hour. Each poll carries the last five
minutes; the samples newer than the previous poll's become one row with their
average and highest value, so a short burst between two polls still shows.

Other hosts only count bytes. Their report carries ``counters`` instead of ``series``,
and ``settle`` turns the difference to the previous poll into rates.
"""

from __future__ import annotations

import json

import db
import history
import platforms
from db import now, run, vault

SAMPLE = 20  # Seconds one of the host's statistics covers.
POINTS = 240  # The most points a chart gets.
KB = 8000  # ESXi counts kilobytes per second. Stratum shows bits per second.
GAP = 3600  # Counters further apart than this give no rate.
PLATFORMS = tuple(k for k, p in platforms.REGISTRY.items() if p.role == "host")
CHOSEN = "(" + ",".join(f"'{p}'" for p in PLATFORMS) + ")"  # Fixed names, for SQL.


def summary(host):
    """What inventory and poll history keep about a host: counts, no names."""
    vms = host.get("vms")
    return {
        "vms": None if vms is None else len(vms),
        "running": None if vms is None else sum(v["power"] == "on" for v in vms),
        "switches": len(host.get("switches") or []),
        "cpu_pct": host.get("cpu_pct"),
        "memory_pct": host.get("memory_pct"),
        "maintenance": host.get("maintenance"),
        # Physical adapters a virtual switch depends on: losing one is an issue.
        "uplinks": sorted(
            {n for s in host.get("switches") or [] for n in s.get("uplinks") or []}
        ),
    }


def condense(series, after):
    """One poll's new samples as {adapter: [avg in, avg out, max in, max out]}.

    Returns it with the seconds covered and the host time of the newest sample.
    """
    times = sorted({row[0] for rows in series.values() for row in rows if row[0]})
    if not times:
        return {}, 0, after
    # A host clock that was set back would otherwise hide traffic until it caught up.
    if times[-1] < after:
        after = 0
    fresh = {t for t in times if t > after}
    found = {}
    for name, rows in series.items():
        cell = []
        for at in (1, 2):
            values = [r[at] for r in rows if r[0] in fresh and r[at] is not None]
            cell.append(
                (round(sum(values) / len(values)), max(values)) if values else None
            )
        if any(cell):
            into, out = cell
            found[name] = [
                into and into[0],
                out and out[0],
                into and into[1],
                out and out[1],
            ]
    return found, SAMPLE * len(fresh), times[-1]


def differences(before, after):
    """Two readings of byte counters as ({adapter: [B/s in, B/s out]}, drops, seconds).

    A counter that went down (a restart, a moved machine) or a clock that was set back
    gives no rate for that time, never a spike.
    """
    seconds = after["at"] - before["at"]
    if not 1 <= seconds <= GAP:
        return {}, {}, 0
    rates, drops = {}, {}
    for name, new in after["values"].items():
        old = before["values"].get(name)
        if old is None:
            continue
        grown = [
            None if a is None or b is None or b < a else b - a
            for a, b in zip(old, new, strict=True)
        ]
        if grown[0] is not None or grown[1] is not None:
            rates[name] = [None if n is None else n / seconds for n in grown[:2]]
        drops[name] = grown[2:]
    return rates, drops, seconds


def settle(c, device, host, result):
    """Work out the rates of a host that reports counters, before anything is stored."""
    after = host.get("counters")
    if not after:
        return
    held = run(c, "SELECT encrypted FROM esxi_hosts WHERE device=:d", d=device).scalar()
    before = (
        json.loads(vault().decrypt(held.encode())).get("counters") if held else None
    )
    rates, drops, seconds = differences(before, after) if before else ({}, {}, 0)

    def fill(item, key):
        into, out = rates.get(key) or (None, None)
        item["rx_bps"] = None if into is None else round(into * 8)
        item["tx_bps"] = None if out is None else round(out * 8)
        item["rx_drops"], item["tx_drops"] = drops.get(key) or (None, None)

    for nic in host["nics"]:
        fill(nic, "host/" + nic["name"])
    for vm in host["vms"] or []:
        for nic in vm["nics"]:
            fill(nic, f"{vm['id']}/{nic['key']}")
    uplinks = {n["name"]: n for n in host["nics"]}
    for item in result.get("ports") or []:
        if item["port"] in uplinks:
            item["rx_bps"] = uplinks[item["port"]]["rx_bps"]
            item["tx_bps"] = uplinks[item["port"]]["tx_bps"]
    # One average covers the whole time between the polls, so it is also the highest.
    host["rates"] = {
        "seconds": round(seconds),
        "values": {
            k: [None if n is None else round(n / 1000, 3) for n in v] * 2
            for k, v in rates.items()
        },
    }


def record(c, device, host, t):
    """Keep one poll of a host, inside the poller's transaction."""
    held = dict(host)
    series = held.pop("series", None) or {}
    sampled = (
        run(c, "SELECT sampled FROM esxi_hosts WHERE device=:d", d=device).scalar() or 0
    )
    counted = held.pop("rates", None)
    if counted is not None:
        found, seconds, newest = counted["values"], counted["seconds"], t
    else:
        found, seconds, newest = condense(series, sampled)
    run(
        c,
        """INSERT INTO esxi_hosts(device,stamp,sampled,encrypted) VALUES(:d,:t,:s,:e)
        ON CONFLICT(device) DO UPDATE SET stamp=excluded.stamp,sampled=excluded.sampled,
        encrypted=excluded.encrypted""",
        d=device,
        t=t,
        s=newest,
        e=vault().encrypt(json.dumps(held).encode()).decode(),
    )
    if found:
        run(
            c,
            """INSERT INTO esxi_traffic(device,stamp,seconds,data) VALUES(:d,:t,:s,:data)
            ON CONFLICT(device,stamp) DO NOTHING""",
            d=device,
            t=t,
            s=seconds,
            data=json.dumps(found, separators=(",", ":")),
        )
        history.traffic(c, device, t, found, seconds)


def prune(c, cut):
    """Traffic is kept as long as poll history (STRATUM_SAMPLE_DAYS)."""
    return run(c, "DELETE FROM esxi_traffic WHERE stamp<:cut", cut=cut).rowcount


def _shorten(row):
    if row.get("mac"):
        row["mac"] = "••:••:••:" + row["mac"][-8:]


def report(user, site="", device=""):
    """Every virtualization host the user may see, with its latest report."""
    with db.engine.connect() as c:
        rows = (
            run(
                c,
                f"""SELECT d.id,d.name,d.site,d.address,d.platform,d.due,d.latest,h.stamp,h.encrypted
                FROM devices d LEFT JOIN esxi_hosts h ON h.device=d.id
                WHERE d.platform IN {CHOSEN} AND d.tenant=:tenant
                AND (:scope='' OR d.site=:scope) AND (:site='' OR d.site=:site)
                AND (:device='' OR d.id=:device) ORDER BY d.site,d.name""",
                tenant=user["tenant"],
                scope=user["scope"] or "",
                site=site,
                device=device,
            )
            .mappings()
            .all()
        )
    cipher = vault()
    hosts = []
    for row in rows:
        latest = json.loads(row["latest"] or "{}")
        held = (
            json.loads(cipher.decrypt(row["encrypted"].encode()))
            if row["encrypted"]
            else None
        )
        if held:
            held.pop("counters", None)
        if held and user["role"] != "admin":
            # Viewers see shortened hardware addresses, as for wireless clients.
            for part in ("nics", "kernel"):
                for item in held[part]:
                    _shorten(item)
            for vm in held["vms"] or []:
                for nic in vm["nics"]:
                    _shorten(nic)
        hosts.append(
            {
                "id": row["id"],
                "name": row["name"],
                "site": row["site"],
                "address": row["address"],
                "platform": row["platform"],
                "status": latest.get("status"),
                "reason": latest.get("reason"),
                "model": latest.get("model"),
                "release": latest.get("release"),
                "uptime_seconds": latest.get("uptime_seconds"),
                "neighbors": latest.get("neighbors") or [],
                "stamp": row["stamp"],
                # Rates are only live while polls keep coming.
                "current": bool(row["stamp"])
                and latest.get("stamp") == row["stamp"]
                and now() <= (row["due"] or now()) + 60,
                "report": held,
            }
        )
    return {"hosts": hosts, "stamp": now()}


def traffic(user, device, vm, hours):
    """Bits per second of each adapter of one machine over the period."""
    from fastapi import HTTPException

    end = now()
    start = end - hours * 3600
    with db.engine.connect() as c:
        if not run(
            c,
            f"""SELECT 1 FROM devices WHERE id=:d AND platform IN {CHOSEN} AND tenant=:tenant
            AND (:scope='' OR site=:scope)""",
            d=device,
            tenant=user["tenant"],
            scope=user["scope"] or "",
        ).first():
            raise HTTPException(404, "Host not found")
        if hours > 168 or hours * 3600 > history.seconds("polls"):
            return history.machine(c, device, vm, hours)
        rows = run(
            c,
            """SELECT stamp,seconds,data FROM esxi_traffic WHERE device=:d AND stamp>=:s
            ORDER BY stamp""",
            d=device,
            s=start,
        ).all()
    step = max(60, -(-(end - start) // POINTS))
    prefix = vm + "/"
    adapters: dict = {}
    for row in rows:
        at = start + (row.stamp - start) // step * step
        for name, values in json.loads(row.data).items():
            if not name.startswith(prefix):
                continue
            cell = adapters.setdefault(name[len(prefix) :], {}).setdefault(
                at, [[0, 0, None], [0, 0, None]]
            )
            for side, (mean, high) in enumerate(
                ((values[0], values[2]), (values[1], values[3]))
            ):
                if mean is None:
                    continue
                total = cell[side]
                total[0] += mean * row.seconds
                total[1] += row.seconds
                total[2] = high if total[2] is None else max(total[2], high)

    def shown(total):
        return (
            (round(total[0] * KB / total[1]), round(total[2] * KB))
            if total[1]
            else (None, None)
        )

    return {
        "start": start,
        "end": end,
        "step": step,
        "adapters": {
            key: [
                {"at": at, "rx": a[0], "rx_max": a[1], "tx": b[0], "tx_max": b[1]}
                for at, (a, b) in (
                    (at, (shown(cell[0]), shown(cell[1])))
                    for at, cell in sorted(cells.items())
                )
            ]
            for key, cells in adapters.items()
        },
    }
