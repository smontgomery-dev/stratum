"""How good each site's internet connection is, measured once a second.

site_probe.py pings from inside the site (its connector) and reports blocks of 10
seconds. For a site without a connector the Stratum server measures: its public WAN
address from outside, or, when an administrator says the server stands at that site,
the same internet targets a connector would use.

This module chooses what to ping, stores the blocks (migration 085) and reports them
on Network › Internet. A block is kept for two days, 5-minute sums for 90 days and
every outage, to the second, for a year. Time nobody measured is never counted as up
or as down.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
from typing import Annotated, Literal

from fastapi import HTTPException
from pydantic import BaseModel, Field, StringConstraints, field_validator

import db
import history
import site_probe
from db import now, run

LOG = logging.getLogger(__name__)
BLOCK = site_probe.BLOCK
BUCKET = 300
KEEP_BLOCKS = 2 * 86400
LATE = 86400 + 3600  # a connector delivers at most a day after an outage
DEFAULT_TARGETS = ("1.1.1.1", "8.8.8.8")
NAMES = {
    "1.1.1.1": "Cloudflare",
    "1.0.0.1": "Cloudflare",
    "8.8.8.8": "Google",
    "8.8.4.4": "Google",
    "9.9.9.9": "Quad9",
    "149.112.112.112": "Quad9",
    "208.67.222.222": "OpenDNS",
    "208.67.220.220": "OpenDNS",
}
SERVER_LIMIT = 200  # sites this server measures itself
POINTS = 360
MAX_MS = 100000


def enabled():
    return os.getenv("STRATUM_SITE_PINGS", "1") != "0"


# ------------------------------------------------------------------ settings


class Settings(BaseModel):
    enabled: bool = True
    every: Literal[1, 2, 5, 10] = 1
    # Up to three, so the provider's gateway always fits beside them.
    targets: list[
        Annotated[str, StringConstraints(strip_whitespace=True, max_length=15)]
    ] = Field(default_factory=lambda: list(DEFAULT_TARGETS), min_length=1, max_length=3)
    here: bool = False

    @field_validator("targets")
    @classmethod
    def pingable(cls, value):
        try:
            return list(dict.fromkeys(site_probe.target(t) for t in value))
        except ValueError:
            raise ValueError(
                "Enter IPv4 addresses on the internet, such as 1.1.1.1"
            ) from None


def settings(c, tenant, site):
    row = run(
        c,
        "SELECT enabled,every,targets,here FROM site_probes WHERE tenant=:t AND site=:s",
        t=tenant,
        s=site,
    ).first()
    if not row:
        return {
            "enabled": True,
            "every": 1,
            "targets": list(DEFAULT_TARGETS),
            "here": False,
        }
    return {
        "enabled": bool(row.enabled),
        "every": row.every,
        "targets": row.targets.split(",") if row.targets else list(DEFAULT_TARGETS),
        "here": bool(row.here),
    }


def save(user, site, data):
    from tenancy import audit, require_admin

    require_admin(user)
    if user["scope"] and site != user["scope"]:
        raise HTTPException(403, "Site unavailable")
    with db.engine.begin() as c:
        if not run(
            c,
            "SELECT 1 FROM sites WHERE tenant=:t AND name=:s",
            t=user["tenant"],
            s=site,
        ).first():
            raise HTTPException(404, "Site unavailable")
        run(
            c,
            """INSERT INTO site_probes(tenant,site,enabled,every,targets,here)
            VALUES(:t,:s,:on,:every,:targets,:here) ON CONFLICT(tenant,site) DO UPDATE SET
            enabled=excluded.enabled,every=excluded.every,targets=excluded.targets,here=excluded.here""",
            t=user["tenant"],
            s=site,
            on=int(data.enabled),
            every=data.every,
            targets=",".join(data.targets),
            here=int(data.here),
        )
        audit(c, user, "change internet measurement", site, site)
        return settings(c, user["tenant"], site)


def main_link(c, tenant, site):
    """The main internet link the site's firewall reported last, if any."""
    return (
        run(
            c,
            """SELECT w.name,w.status,w.public_ip,w.gateway,w.isp FROM wan_links w
        JOIN devices d ON d.id=w.device WHERE d.tenant=:t AND d.site=:s AND w.main=1
        AND d.offline_at IS NULL ORDER BY CASE WHEN w.status='down' THEN 1 ELSE 0 END,w.last_seen DESC""",
            t=tenant,
            s=site,
        )
        .mappings()
        .first()
    )


def config(c, tenant, site):
    """What the site's connector measures, in its settings from the hub. None: nothing."""
    chosen = settings(c, tenant, site)
    if not enabled() or not chosen["enabled"]:
        return None
    link = main_link(c, tenant, site)
    gateway = None
    if link and link["gateway"]:
        try:
            gateway = site_probe.target(link["gateway"])
        except ValueError:
            gateway = None
    return {
        "every": chosen["every"],
        "targets": chosen["targets"],
        "gateway": gateway,
        "address": True,
    }


# ------------------------------------------------------------------ storing blocks


def _whole(value, high, empty=False):
    if value is None and empty:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= high:
        raise ValueError()
    return value


def _block(value):
    """One checked block. ValueError or TypeError when it is not one."""
    at = _whole(value["at"], 2**40)
    if at % BLOCK:
        raise ValueError()
    seconds = _whole(value["seconds"], BLOCK)
    down = []
    for a, b in value["down"][:BLOCK]:
        if _whole(a, BLOCK) >= _whole(b, BLOCK) or (down and a < down[-1][1]):
            raise ValueError()
        down.append((a, b))
    targets = []
    for address, kind, way, *numbers in value["targets"][: site_probe.MAX_TARGETS + 1]:
        if kind not in ("internet", "gateway") or way not in ("", "icmp", "tcp"):
            raise ValueError()
        sent, lost, *times = numbers
        if len(times) != 4 or _whole(lost, BLOCK) > _whole(sent, BLOCK) or not sent:
            raise ValueError()
        times = [_whole(t, MAX_MS * 10, True) for t in times]
        targets.append([site_probe.target(address), kind, way, sent, lost, *times])
    if not seconds or not targets:
        raise ValueError()
    return {"at": at, "seconds": seconds, "down": down, "targets": targets}


def best(targets):
    """The internet target that answered best.

    Trouble on the line reaches every target. Trouble at one target is not the
    line's, so the site's figures follow the best one."""
    rows = [t for t in targets if t[1] == "internet"]
    return min(
        rows,
        key=lambda t: (t[4] / t[3], t[5] if t[5] is not None else 2**40),
        default=None,
    )


def accept_from_site(c, remote, message):
    """Blocks in a connector's exchange. Anything malformed is left out, never fatal."""
    if not isinstance(message, dict):
        return
    import isp

    t = now()
    blocks, clock = message.get("blocks"), message.get("clock")
    if isinstance(blocks, list) and isinstance(clock, int):
        # The site's clock may be off. Small differences are transit time.
        off = t - clock
        shift = round(off / BLOCK) * BLOCK if abs(off) > 5 else 0
        store(c, remote["tenant"], remote["site"], blocks, "connector", t, shift)
    isp.observe(c, remote["tenant"], remote["site"], message.get("address"), t)


def store(c, tenant, site, blocks, source, t, shift=0):
    stored = 0
    for value in blocks[: site_probe.SEND]:
        try:
            block = _block(value)
        except (KeyError, IndexError, TypeError, ValueError):
            continue
        at = block["at"] + shift
        if not t - LATE <= at <= t + 2 * BLOCK:
            continue
        stored += _keep(c, tenant, site, at, block, source)
    if stored:
        for table, column, keep in (
            ("site_pings", "at", KEEP_BLOCKS),
            ("site_ping_history", "bucket", history.seconds("internet")),
            ("site_outages", "ended", history.seconds("internet")),
        ):
            # Once in a while is enough: a block arrives every 10 seconds.
            if t % 600 < 15:
                run(
                    c,
                    f"DELETE FROM {table} WHERE tenant=:t AND site=:s AND {column}<:cut",
                    t=tenant,
                    s=site,
                    cut=t - keep,
                )
    return stored


def _keep(c, tenant, site, at, block, source):
    chosen = best(block["targets"])
    if chosen is None:
        return 0
    _, _, _, sent, lost, latency, low, high, jitter = chosen
    down = min(block["seconds"], sum(b - a for a, b in block["down"]))
    key = {"t": tenant, "s": site}
    # A block repeated after a lost acknowledgement, or measured by a second
    # connector of the site, counts once.
    if not run(
        c,
        """INSERT INTO site_pings(tenant,site,at,seconds,down,sent,lost,latency,low,high,jitter,source,targets)
        VALUES(:t,:s,:at,:seconds,:down,:sent,:lost,:latency,:low,:high,:jitter,:source,:targets)
        ON CONFLICT(tenant,site,at) DO NOTHING""",
        at=at,
        seconds=block["seconds"],
        down=down,
        sent=sent,
        lost=lost,
        latency=latency,
        low=low,
        high=high,
        jitter=jitter,
        source=source,
        targets=json.dumps(block["targets"], separators=(",", ":")),
        **key,
    ).rowcount:
        return 0
    run(
        c,
        """INSERT INTO site_ping_history(tenant,site,bucket,seconds,down,sent,lost,
        latency_sum,latency_count,high,jitter_sum,jitter_count)
        VALUES(:t,:s,:bucket,:seconds,:down,:sent,:lost,:latency,:heard,:high,:jitter,:steps)
        ON CONFLICT(tenant,site,bucket) DO UPDATE SET
        seconds=site_ping_history.seconds+excluded.seconds,down=site_ping_history.down+excluded.down,
        sent=site_ping_history.sent+excluded.sent,lost=site_ping_history.lost+excluded.lost,
        latency_sum=site_ping_history.latency_sum+excluded.latency_sum,
        latency_count=site_ping_history.latency_count+excluded.latency_count,
        high=CASE WHEN excluded.high>site_ping_history.high THEN excluded.high ELSE site_ping_history.high END,
        jitter_sum=site_ping_history.jitter_sum+excluded.jitter_sum,
        jitter_count=site_ping_history.jitter_count+excluded.jitter_count""",
        bucket=at - at % BUCKET,
        seconds=block["seconds"],
        down=down,
        sent=sent,
        lost=lost,
        latency=latency or 0,
        heard=int(latency is not None),
        high=high or 0,
        jitter=jitter or 0,
        steps=int(jitter is not None),
        **key,
    )
    gateway = next((t for t in block["targets"] if t[1] == "gateway"), None)
    for a, b in block["down"]:
        # Whether the provider's gateway still answered tells the line from the
        # provider's network. Only a block that was down throughout can say so.
        heard = ""
        if gateway and b - a == BLOCK:
            heard = "answered" if gateway[4] < gateway[3] else "silent"
        if not run(
            c,
            """UPDATE site_outages SET ended=:e,
            gateway=CASE WHEN :g='answered' OR gateway='' THEN :g ELSE gateway END
            WHERE tenant=:t AND site=:s AND ended=:b AND started<:b""",
            b=at + a,
            e=at + b,
            g=heard,
            **key,
        ).rowcount:
            run(
                c,
                """INSERT INTO site_outages(tenant,site,started,ended,gateway)
                VALUES(:t,:s,:b,:e,:g) ON CONFLICT(tenant,site,started) DO NOTHING""",
                b=at + a,
                e=at + b,
                g=heard,
                **key,
            )
    return 1


# ------------------------------------------------------------------ reading


def quality(latency, jitter, loss):
    """Expected voice quality from 1 (bad) to 4.5, after the ITU-T G.107 E-model.

    The common short form: jitter counts twice towards the delay, plus 10 ms for
    the codec, and each percent of loss costs 2.5 points."""
    if latency is None:
        return None
    delay = latency / 2 + (jitter or 0) * 2 + 10
    r = 93.2 - (delay / 40 if delay < 160 else (delay - 120) / 10) - 2.5 * (loss or 0)
    r = max(0, min(100, r))
    return round(max(1, 1 + 0.035 * r + 7e-6 * r * (r - 60) * (100 - r)), 1)


def _ms(total, count=1):
    return round(total / count / 10, 1) if count and total is not None else None


def _percent(part, whole):
    return round(100 * part / whole, 2) if whole else None


def _availability(down, seconds):
    if not seconds:
        return None
    share = 100 * (1 - down / seconds)
    # Never round an outage away.
    return 100.0 if not down else min(99.999, round(share, 3))


def _point(at, rows, step):
    heard = [r for r in rows if r["latency"] is not None]
    steps = [r["jitter"] for r in rows if r["jitter"] is not None]
    return {
        "at": at,
        "seconds": sum(r["seconds"] for r in rows),
        "down": sum(r["down"] for r in rows),
        "latency_ms": _ms(sum(r["latency"] for r in heard), len(heard)),
        "low_ms": _ms(min((r["low"] for r in heard), default=None)),
        "high_ms": _ms(max((r["high"] for r in heard), default=None)),
        "jitter_ms": _ms(sum(steps), len(steps)),
        "loss_pct": _percent(
            sum(r["lost"] for r in rows), sum(r["sent"] for r in rows)
        ),
    }


def _summary(rows, outages):
    """Figures of a period from site_pings rows."""
    if not rows:
        return None
    total = _point(0, rows, 0)
    typical = sorted(r["latency"] for r in rows if r["latency"] is not None)
    return _finish(total, outages) | {
        "p95_ms": _ms(typical[min(len(typical) - 1, len(typical) * 95 // 100)])
        if typical
        else None
    }


def _finish(total, outages):
    return {
        "availability": _availability(total["down"], total["seconds"]),
        "measured_seconds": total["seconds"],
        "down_seconds": total["down"],
        "outages": outages,
        "latency_ms": total["latency_ms"],
        "low_ms": total["low_ms"],
        "high_ms": total["high_ms"],
        "jitter_ms": total["jitter_ms"],
        "loss_pct": total["loss_pct"],
        "p95_ms": None,
        "quality": quality(total["latency_ms"], total["jitter_ms"], total["loss_pct"]),
    }


def _bucketed(rows):
    """site_ping_history rows as one total."""
    s = {k: int(sum(r[k] for r in rows)) for k in HISTORY_SUMS}
    return {
        "seconds": s["seconds"],
        "down": s["down"],
        "latency_ms": _ms(s["latency_sum"], s["latency_count"]),
        "low_ms": None,
        "high_ms": _ms(max((r["high"] for r in rows), default=None))
        if s["latency_count"]
        else None,
        "jitter_ms": _ms(s["jitter_sum"], s["jitter_count"]),
        "loss_pct": _percent(s["lost"], s["sent"]),
    }


HISTORY_SUMS = (
    "seconds",
    "down",
    "sent",
    "lost",
    "latency_sum",
    "latency_count",
    "jitter_sum",
    "jitter_count",
)


def _site_row(c, user, site):
    if user["scope"] and site != user["scope"]:
        raise HTTPException(403, "Site unavailable")
    row = (
        run(
            c,
            """SELECT s.name,s.location,s.latitude,s.longitude,
            CASE WHEN r.site IS NULL THEN 0 ELSE 1 END AS remote FROM sites s
            LEFT JOIN remote_sites r ON r.tenant=s.tenant AND r.site=s.name
            WHERE s.tenant=:t AND s.name=:s""",
            t=user["tenant"],
            s=site,
        )
        .mappings()
        .first()
    )
    if not row:
        raise HTTPException(404, "Site unavailable")
    return row


def report(user, site, minutes=60):
    """Everything Network › Internet shows for one site."""
    import isp

    end = now()
    span = minutes * 60
    fine = span <= 86400
    unit = BLOCK if fine else BUCKET
    step = max(unit, -(-span // POINTS // unit) * unit)
    hidden = bool(user.get("monitor_only"))
    with db.engine.connect() as c:
        place = _site_row(c, user, site)
        key = {"t": user["tenant"], "s": site}
        chosen = settings(c, user["tenant"], site)
        link = main_link(c, user["tenant"], site)
        outages = [
            dict(r)
            for r in run(
                c,
                """SELECT started,ended,gateway FROM site_outages WHERE tenant=:t AND site=:s
                AND ended>:start ORDER BY started DESC LIMIT 200""",
                start=end - span,
                **key,
            ).mappings()
        ]
        latest = (
            run(
                c,
                "SELECT * FROM site_pings WHERE tenant=:t AND site=:s ORDER BY at DESC LIMIT 1",
                **key,
            )
            .mappings()
            .first()
        )
        if fine:
            rows = (
                run(
                    c,
                    "SELECT * FROM site_pings WHERE tenant=:t AND site=:s AND at>=:start ORDER BY at",
                    start=end - span,
                    **key,
                )
                .mappings()
                .all()
            )
        else:
            rows = (
                run(
                    c,
                    # Added up by the database: a year is 105,000 rows of 5 minutes.
                    f"""SELECT bucket-bucket%{step} AS bucket,
                    {",".join(f"SUM({n}) AS {n}" for n in HISTORY_SUMS)},MAX(high) AS high
                    FROM site_ping_history WHERE tenant=:t AND site=:s
                    AND bucket>=:start GROUP BY 1 ORDER BY 1""",
                    start=end - span - (end - span) % BUCKET,
                    **key,
                )
                .mappings()
                .all()
            )
        provider = isp.of_site(c, user, site, hidden)
    grouped: dict = {}
    for r in rows:
        at = r["at" if fine else "bucket"]
        grouped.setdefault(at - at % step, []).append(r)
    points = [
        _point(at, some, step) if fine else {"at": at} | _bucketed(some)
        for at, some in sorted(grouped.items())
    ]
    summary = None
    if rows:
        summary = (
            _summary(rows, len(outages))
            if fine
            else _finish(_bucketed(rows), len(outages))
        )
    targets = []
    if fine:
        targets = _targets(rows, step, hidden)
    live = None
    if latest:
        live = {
            "at": latest["at"] + BLOCK,
            "source": latest["source"],
            "down": bool(
                outages
                and outages[0]["ended"] >= latest["at"] + BLOCK
                and latest["down"]
            ),
            "latency_ms": _ms(latest["latency"]),
            "jitter_ms": _ms(latest["jitter"]),
            "loss_pct": _percent(latest["lost"], latest["sent"]),
        }
    if place["remote"]:
        source = "connector"
    elif chosen["here"]:
        source = "server"
    else:
        source = "outside" if link and link["public_ip"] else "none"
    return {
        "site": site,
        "minutes": minutes,
        "stamp": end,
        "start": end - span,
        "step": step,
        "enabled": enabled() and chosen["enabled"],
        "source": source,
        "settings": chosen,
        "live": live,
        "summary": summary,
        "points": points,
        "targets": targets,
        "outages": [
            o | {"ongoing": bool(live and live["down"] and i == 0)}
            for i, o in enumerate(outages)
        ],
        "isp": provider,
    }


def _targets(rows, step, hidden):
    """Each target's figures and latency line over the period."""
    seen: dict = {}
    for r in rows:
        for address, kind, way, *numbers in json.loads(r["targets"]):
            item = seen.setdefault((address, kind), {"rows": [], "way": way})
            item["way"] = way or item["way"]
            item["rows"].append((r["at"], numbers))
    out = []
    for (address, kind), item in seen.items():
        lines: dict = {}
        for at, (sent, lost, latency, _low, _high, _jitter) in item["rows"]:
            spot = lines.setdefault(at - at % step, [0, 0, 0, 0])
            spot[0] += sent
            spot[1] += lost
            spot[2] += latency or 0
            spot[3] += latency is not None
        numbers = [n for _, n in item["rows"]]
        heard = [n[2] for n in numbers if n[2] is not None]
        jitter = [n[5] for n in numbers if n[5] is not None]
        out.append(
            {
                "address": None if hidden and kind != "internet" else address,
                "name": "Provider's gateway"
                if kind == "gateway"
                else NAMES.get(address, ""),
                "kind": kind,
                "method": item["way"],
                "latency_ms": _ms(sum(heard), len(heard)),
                "high_ms": _ms(
                    max((n[4] for n in numbers if n[4] is not None), default=None)
                ),
                "jitter_ms": _ms(sum(jitter), len(jitter)),
                "loss_pct": _percent(
                    sum(n[1] for n in numbers), sum(n[0] for n in numbers)
                ),
                "answers": bool(heard),
                "points": [
                    {
                        "at": at,
                        "latency_ms": _ms(total, count),
                        "loss_pct": _percent(lost, sent),
                    }
                    for at, (sent, lost, total, count) in sorted(lines.items())
                ],
            }
        )
    return sorted(out, key=lambda t: t["kind"] != "internet")


def standing(c, tenant, scope="", hours=24):
    """{site: figures over the last hours} for comparing sites."""
    found: dict = {}
    for r in run(
        c,
        """SELECT * FROM site_ping_history WHERE tenant=:t AND (:scope='' OR site=:scope)
        AND bucket>=:start""",
        t=tenant,
        scope=scope or "",
        start=now() - hours * 3600,
    ).mappings():
        found.setdefault(r["site"], []).append(r)
    out = {}
    for site, rows in found.items():
        total = _finish(_bucketed(rows), None)
        out[site] = {
            k: total[k]
            for k in (
                "availability",
                "latency_ms",
                "jitter_ms",
                "loss_pct",
                "down_seconds",
            )
        }
    return out


# ------------------------------------------------------------------ measured by the server


def server_sites(c):
    """{(tenant, site): settings for a Prober} of the sites without a connector."""
    wanted = {}
    if not enabled():
        return wanted
    links = {}
    for r in run(
        c,
        """SELECT d.tenant,d.site,w.public_ip FROM wan_links w JOIN devices d ON d.id=w.device
        WHERE w.main=1 AND w.public_ip IS NOT NULL ORDER BY w.last_seen""",
    ):
        links[(r.tenant, r.site)] = r.public_ip
    for r in run(
        c,
        """SELECT s.tenant,s.name AS site FROM sites s WHERE NOT EXISTS(
        SELECT 1 FROM remote_sites r WHERE r.tenant=s.tenant AND r.site=s.name)
        ORDER BY s.tenant,s.name""",
    ).all():
        chosen = settings(c, r.tenant, r.site)
        if not chosen["enabled"] or len(wanted) >= SERVER_LIMIT:
            continue
        address = links.get((r.tenant, r.site))
        targets = (
            chosen["targets"] if chosen["here"] else [address] if address else None
        )
        if not targets:
            continue
        try:
            wanted[(r.tenant, r.site)] = site_probe.settings(
                {
                    "every": chosen["every"],
                    "targets": targets,
                    "gateway": None,
                    "address": chosen["here"],
                }
            )
        except ValueError:
            continue  # an address nothing can be sent to
    return wanted


class Server:
    """The probers this server runs itself, kept in step with sites and settings."""

    def __init__(self, prober=site_probe.Prober):
        self.prober = prober
        self.running: dict = {}

    def sync(self):
        with db.engine.connect() as c:
            wanted = server_sites(c)
        for key in [k for k in self.running if k not in wanted]:
            self.running.pop(key).close()
        for key, chosen in wanted.items():
            self.running.setdefault(key, self.prober()).configure(chosen)

    def collect(self):
        import isp

        for (tenant, site), prober in list(self.running.items()):
            message = prober.message()
            if not message:
                continue
            here = len(prober.config["targets"]) > 1 or prober.config["address"]
            with db.engine.begin() as c:
                # The site may have been removed since the last sync.
                if run(
                    c,
                    "SELECT 1 FROM sites WHERE tenant=:t AND name=:s",
                    t=tenant,
                    s=site,
                ).first():
                    store(
                        c,
                        tenant,
                        site,
                        message["blocks"],
                        "server" if here else "outside",
                        now(),
                    )
                    isp.observe(c, tenant, site, message["address"], now())
            prober.delivered(message)

    def close(self):
        for prober in self.running.values():
            prober.close()
        self.running = {}


async def worker():
    import dbfailover

    server, turn = Server(), 0
    try:
        while True:
            try:
                if dbfailover.mode() != "staging":
                    if turn % 6 == 0:
                        await asyncio.to_thread(server.sync)
                    await asyncio.to_thread(server.collect)
            except Exception:
                LOG.warning("Internet measurements were not stored", exc_info=True)
            turn += 1
            await asyncio.sleep(5)
    finally:
        server.close()
