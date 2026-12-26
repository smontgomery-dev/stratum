"""Cable and optic health: ports that take damaged frames, run slower than they did, or
whose fiber light gets weaker, before the link fails.

Devices report totals and light levels beside a poll about every 15 minutes
(drivers.LinkMonitor and drivers.SnmpSwitch.links). The speed of a port comes with every
poll of every vendor. ``record`` adds each reading to an hour and a day, judges the ports
and opens or closes three kinds of issues, so problems also show in Monitoring.

What counts as a problem, with the reasons, is in docs/cable-health.md:

- **errors**: at least ERRORS damaged frames in 24 hours, spread over BAD_HOURS hours.
  Unplugging a cable damages a few frames once; a bad cable keeps doing it.
- **slow**: half duplex, a link between network devices at 100 Mb/s or less, or a port
  that ran faster before. A computer that sleeps slows its port down, so a desk port
  must stay slow for three days.
- **optic**: light under the limits the transceiver itself states, light that fell by
  DROP dB from its own normal level, or a trend that reaches the limit within AHEAD days.

Nothing here contacts or changes a device.
"""

from __future__ import annotations

import json
import logging
import re
import statistics

from fastapi import HTTPException
from pydantic import BaseModel, Field

import db
import issues
from db import now, run

LOG = logging.getLogger(__name__)
HOUR, DAY = 3600, 86400
EVERY = 870  # drivers.LINK_EVERY, less the drift between polls
ERRORS, MANY = 100, 10_000  # damaged frames in 24 hours: a warning, critical
BAD_HOURS, BAD_HOUR = 3, 10  # hours with at least this many damaged frames
HOLD_LINK, HOLD_DESK = HOUR, 3 * DAY  # how long a port must stay slow
REMEMBER = 30 * DAY  # how long a faster speed is remembered
DROP = 2.0  # dB under the port's own normal level
AHEAD = 90  # days
DARK = -30.0  # dBm. Under this a lane has no light at all: an unused lane.
LONG = 60 * DAY  # how far back light levels are compared
AGGREGATE = re.compile(r"(?i)^(po|port-channel|bond|lag|ae|trk)-?\d")
# Not cables: routed VLANs, tunnels, loopbacks and management ports.
VIRTUAL = re.compile(r"(?i)^(vl|lo|tu|nve|mgmt|management|ap\d|app|bl|null|irb|me\d)")

KINDS = {"errors": "cable_errors", "slow": "link_slow", "optic": "optic_weak"}


def _whole(value):
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def rate(bps):
    """1000000000 as "1 Gb/s"."""
    for scale, unit in ((1e9, "Gb/s"), (1e6, "Mb/s")):
        if bps >= scale:
            return f"{bps / scale:g} {unit}"
    return f"{bps / 1e3:g} kb/s"


def count(n):
    return f"{n:,}"


# ------------------------------------------------------------------ one reading


def readings(result, links):
    """{port: what this poll says}, for ports that can have a cable."""
    from recommendations import speed_bps

    said = {x["port"]: x for x in links or [] if isinstance(x, dict) and x.get("port")}
    peers = {}
    for n in result.get("neighbors") or []:
        if isinstance(n, dict) and n.get("remote_name"):
            peers.setdefault(n.get("port"), str(n["remote_name"])[:80])
    found = {}
    for p in result.get("ports") or []:
        name = p.get("port") if isinstance(p, dict) else None
        if not isinstance(name, str) or VIRTUAL.match(name):
            continue
        up = issues.port_state(p.get("state")) == "up"
        try:
            speed = round(speed_bps(p.get("speed")) or 0) if up else 0
        except (TypeError, ValueError):
            speed = 0
        found[name[:80]] = {
            "up": up,
            "speed": speed,
            "infra": issues.infrastructure(name, result.get("neighbors")),
            "about": str(p.get("description") or "")[:80] or None,
            "peer": peers.get(name),
            "link": said.get(name),
        }
    return found


def update(held, seen, t):
    """The new state of one port and its damaged frames since the last reading."""
    port = {k: v for k, v in (held or {}).items() if k != "found"}
    port.update({k: seen[k] for k in ("up", "infra", "about", "peer")})
    link = seen["link"]
    damaged = 0
    if link:
        # Damaged frames when the device counts them apart, else all input errors.
        total, unit = _whole(link.get("crc")), "crc"
        if total is None:
            total, unit = _whole(link.get("errors")), "input"
        if total is not None:
            last = port.get("total")
            if last is not None and port.get("unit") == unit:
                # A lower total was cleared, or the device restarted.
                damaged = total - last if total >= last else total
            port.update(total=total, unit=unit)
        port["duplex"] = link.get("duplex")
        port["optic"] = link.get("optic")
        port["low"] = (port.get("low", 0) + 1) if weak(port) else 0
    speed = seen["speed"]
    if speed:
        if speed != port.get("speed"):
            port.update(speed=speed, since=t)
        if speed >= port.get("best", 0) or t - port.get("best_at", 0) > REMEMBER:
            port.update(best=speed, best_at=t)
    return port, damaged


def lit(optic):
    """Lanes that carry light."""
    return [
        x
        for x in (optic or {}).get("lanes") or []
        if x.get("rx") is not None and x["rx"] > DARK
    ]


def weak(port):
    """Whether the light of a port that is up is under a limit of its transceiver."""
    optic = port.get("optic") or {}
    limit = optic.get("rx_low_warn")
    if limit is None:
        limit = optic.get("rx_low_alarm")
    return bool(
        port.get("up")
        and limit is not None
        and any(x["rx"] < limit for x in lit(optic))
    )


# ------------------------------------------------------------------ history


def _merge(into, name, damaged, optic):
    """One reading of a port added to an hour or day: e damaged frames, l light per
    lane as [readings, sum received, sum sent], t the highest temperature."""
    lanes = [x for x in lit(optic) if x.get("rx") is not None]
    if not damaged and not lanes:
        return
    row = into.setdefault(name, {})
    if damaged:
        row["e"] = row.get("e", 0) + damaged
    for x in lanes:
        held = row.setdefault("l", {}).setdefault(str(x["lane"]), [0, 0, 0])
        held[0] += 1
        held[1] = round(held[1] + x["rx"], 2)
        held[2] = round(held[2] + (x.get("tx") or 0), 2)
    if lanes and optic.get("temp") is not None:
        row["t"] = max(row.get("t", optic["temp"]), optic["temp"])


def _add(c, device, step, t, seen):
    bucket = t - t % step
    held = run(
        c,
        "SELECT readings,ports FROM link_history WHERE device=:d AND step=:s AND bucket=:b",
        d=device,
        s=step,
        b=bucket,
    ).first()
    ports = json.loads(held.ports) if held else {}
    for name, (damaged, optic) in seen.items():
        _merge(ports, name, damaged, optic)
    run(
        c,
        """INSERT INTO link_history(device,step,bucket,readings,ports)
        VALUES(:d,:s,:b,:n,:p) ON CONFLICT(device,step,bucket) DO UPDATE SET
        readings=excluded.readings,ports=excluded.ports""",
        d=device,
        s=step,
        b=bucket,
        n=(held.readings if held else 0) + 1,
        p=json.dumps(ports, separators=(",", ":")),
    )


def _rows(c, device, step, start):
    return [
        (r.bucket, json.loads(r.ports))
        for r in run(
            c,
            """SELECT bucket,ports FROM link_history
            WHERE device=:d AND step=:s AND bucket>=:a ORDER BY bucket""",
            d=device,
            s=step,
            a=start,
        )
    ]


# ------------------------------------------------------------------ the rules


def judge(name, port, hours, days, reset, t):
    """The problems of one port: [{kind, severity, text, action}]. ``hours`` and
    ``days`` are (bucket, {port: row}) of its device. Nothing before ``reset`` counts."""
    if not port.get("up"):
        return []
    found = [
        errors(name, port, hours, days, reset, t),
        slow(name, port, reset, t),
        optic(name, port, days, reset, t),
    ]
    return [x for x in found if x]


def errors(name, port, hours, days, reset, t):
    if AGGREGATE.match(name):
        return None  # Its member ports are judged.
    each = [
        rows[name]["e"]
        for bucket, rows in hours
        if bucket > t - DAY and bucket >= reset and rows.get(name, {}).get("e")
    ]
    total = sum(each)
    if total < ERRORS or sum(n >= BAD_HOUR for n in each) < BAD_HOURS:
        return None
    # The seven whole days before the last 24 hours.
    first = t - t % DAY - 7 * DAY
    before = [
        rows.get(name, {}).get("e", 0)
        for bucket, rows in days
        if first <= bucket < t - t % DAY and bucket >= reset
    ]
    usual = round(sum(before) / len(before)) if len(before) >= 3 else None
    counted = "damaged frames" if port.get("unit") == "crc" else "input errors"
    text = f"{count(total)} {counted} in 24 hours"
    rising = usual is not None and total > 2 * max(usual, ERRORS / 2)
    if rising:
        text += f", up from about {count(usual)} a day"
    fiber = bool(port.get("optic"))
    return {
        "kind": "errors",
        "severity": "critical" if total >= MANY else "warning",
        "text": text,
        "rising": rising,
        "action": "Clean the fiber connectors, then try another fiber or transceiver."
        if fiber
        else "Replace the patch cable first, then try another port. Check that both ends use the same speed and duplex.",
    }


def slow(name, port, reset, t):
    speed, best = port.get("speed"), port.get("best")
    if not speed or AGGREGATE.match(name):
        return None
    if port.get("duplex") == "half":
        return {
            "kind": "slow",
            "severity": "warning",
            "text": f"Half duplex at {rate(speed)}",
            "action": "Set both ends to automatic speed and duplex. If they are, replace the cable.",
        }
    since = port.get("since", t)
    hold = HOLD_LINK if port.get("infra") else HOLD_DESK
    dropped = best and best > speed and port.get("best_at", 0) >= reset
    if dropped and since >= reset and t - since >= hold:
        return {
            "kind": "slow",
            "severity": "warning",
            "text": f"Runs at {rate(speed)}, it was {rate(best)} before",
            "since": since,
            "action": "Replace the cable: one broken pair makes a gigabit link fall back to 100 Mb/s. If another device was connected on purpose, choose Mark as fixed.",
        }
    if port.get("infra") and speed <= 10**8 and not reset and t - since >= hold:
        return {
            "kind": "slow",
            "severity": "warning",
            "text": f"Link to {port.get('peer') or 'a network device'} runs at only {rate(speed)}",
            "action": "Check the speed setting on both ends and the cable. Gigabit needs all four pairs.",
        }
    return None


def light(name, days, reset):
    """{lane: [(day, average received)]} from the daily rows."""
    lanes: dict = {}
    for bucket, rows in days:
        if bucket < reset:
            continue
        for lane, (n, rx, _tx) in (rows.get(name, {}).get("l") or {}).items():
            if n:
                lanes.setdefault(lane, []).append((bucket, rx / n))
    return lanes


def falling(points):
    """dB per day of a steady fall, from the middle slope of all pairs of days."""
    slopes = [
        (b[1] - a[1]) / ((b[0] - a[0]) / DAY)
        for i, a in enumerate(points)
        for b in points[i + 1 :]
    ]
    return statistics.median(slopes) if slopes else 0


def optic(name, port, days, reset, t):
    module = port.get("optic")
    lanes = lit(module)
    if not lanes:
        return None
    many = len(module["lanes"]) > 1

    def named(n):
        return f" on lane {n}" if many else ""

    advice = "Clean the connectors and check the fiber for sharp bends. If the light stays low, replace the transceiver at the other end."
    low = min(lanes, key=lambda x: x["rx"])
    alarm, warn = module.get("rx_low_alarm"), module.get("rx_low_warn")
    # Two readings in a row: one odd reading is not a problem.
    if port.get("low", 0) >= 2:
        below = alarm is not None and low["rx"] < alarm
        limit = alarm if below or warn is None else warn
        return {
            "kind": "optic",
            "severity": "critical" if below else "warning",
            "text": f"Receives {low['rx']:g} dBm{named(low['lane'])}, under the {'lowest level' if below else 'warning level'} of {limit:g} dBm",
            "action": advice,
        }
    high = module.get("rx_high_alarm")
    strong = max(lanes, key=lambda x: x["rx"])
    if high is not None and strong["rx"] > high:
        return {
            "kind": "optic",
            "severity": "warning",
            "text": f"Receives {strong['rx']:g} dBm{named(strong['lane'])}, over the highest level of {high:g} dBm",
            "action": "Too much light can damage the receiver. Use a transceiver for the shorter distance, or add an attenuator.",
        }
    sent = [x for x in lanes if x.get("tx") is not None]
    least = module.get("tx_low_alarm")
    if sent and least is not None and min(x["tx"] for x in sent) < least:
        dim = min(sent, key=lambda x: x["tx"])
        return {
            "kind": "optic",
            "severity": "warning",
            "text": f"Sends {dim['tx']:g} dBm{named(dim['lane'])}, under its lowest level of {least:g} dBm",
            "action": "The laser of this transceiver is wearing out. Replace it.",
        }
    heat, most = module.get("temp"), module.get("temp_high")
    if heat is not None and most is not None and heat > most:
        return {
            "kind": "optic",
            "severity": "warning",
            "text": f"Transceiver is at {heat:g} °C, over its limit of {most:g} °C",
            "action": "Check the fans and the airflow of the switch. If they are fine, replace the transceiver.",
        }
    worst = None
    for lane, points in light(name, days, reset).items():
        normal = [v for at, v in points if at < t - 7 * DAY]
        recent = [v for at, v in points if at >= t - 3 * DAY]
        if len(normal) < 5 or not recent:
            continue
        level = statistics.median(recent)
        drop = statistics.median(normal) - level
        ahead = None
        limit = warn if warn is not None else alarm
        slope = falling([p for p in points if p[0] >= t - 30 * DAY])
        if limit is not None and slope < 0 and drop >= DROP / 2 and level > limit:
            ahead = round((level - limit) / -slope)
        if drop < DROP and (ahead is None or ahead > AHEAD):
            continue
        if worst is None or drop > worst[0]:
            worst = (drop, level, lane, ahead)
    if not worst:
        return None
    drop, level, lane, ahead = worst
    text = f"Received light fell by {drop:.1f} dB{named(lane)} to {level:.1f} dBm"
    if ahead is not None and ahead <= 2 * AHEAD:
        text += f". At this pace it reaches the warning level in about {max(1, ahead)} day{'' if ahead <= 1 else 's'}"
    return {
        "kind": "optic",
        "severity": "warning",
        "text": text,
        "days": ahead,
        "action": advice,
    }


# ------------------------------------------------------------------ from the poller


def poll(c, device, stamp, payload, status, links=None):
    """From poll.store_sample. Cable health must never cost the poll result."""
    if status not in ("online", "partial"):
        return
    try:
        with c.begin_nested():
            record(c, device, payload, links, stamp)
    except Exception:
        LOG.warning("Cable and optic readings skipped", exc_info=True)


def record(c, device, payload, links, t):
    held = run(
        c, "SELECT stamp,ports FROM link_state WHERE device=:d", d=device
    ).first()
    # Most polls bring no readings. The speeds they show are looked at as often.
    if links is None and held and 0 <= t - held.stamp < EVERY:
        return
    result = json.loads(payload) if isinstance(payload, str) else payload
    seen = readings(result, links)
    if not seen:
        return
    before = json.loads(held.ports) if held else {}
    ports, new = {}, {}
    for name, x in seen.items():
        ports[name], damaged = update(before.get(name), x, t)
        if x["link"]:
            new[name] = (damaged, x["link"].get("optic") if x["up"] else None)
    if new:
        _add(c, device, HOUR, t, new)
        _add(c, device, DAY, t, new)
    resets = {
        r.port: r.stamp
        for r in run(c, "SELECT port,stamp FROM link_resets WHERE device=:d", d=device)
    }
    measured = any("total" in p or p.get("optic") for p in ports.values())
    hours = _rows(c, device, HOUR, t - DAY - HOUR) if measured else []
    days = _rows(c, device, DAY, t - LONG) if measured else []
    wanted = {}
    for name, port in ports.items():
        port["found"] = judge(name, port, hours, days, resets.get(name, 0), t)
        for x in port["found"]:
            wanted[KINDS[x["kind"]], issues.clean(name)] = x
    run(
        c,
        """INSERT INTO link_state(device,stamp,ports) VALUES(:d,:t,:p)
        ON CONFLICT(device) DO UPDATE SET stamp=excluded.stamp,ports=excluded.ports""",
        d=device,
        t=t,
        p=json.dumps(ports, separators=(",", ":")),
    )
    for r in _open(c, device):
        if (r.kind, r.subject) not in wanted:
            issues.close_issue(c, device, r.kind, r.subject, t)
    for (kind, subject), x in wanted.items():
        issues.open_issue(
            c,
            device,
            kind,
            subject,
            t,
            "poll",
            detail=x["text"].replace(",", ""),
            severity=x["severity"],
        )


def _open(c, device):
    return run(
        c,
        """SELECT kind,subject FROM issues WHERE device=:d AND closed IS NULL
        AND kind IN ('cable_errors','link_slow','optic_weak')""",
        d=device,
    ).all()


# ------------------------------------------------------------------ the console


def _public(name, port):
    module = port.get("optic") if port.get("up") else None
    return {
        "port": name,
        "description": port.get("about"),
        "peer": port.get("peer"),
        "up": bool(port.get("up")),
        "speed": rate(port["speed"]) if port.get("speed") else None,
        "duplex": port.get("duplex"),
        "optic": module,
        "problems": port.get("found") or [],
    }


def overview(user, site="", limit=2000):
    """Every port with a problem, every transceiver with light levels, and what the
    devices of this view report at all."""
    from tenancy import scope

    problems, optics = [], []
    cover = {"devices": 0, "errors": 0, "light": 0, "waiting": 0}
    with db.engine.connect() as c:
        rows = run(
            c,
            """SELECT d.id,d.name,d.site,d.platform,s.stamp,s.ports FROM devices d
            JOIN link_state s ON s.device=d.id WHERE d.tenant=:tenant
            AND (:scope='' OR d.site=:scope) AND (:site='' OR d.site=:site)
            AND d.offline_at IS NULL ORDER BY d.name""",
            site=site,
            **scope(user),
        ).all()
    t = now()
    for r in rows:
        ports = json.loads(r.ports)
        cover["devices"] += 1
        cover["errors"] += any("total" in p for p in ports.values())
        cover["light"] += any(p.get("optic") for p in ports.values())
        if t - r.stamp > DAY:
            cover["waiting"] += 1
        for name, port in ports.items():
            if not port.get("found") and not port.get("optic"):
                continue
            row = {
                "device": r.id,
                "device_name": r.name,
                "site": r.site,
                "stamp": r.stamp,
                **_public(name, port),
            }
            if row["problems"]:
                problems.append(row)
            if row["optic"]:
                optics.append(row)
    problems.sort(
        key=lambda x: (
            all(p["severity"] != "critical" for p in x["problems"]),
            x["device_name"],
        )
    )
    # The least margin first; modules without limits last.
    optics.sort(key=lambda x: (margin(x["optic"]) is None, margin(x["optic"]) or 0))
    return {
        "problems": problems[:limit],
        "optics": [{**x, "margin": margin(x["optic"])} for x in optics[:limit]],
        "optic_count": len(optics),
        "counts": {
            k: sum(any(p["kind"] == k for p in x["problems"]) for x in problems)
            for k in KINDS
        },
        "coverage": cover,
    }


def margin(module):
    """dB between the weakest lane with light and the warning level."""
    lanes = lit(module)
    limit = module.get("rx_low_warn")
    if limit is None:
        limit = module.get("rx_low_alarm")
    if not lanes or limit is None:
        return None
    return round(min(x["rx"] for x in lanes) - limit, 1)


def _device(c, user, uid):
    from tenancy import scope

    row = run(
        c,
        """SELECT id,name,site FROM devices
        WHERE id=:i AND tenant=:tenant AND (:scope='' OR site=:scope)""",
        i=uid,
        **scope(user),
    ).first()
    if not row:
        raise HTTPException(404, "Device unavailable")
    return row


def port_history(user, uid, name):
    """Damaged frames and light of one port: per day for 90 days, per hour for two."""
    t = now()
    with db.engine.connect() as c:
        d = _device(c, user, uid)
        held = run(
            c, "SELECT stamp,ports FROM link_state WHERE device=:d", d=uid
        ).first()
        port = json.loads(held.ports).get(name) if held else None
        if port is None:
            raise HTTPException(404, "No readings of this port yet")
        reset = run(
            c,
            "SELECT stamp,actor FROM link_resets WHERE device=:d AND port=:p",
            d=uid,
            p=name,
        ).first()
        series = {
            key: [point(at, rows.get(name, {})) for at, rows in _rows(c, uid, step, a)]
            for key, step, a in (
                ("days", DAY, t - t % DAY - 89 * DAY),
                ("hours", HOUR, t - 2 * DAY),
            )
        }
    return {
        "device": uid,
        "device_name": d.name,
        "site": d.site,
        "stamp": held.stamp,
        "counts_errors": "total" in port,
        **_public(name, port),
        **series,
        "reset": {"stamp": reset.stamp, "actor": reset.actor} if reset else None,
    }


def point(at, row):
    """The weakest lane stands for the port."""
    lanes = [(rx / n, tx / n) for n, rx, tx in (row.get("l") or {}).values() if n]
    rx, tx = min(lanes) if lanes else (None, None)
    return {
        "at": at,
        "errors": row.get("e", 0),
        "rx": None if rx is None else round(rx, 2),
        "tx": None if tx is None else round(tx, 2),
        "temp": row.get("t"),
    }


class Fixed(BaseModel):
    port: str = Field(min_length=1, max_length=80)


def fixed(user, uid, data: Fixed):
    """A cable or optic was replaced, or the port is fine as it is: judge it again
    from now on, and take its present speed and light as normal."""
    from tenancy import audit, require_admin

    require_admin(user)
    t = now()
    with db.engine.begin() as c:
        d = _device(c, user, uid)
        # Locks the row on PostgreSQL, so a poll cannot write the old state back.
        run(c, "UPDATE link_state SET stamp=stamp WHERE device=:d", d=uid)
        held = run(c, "SELECT ports FROM link_state WHERE device=:d", d=uid).scalar()
        ports = json.loads(held) if held else {}
        port = ports.get(data.port)
        if port is None:
            raise HTTPException(404, "No readings of this port yet")
        run(
            c,
            """INSERT INTO link_resets(device,port,stamp,actor) VALUES(:d,:p,:t,:a)
            ON CONFLICT(device,port) DO UPDATE SET stamp=excluded.stamp,actor=excluded.actor""",
            d=uid,
            p=data.port,
            t=t,
            a=user["name"],
        )
        port.update(found=[], low=0)
        if port.get("speed"):
            port.update(best=port["speed"], best_at=t, since=t)
        run(
            c,
            "UPDATE link_state SET ports=:p WHERE device=:d",
            p=json.dumps(ports, separators=(",", ":")),
            d=uid,
        )
        for kind in KINDS.values():
            issues.close_issue(c, uid, kind, data.port, t)
        audit(c, user, "mark cable as fixed", f"{d.name} {data.port}", d.site)
    return {"port": data.port, "stamp": t}
