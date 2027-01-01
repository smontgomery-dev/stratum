"""Troubleshooting › Call quality: which voice and video calls were bad, and what caused it.

A site connector reads a copy of the firewall's traffic (a port mirror) and measures the
calls in it from the numbers and times that every voice packet carries
(packet_probe.CallMeter). This module turns that on per site, puts the streams of a call
together, judges each minute, and finds the cause.

Where the copy is taken tells the two halves of the way apart. A packet from the client
that is missing at the firewall was lost inside the site: on the Wi-Fi, a cable, a switch,
or never sent. A packet to the client that is missing there was lost before it reached the
site. What else Stratum knows about that time then names the part: the client's access
point (wifi_health.py), its switch port (link_health.py), the pings of the internet
connection (wan_quality.py), how full the line was (wan.py), and other calls.

What happens between the firewall and the client in the other direction is not visible in
the packets. A client whose Wi-Fi was poor during a call is therefore marked, too.

A call is two addresses, times and counters. Nobody can listen to it here: the connector
reads headers only. Who called when is still personal, so all of it is for administrators
and off until one turns it on.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import secrets

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

import db
import decrypted
import flow_analysis
import history
import intake
import packet_probe
from db import now, run

LOG = logging.getLogger("stratum.calls")
MINUTE, HOUR, DAY = 60, 3600, 86400
OLDEST = 6 * HOUR  # a report held back by an outage may be this old
APART = 120  # seconds without packets after which a new call begins
ENOUGH = 100  # packets of one minute and direction from which it is judged
SHORTEST = 500  # packets of a call that is worth showing, about 5 seconds
KEPT = 50_000  # calls per site
SHOWN = 300
SPANS = (24, 168, 720)
RECENT = 900  # what was read of a client or a line this long ago still counts
SAME = 1800  # seconds that an alert looks back
SEVERAL = 3  # clients with a poor call within that time raise it

# (fair, poor) from which a minute is fair or poor. docs/call-quality.md says where the
# numbers come from. Loss in percent, jitter in ms, the longest cut in ms, and cuts.
LIMITS = {
    "audio": {"loss": (1, 5), "jitter": (20, 30), "gap": (400, 1000), "cuts": (2, 6)},
    "video": {"loss": (2, 8), "jitter": (50, 100), "gap": (1000, 3000), "cuts": (6, 20)},
}  # fmt: skip
GOOD, FAIR, POOR = 0, 1, 2

SERVICES = {
    "teams": "Microsoft Teams",
    "zoom": "Zoom",
    "meet": "Google Meet",
    "webex": "Webex",
}
# Published media networks. docs/call-quality.md names the pages.
NETWORKS = [
    (ipaddress.ip_network(n), name)
    for name, listed in {
        "teams": "52.112.0.0/14 52.122.0.0/15 2603:1063::/38",
        "meet": "74.125.250.0/24 74.125.247.128/32 142.250.82.0/24 2001:4860:4864:5::/64 2001:4860:4864:6::/64 2001:4860:4864:4:8000::/128",
        "webex": "23.89.0.0/16 62.109.192.0/18 64.68.96.0/19 66.114.160.0/20 66.163.32.0/19 69.26.160.0/19 114.29.192.0/19 144.196.0.0/16 150.253.128.0/17 163.129.0.0/16 170.72.0.0/16 170.133.128.0/18 173.39.224.0/19 173.243.0.0/20 207.182.160.0/19 209.197.192.0/19 210.4.192.0/20 216.151.128.0/19",
    }.items()
    for n in listed.split()
]

# cause: (whose part it is, title). The page groups by the first.
PARTS = {
    "wifi": "Wi-Fi",
    "switch": "Switch or cable",
    "device": "The client itself",
    "inside": "Inside the site",
    "internet": "Internet connection",
    "beyond": "Beyond your line",
}
CAUSES = {
    "wifi": ("wifi", "Poor Wi-Fi"),
    "wifi_likely": ("wifi", "Probably the Wi-Fi"),
    "wifi_only": ("wifi", "Poor Wi-Fi during the call"),
    "cable": ("switch", "The client's cable or port"),
    "shared": ("switch", "Something several clients share"),
    "device": ("device", "Probably the client itself"),
    "inside": ("inside", "Somewhere between the client and the firewall"),
    "other_end": ("inside", "The other end, inside your network"),
    "line": ("internet", "The internet connection"),
    "full": ("internet", "The internet line was full"),
    "line_likely": ("internet", "Probably the internet connection"),
    "beyond": ("beyond", "The service, or the other person's network"),
}
FIX = {
    "wifi": "See in Wi-Fi health what makes this client's Wi-Fi poor.",
    "wifi_likely": "Compare with a call over a cable from the same place. If that one is good, it is the Wi-Fi.",
    "wifi_only": "See in Wi-Fi health what makes this client's Wi-Fi poor.",
    "cable": "Replace the cable first, then try another port.",
    "shared": "Look at what these clients have in common: the switch, its uplink, or the port to the firewall.",
    "device": "Check the computer or phone: its load, its network driver, its docking station or headset, and any VPN on it.",
    "inside": "Stratum does not know where this client is connected. Add the switch or access point it uses.",
    "other_end": "Look at the phone system or the other phone, and the switch it is on.",
    "line": "Show the provider the figures under Network › Internet for this time.",
    "full": "Give calls priority on the firewall (QoS), or find who fills the line under Flow analysis.",
    "line_likely": "Compare with Network › Internet for this time, and ask the provider when it repeats.",
    "beyond": "Nothing to fix at this site. If it repeats with one service only, check its status page.",
}
VERDICTS = ("poor", "fair", "good", "unknown")


# ------------------------------------------------------------------ settings


class Setup(BaseModel):
    model_config = ConfigDict(extra="forbid")
    site: str = Field(min_length=1, max_length=80)
    enabled: bool


class Clear(BaseModel):
    model_config = ConfigDict(extra="forbid")
    site: str = Field(min_length=1, max_length=80)


def wanted(c, tenant, site):
    """Whether calls are measured at this site (decrypted.attach and .config ask)."""
    return bool(
        run(
            c,
            "SELECT 1 FROM call_sites WHERE tenant=:t AND site=:s AND enabled=1",
            t=tenant,
            s=site,
        ).first()
    )


def save(user, data: Setup):
    import intrusion
    from tenancy import audit

    with db.engine.begin() as c:
        where = decrypted._site(c, user, data.site)
        if data.enabled:
            intake.require(c, user, data.site)
        run(
            c,
            """INSERT INTO call_sites(tenant,site,enabled,changed,actor)
            VALUES(:t,:s,:e,:n,:a) ON CONFLICT(tenant,site) DO UPDATE SET
            enabled=excluded.enabled,changed=excluded.changed,actor=excluded.actor""",
            e=int(data.enabled),
            n=now(),
            a=user["name"],
            **where,
        )
        # Starts a reader on a connector of the site, or lets it go.
        intrusion.attach(c, where)
        word = "on" if data.enabled else "off"
        audit(c, user, f"turn {word} call quality", data.site, data.site)
    return {"ok": True}


def clear(user, data: Clear):
    """Delete the calls of a site. The setting stays."""
    from tenancy import audit

    with db.engine.begin() as c:
        where = decrypted._site(c, user, data.site)
        run(c, "DELETE FROM calls WHERE tenant=:t AND site=:s", **where)
        audit(c, user, "delete call quality history", data.site, data.site)
    return {"ok": True}


# ------------------------------------------------------------------ from the site


def reported(raw):
    """What the meter says about itself, or None."""
    if not isinstance(raw, dict) or raw.get("code") not in ("reading", "old"):
        return None
    number = lambda v: v if type(v) is int and 0 <= v < 2**53 else 0
    return {"code": raw["code"], "streams": number(raw.get("streams")), "heard": number(raw.get("heard"))}  # fmt: skip


def _row(raw):
    """A checked row of CallMeter.harvest as a dict, or None. It is untrusted."""
    if not isinstance(raw, list) or len(raw) != 15:
        return None
    at, source, port, target, to, media, app, *numbers = raw
    first, last, got, lost, jitter, cuts, gap, missed = numbers
    whole = [at, port, to, first, last, got, lost, cuts, gap, missed]
    if any(type(n) is not int or n < 0 for n in whole) or at % MINUTE:
        return None
    if not (jitter is None or type(jitter) is int and jitter >= 0):
        return None
    if not first <= last <= MINUTE or max(port, to) > 65535 or media not in LIMITS:
        return None
    if app not in ("", "zoom") or not source or not target:
        return None
    if not decrypted._address(source) or not decrypted._address(target):
        return None
    limit = 10**7
    return {
        "at": at, "source": source, "port": port, "target": target, "to": to,
        "media": media, "app": app, "first": first, "last": last,
        "packets": min(got, limit), "lost": min(lost, limit),
        "jitter": None if jitter is None else min(jitter, limit),
        "cuts": min(cuts, limit), "gap": min(gap, limit), "missed": int(missed > 0),
    }  # fmt: skip


def service(address, app=""):
    if app == "zoom":
        return "zoom"
    ip = ipaddress.ip_address(address)
    return next(
        (name for n, name in NETWORKS if n.version == ip.version and ip in n), ""
    )


class Sides:
    """Which end of a stream is this site's client."""

    def __init__(self, c, where):
        listed = run(
            c, "SELECT networks FROM sites WHERE tenant=:t AND name=:s", **where
        ).scalar()
        self.own = [ipaddress.ip_network(n.strip(), strict=False) for n in (listed or "").split(",") if n.strip()]  # fmt: skip
        # A copy taken outside the firewall shows every client as the public address.
        self.public = set(
            run(c, "SELECT address FROM site_isp WHERE tenant=:t AND site=:s", **where).scalars()
        )  # fmt: skip

    def _rank(self, address):
        ip = ipaddress.ip_address(address)
        if any(n.version == ip.version and ip in n for n in self.own):
            return 0
        if ip.is_private:
            return 1
        return 2 if address in self.public else 3

    def client(self, row):
        """The way: "out" when the sender is the client, "in" when the receiver is, or None."""
        source, target = self._rank(row["source"]), self._rank(row["target"])
        if source != target:
            return "out" if source < target else "in"
        if source == 3:
            # Two public addresses: the one that is no known service, if one is.
            known = [bool(service(row[k])) for k in ("source", "target")]
            if known[0] == known[1]:
                return None
            return "in" if known[0] else "out"
        # A call inside the network. Any end will do, as long as it is always the same.
        first = lambda a: (ipaddress.ip_address(a).version, int(ipaddress.ip_address(a)))  # fmt: skip
        return "out" if first(row["source"]) < first(row["target"]) else "in"


def assess(media, packets, lost, jitter, cuts, gap, missed=0):
    """(state, what is wrong) of one minute in one direction. jitter in ms or None.
    None as the state when nothing can be said."""
    if missed or packets + lost < ENOUGH:
        return None, []
    readings = {
        "loss": 100 * lost / (packets + lost),
        "jitter": jitter or 0,
        "gap": gap,
        "cuts": cuts,
    }
    state, wrong = GOOD, []
    for key, (fair, poor) in LIMITS[media].items():
        here = POOR if readings[key] >= poor else FAIR if readings[key] >= fair else GOOD  # fmt: skip
        if here:
            wrong.append(key)
        state = max(state, here)
    return state, wrong


def store(c, where, raw, skew=0):
    """Add the rows of one report to their calls (decrypted.store saw it is new)."""
    if not isinstance(raw, list) or not wanted(c, where["t"], where["s"]):
        return
    t = now()
    # The site's clock may be off. Whole minutes keep the rows of a call apart.
    shift = round(skew / MINUTE) * MINUTE
    rows = []
    for one in raw[: packet_probe.CALL_ROWS]:
        row = _row(one)
        if row and t - OLDEST <= row["at"] + shift <= t:
            row["at"] += shift
            rows.append(row)
    if not rows:
        return
    sides = Sides(c, where)
    minutes: dict[tuple, dict] = {}
    for row in sorted(rows, key=lambda r: (r["at"], r["first"])):
        way = sides.client(row)
        if way is None:
            continue
        client, far, port = (row["source"], row["target"], row["to"]) if way == "out" else (row["target"], row["source"], row["port"])  # fmt: skip
        peer = service(far, row["app"]) or far
        uid = _call(c, where, client, peer, far, port, row)
        held = minutes.setdefault(
            (uid, row["at"], way, row["media"]),
            {"packets": 0, "lost": 0, "sum": 0, "weight": 0, "cuts": 0, "gap": 0, "missed": 0},
        )  # fmt: skip
        for key in ("packets", "lost", "cuts"):
            held[key] += row[key]
        if row["jitter"] is not None:
            held["sum"] += row["jitter"] * row["packets"]
            held["weight"] += row["packets"]
        held["gap"] = max(held["gap"], row["gap"])
        held["missed"] |= row["missed"]
    for (uid, at, way, media), m in minutes.items():
        jitter = round(m["sum"] / m["weight"]) if m["weight"] else None
        state, _ = assess(media, m["packets"], m["lost"], jitter and jitter / 100, m["cuts"], m["gap"], m["missed"])  # fmt: skip
        run(
            c,
            """INSERT INTO call_minutes(call_id,at,way,media,packets,lost,jitter,cuts,gap,missed,state)
            VALUES(:i,:at,:w,:m,:p,:l,:j,:cuts,:g,:x,:v) ON CONFLICT(call_id,at,way,media)
            DO NOTHING""",
            i=uid, at=at, w=way, m=media, p=m["packets"], l=m["lost"], j=jitter,
            cuts=m["cuts"], g=m["gap"], x=m["missed"], v=state,
        )  # fmt: skip


def _call(c, where, client, peer, far, port, row):
    """The call that a row belongs to, begun when there is none yet."""
    first, last = row["at"] + row["first"], row["at"] + row["last"]
    more = {
        "a": int(row["media"] == "audio"),
        "v": int(row["media"] == "video"),
        "p": row["packets"],
        "b": first,
        "e": last,
    }
    uid = run(
        c,
        """SELECT id FROM calls WHERE tenant=:t AND site=:s AND client=:who AND peer=:o
        AND last_at>=:b AND started<=:e ORDER BY last_at DESC LIMIT 1""",
        who=client,
        o=peer,
        b=first - APART,
        e=last + APART,
        **where,
    ).scalar()
    if uid is None:
        uid = secrets.token_hex(8)
        run(
            c,
            """INSERT INTO calls(id,tenant,site,client,peer,far,port,started,last_at,audio,video,packets)
            VALUES(:i,:t,:s,:who,:o,:f,:n,:b,:e,:a,:v,:p)""",
            i=uid, who=client, o=peer, f=far, n=port, **more, **where,
        )  # fmt: skip
    else:
        run(
            c,
            """UPDATE calls SET due=1,packets=packets+:p,
            audio=CASE WHEN :a=1 THEN 1 ELSE audio END,
            video=CASE WHEN :v=1 THEN 1 ELSE video END,
            started=CASE WHEN :b<started THEN :b ELSE started END,
            last_at=CASE WHEN :e>last_at THEN :e ELSE last_at END WHERE id=:i""",
            i=uid,
            **more,
        )
    return uid


# ------------------------------------------------------------------ the cause


def verdict(states):
    """A call from its minutes, each with the worst state of its streams or None."""
    known = [s for s in states if s is not None]
    if not known:
        return "unknown"
    poor, fair = known.count(POOR), known.count(FAIR)
    if poor >= 3 or poor * 5 >= len(known) and poor:
        return "poor"
    return "fair" if poor or fair >= 3 or fair * 4 >= len(known) and fair else "good"


def percent(part, whole):
    return round(100 * part / whole, 1) if whole else 0.0


def _worst(rows):
    """What was wrong in the minutes that were not good, in words."""
    bad = [r for r in rows if r["state"]]
    lost, sent = (sum(r[k] for r in bad) for k in ("lost", "packets"))
    found = {w for r in bad for w in assess(r["media"], r["packets"], r["lost"], (r["jitter"] or 0) / 100, r["cuts"], r["gap"])[1]}  # fmt: skip
    words = []
    if "loss" in found:
        words.append(f"{percent(lost, lost + sent):g}% of the packets were missing")
    if found & {"cuts", "gap"}:
        cuts, longest = sum(r["cuts"] for r in bad), max(r["gap"] for r in bad) / 1000
        times = "once" if cuts == 1 else f"{cuts} times"
        words.append(f"it cut out {times}, for up to {longest:.1f} seconds")
    if "jitter" in found:
        most = max((r["jitter"] or 0) for r in bad) / 100
        words.append(f"packets came unevenly, up to {most:.0f} ms off their pace")
    text = "; ".join(words)
    return text[:1].upper() + text[1:]


def _place(c, call):
    """Where the client was connected at the time of the call, or None."""
    row = run(
        c,
        """SELECT p.kind,p.port,p.how,p.detail,p.mac,p.device,p.last_seen,d.name
        FROM client_places p JOIN devices d ON d.id=p.device
        WHERE p.tenant=:t AND p.site=:s AND p.ip=:ip AND p.last_seen>=:a AND p.since<=:b
        ORDER BY p.last_seen DESC LIMIT 1""",
        t=call["tenant"],
        s=call["site"],
        ip=call["client"],
        a=call["started"] - RECENT,
        b=call["last_at"] + RECENT,
    ).first()
    if row is None:
        return None
    return {
        "kind": row.kind,
        "device": row.device,
        "name": row.name,
        "port": row.port,
        "mac": row.mac,
    }


def _damaged(c, device, port):
    """What Cables and optics says about a port now, or None."""
    held = run(
        c, "SELECT ports FROM link_state WHERE device=:d AND stamp>:cut", d=device, cut=now() - DAY
    ).scalar()  # fmt: skip
    found = (json.loads(held).get(port) or {}).get("found") if held else None
    return found[0]["text"] if found else None


def _others(c, call, way, minutes):
    """(clients with a call in these minutes, those of them that were bad too), without
    this client. Bad in the same direction means a part that they share."""
    if not minutes:
        return 0, 0
    row = run(
        c,
        """SELECT COUNT(DISTINCT k.client) AS n,
        COUNT(DISTINCT CASE WHEN m.state>=1 THEN k.client END) AS bad
        FROM calls k JOIN call_minutes m ON m.call_id=k.id
        WHERE k.tenant=:t AND k.site=:s AND k.last_at>=:a AND k.started<=:b
        AND k.client<>:who AND m.way=:w AND m.at>=:a AND m.at<=:b AND m.state IS NOT NULL""",
        t=call["tenant"],
        s=call["site"],
        who=call["client"],
        w=way,
        a=min(minutes),
        b=max(minutes),
    ).one()
    return row.n, row.bad


def _line(c, call, minutes):
    """How the site's own pings did in these minutes: a sentence when they were bad, ""
    when they were good, None when nobody measured."""
    rows = run(
        c,
        """SELECT at,sent,lost,down,latency,jitter FROM site_pings
        WHERE tenant=:t AND site=:s AND at>=:a AND at<:b""",
        t=call["tenant"],
        s=call["site"],
        a=min(minutes),
        b=max(minutes) + MINUTE,
    ).all()
    rows = [r for r in rows if r.at - r.at % MINUTE in minutes]
    if not rows:
        return None
    sent, lost, down = (sum(getattr(r, k) for r in rows) for k in ("sent", "lost", "down"))  # fmt: skip
    steps = [r.jitter for r in rows if r.jitter is not None]
    jitter = sum(steps) / len(steps) / 10 if steps else 0
    if down:
        return f"The internet connection was down for {down} seconds in these minutes."
    if percent(lost, sent) >= 1:
        return f"Stratum's own pings to the internet lost {percent(lost, sent):g}% in these minutes."
    if jitter >= 20:
        return f"Stratum's own pings to the internet came back unevenly in these minutes, by {jitter:.0f} ms."
    return ""


def _full(c, call, way):
    """A sentence when a line of the site was nearly full just now, else None."""
    for r in run(
        c,
        """SELECT w.name,w.rx_bps,w.tx_bps,w.speed FROM wan_links w JOIN devices d
        ON d.id=w.device WHERE d.tenant=:t AND d.site=:s AND w.last_seen>=:cut
        AND w.speed>0""",
        t=call["tenant"],
        s=call["site"],
        cut=call["last_at"] - RECENT,
    ):
        used = percent((r.rx_bps if way == "in" else r.tx_bps) or 0, r.speed)
        if used >= 85:
            return f"The internet line {r.name} was {min(used, 100):.0f}% full."
    return None


def _inside(c, call, minutes, place, wifi):
    """(cause, evidence) of packets that were missing before the firewall."""
    said = []
    if wifi and wifi["verdict"] in ("poor", "fair") and wifi["cause"]:
        at = f" at {wifi['ap']}" if wifi["ap"] else ""
        return "wifi", [f"Wi-Fi health at the time: {wifi['cause']}{at}."]
    n, bad = _others(c, call, "out", minutes)
    wired = place and place["kind"] == "wired"
    if wired and (text := _damaged(c, place["device"], place["port"])):
        return "cable", [f"{place['name']} {place['port']}: {text}"]
    if bad and bad * 2 >= n:
        return "shared", [f"{bad} of {n} other clients on a call at that time had the same problem."]  # fmt: skip
    if n:
        said.append(f"The other {n} clients on a call at that time were fine." if n > 1 else "Another client on a call at that time was fine.")  # fmt: skip
    if wifi or place and place["kind"] == "wireless":
        said.insert(0, "The client is on Wi-Fi, and Wi-Fi health found nothing that stands out." if wifi else "The client is on Wi-Fi. No reading of its signal is at hand.")  # fmt: skip
        return "wifi_likely", said
    if wired:
        said.insert(0, f"No damaged frames are known on {place['name']} {place['port']}.")  # fmt: skip
        return "device", said
    return "inside", said


def _outside(c, call, minutes, fresh, old):
    """(cause, evidence) of packets that were missing when they reached the site."""
    if ipaddress.ip_address(call["far"]).is_private:
        return "other_end", ["Both ends of this call are inside your network."]
    # How full the line is, is only known for now. Keep what was seen during the call.
    full = _full(c, call, "in") if fresh else old.get("full")
    if full:
        return "full", [full]
    line = _line(c, call, minutes)
    if line:
        return "line", [line]
    n, bad = _others(c, call, "in", minutes)
    several = f"{bad} of {n} other clients on a call at that time had the same problem."
    if bad and bad * 2 >= n:
        return "line_likely", [several]
    said = []
    if line == "":
        said.append("Stratum's own pings to the internet were fine at the time.")
    if n:
        said.append("Other calls at that time were fine.")
    if not said:
        return "line_likely", ["Nothing else was measured at that time, so this may also be the service."]  # fmt: skip
    return "beyond", said


def judge(c, call, stations):
    """Work out one call again: its verdict, its cause and what speaks for it.
    stations(): the wireless clients of the site as Wi-Fi health sees them now."""
    old = json.loads(call["detail"])
    rows = [
        dict(r)
        for r in run(
            c, "SELECT * FROM call_minutes WHERE call_id=:i ORDER BY at", i=call["id"]
        ).mappings()
    ]
    by_minute: dict[int, list] = {}
    for r in rows:
        by_minute.setdefault(r["at"], []).append(r["state"])
    states = [max((s for s in m if s is not None), default=None) for m in by_minute.values()]  # fmt: skip
    result = verdict(states)
    fresh = call["last_at"] >= now() - RECENT
    place = _place(c, call) or old.get("place")
    wifi = old.get("wifi")
    if fresh and (seen := stations().get(call["client"])):
        rank = {"poor": 0, "fair": 1, "good": 2}
        new = {"verdict": seen["verdict"], "cause": seen["cause"], "fix": seen["fix"], "ap": seen["ap_name"], "ssid": seen["ssid"], "band": seen["band"], "rssi": seen["rssi"]}  # fmt: skip
        if not wifi or rank.get(new["verdict"], 3) <= rank.get(wifi["verdict"], 3):
            wifi = new
    detail = {"place": place, "wifi": wifi, "causes": []}
    if fresh and (full := _full(c, call, "in")):
        detail["full"] = full
    elif old.get("full"):
        detail["full"] = old["full"]
    if result in ("poor", "fair"):
        found = []
        for way in ("out", "in"):
            bad = {r["at"] for r in rows if r["way"] == way and r["state"]}
            weight = sum(r["state"] or 0 for r in rows if r["way"] == way)
            if not bad:
                continue
            code, said = _inside(c, call, bad, place, wifi) if way == "out" else _outside(c, call, bad, fresh, detail)  # fmt: skip
            found.append((weight, way, code, said, _worst([r for r in rows if r["way"] == way]), len(bad)))  # fmt: skip
        found.sort(key=lambda x: -x[0])
        # The other half only when it is as much to blame.
        found = [x for x in found if x[0] * 2 >= found[0][0]]
        detail["causes"] = [
            {"way": way, "code": code, "said": said, "what": what, "minutes": n}
            for _, way, code, said, what, n in found
        ]
    elif result == "good" and wifi and wifi["verdict"] == "poor":
        # Not visible in the packets: the way from the firewall to the client.
        result = "fair"
        detail["causes"] = [
            {
                "way": "",
                "code": "wifi_only",
                "said": [f"Wi-Fi health at the time: {wifi['cause']}."],
                "what": "The call was fine at the firewall, but the client's Wi-Fi was poor. What the client heard may have been worse",
                "minutes": 0,
            }
        ]
    detail["bad"] = [states.count(POOR), states.count(FAIR), len(states)]
    run(
        c,
        """UPDATE calls SET verdict=:v,cause=:k,detail=:d,
        due=CASE WHEN last_at=:e AND packets=:p THEN 0 ELSE 1 END WHERE id=:i""",
        v=result,
        k=detail["causes"][0]["code"] if detail["causes"] else "",
        d=json.dumps(detail),
        e=call["last_at"],
        p=call["packets"],
        i=call["id"],
    )


def _stations(tenant, site):
    """{address: a wireless client with its verdict}, read once and only when needed."""
    held: dict | None = None

    def read():
        nonlocal held
        if held is None:
            import wifi_health

            user = {"tenant": tenant, "scope": site, "role": "admin"}
            held = {x["ip"]: x for x in wifi_health.listing(user, site)["clients"] if x["ip"]}  # fmt: skip
        return held

    return read


def work():
    """Judge every call that got new minutes. Doing it twice changes nothing."""
    with db.engine.connect() as c:
        calls = [
            dict(r)
            for r in run(
                c, "SELECT * FROM calls WHERE due=1 ORDER BY last_at LIMIT 500"
            ).mappings()
        ]
    readers: dict = {}
    for call in calls:
        key = (call["tenant"], call["site"])
        stations = readers.setdefault(key, _stations(*key))
        try:
            with db.engine.begin() as c:
                judge(c, call, stations)
        except Exception:
            LOG.exception("A call could not be judged.")
            with db.engine.begin() as c:
                run(c, "UPDATE calls SET due=0 WHERE id=:i", i=call["id"])
    return len(calls)


async def worker():
    while True:
        try:
            await asyncio.to_thread(work)
        except Exception:
            LOG.exception("Judging calls failed.")
        await asyncio.sleep(20)


def prune(c, t):
    gone = run(
        c, "DELETE FROM calls WHERE last_at<:cut", cut=t - history.seconds("calls")
    ).rowcount
    for r in run(
        c,
        "SELECT tenant,site,COUNT(*) AS n FROM calls GROUP BY tenant,site HAVING COUNT(*)>:n",
        n=KEPT,
    ).all():
        where = {"t": r.tenant, "s": r.site}
        until = run(
            c,
            """SELECT last_at FROM calls WHERE tenant=:t AND site=:s
            ORDER BY last_at LIMIT 1 OFFSET :n""",
            n=r.n - KEPT - 1,
            **where,
        ).scalar()
        gone += run(
            c,
            "DELETE FROM calls WHERE tenant=:t AND site=:s AND last_at<=:u",
            u=until,
            **where,
        ).rowcount
    return gone


# ------------------------------------------------------------------ several at once


def _wave(c, tenant, site, since, until):
    """{site: {part: (clients, first, last)}} of poor calls, by whose part it is."""
    found: dict = {}
    for r in run(
        c,
        """SELECT site,client,cause,started,last_at FROM calls WHERE tenant=:t
        AND (:s='' OR site=:s) AND last_at>=:a AND last_at<=:b AND verdict='poor'
        AND packets>=:p ORDER BY started""",
        t=tenant,
        s=site,
        a=since,
        b=until,
        p=SHORTEST,
    ):
        part = CAUSES[r.cause][0] if r.cause in CAUSES else "inside"
        held = found.setdefault(r.site, {}).setdefault(part, [set(), r.started, 0])
        held[0].add(r.client)
        held[2] = max(held[2], r.last_at)
    return {
        site: {p: (len(v[0]), v[1], v[2]) for p, v in parts.items() if len(v[0]) >= SEVERAL}
        for site, parts in found.items()
    }  # fmt: skip


def alerts(c, tenant, site, old=None):
    """key, label, down, words: several people with bad calls for the same reason. One
    bad call is no alarm: it is often the other person."""
    t = now()
    here = _wave(c, tenant, site, t - SAME, t).get(site, {})
    for part, (clients, _, _) in here.items():
        yield (
            part,
            f"Bad calls · {PARTS[part]}",
            True,
            (f" · {clients} clients had a poor call within 30 minutes. More in Troubleshooting › Call quality.", ""),
        )  # fmt: skip
    for key, down in (old or {}).items():
        if down and key[0] != "~" and key not in here:
            yield key, f"Bad calls · {PARTS.get(key, key)}", False, ("", " · over")


def incident_events(c, tenant, since, until):
    """What incidents.py groups with other alarms: one event per site, part and hour."""
    begin = since - since % HOUR
    for start in range(begin, until + 1, HOUR):
        for site, parts in _wave(c, tenant, "", start, start + HOUR - 1).items():
            for part, (clients, first, last) in parts.items():
                yield {
                    "site": site,
                    "key": f"{part}|{start}",
                    "at": max(first, start),
                    "last": last,
                    "severity": "medium",
                    "title": f"Bad calls: {PARTS[part].lower() if part != 'wifi' else 'Wi-Fi'}",
                    "text": f"{clients} clients had a poor voice or video call.",
                    "page": "calls",
                }


# ------------------------------------------------------------------ console


def _scope(user, site):
    from tenancy import require_admin

    require_admin(user)
    if user["scope"] and site and site != user["scope"]:
        raise HTTPException(403, "Site unavailable")
    return user["scope"] or site


def _title(code):
    part, title = CAUSES[code]
    return {"code": code, "part": part, "title": title, "fix": FIX[code]}


def _shown(r, names):
    detail = json.loads(r["detail"])
    causes = detail.get("causes") or []
    place = detail.get("place")
    wifi = detail.get("wifi")
    spot = f"{place['name']} {place['port'] or ''}".strip() if place else ""
    over = place["kind"] if place else ""
    if wifi or over == "wireless":
        over = "wifi"
    return {
        "id": r["id"],
        "site": r["site"],
        "client": r["client"],
        "name": names.get(r["client"], ""),
        "mac": place["mac"] if place else None,
        "service": SERVICES.get(r["peer"], ""),
        "app": r["peer"] if r["peer"] in SERVICES else "",
        "far": r["far"],
        "far_name": names.get(r["far"], ""),
        "started": r["started"],
        "ended": r["last_at"],
        "live": r["last_at"] >= now() - APART - MINUTE,
        "audio": bool(r["audio"]),
        "video": bool(r["video"]),
        "verdict": r["verdict"],
        "what": causes[0]["what"] if causes else "",
        "cause": _title(causes[0]["code"]) if causes else None,
        "over": over,
        "at": (wifi or {}).get("ap") or spot,
    }


STATES = {
    "off": "Calls are not measured at this site.",
    "sensor": "This site has no Stratum Relay yet. One on Linux measures the calls.",
    "windows": "A Stratum Relay on Windows cannot read network cards. Use one on Linux.",
    "card": "The Stratum Relay may not read network traffic yet. Run the command below on its computer.",
    "old": "The capture service on the Stratum Relay's computer is from before calls were measured. Run the command below there.",
    "update": "The Stratum Relay has to update itself first. That happens on its own.",
    "readable": "The Stratum Relay reads the firewall's decrypted copy on one card. That copy holds web traffic only, so calls do not appear in it unless the firewall's port is copied to the same card.",
    "waiting": "Ready. No copy of the firewall's traffic arrives yet: copy the firewall's port to the Stratum Relay.",
    "listening": "Reading the copy of the firewall's traffic. No call has come by yet.",
    "reading": "Measuring calls.",
}


def _site_state(on, reader, status):
    """(state, sentence) of measuring at one site."""
    if not on:
        return "off", STATES["off"]
    boxes = reader["connectors"]
    calls = status.get("calls")
    if not boxes:
        state = "sensor"
    elif not reader["enabled"]:
        reasons = {k["reason"] for k in boxes}
        state = "windows" if reasons == {"windows"} else "card" if "permission" in reasons else "update"  # fmt: skip
    elif reader["state"] in ("command", "offline", "failed", "gone", "starting"):
        return reader["state"], reader["text"]
    elif calls is None:
        state = "update"
    elif calls["code"] == "old":
        state = "old"
    elif not reader["rules_only"] and not calls["heard"]:
        state = "readable"
    elif calls["heard"]:
        state = "reading"
    elif reader["heard"]:
        state = "listening"
    else:
        state = "waiting"
    return state, STATES[state]


def _setup(c, user, site):
    """How each site stands."""
    readers = [r for r in decrypted.readers(user, site)["sites"] if r["intake"]]
    on = {
        r.site
        for r in run(
            c, "SELECT site FROM call_sites WHERE tenant=:t AND enabled=1", t=user["tenant"]
        )
    }  # fmt: skip
    status = {
        r.site: json.loads(r.status or "{}")
        for r in run(
            c, "SELECT site,status FROM decrypted_sites WHERE tenant=:t", t=user["tenant"]
        )
    }  # fmt: skip
    out = []
    for reader in readers:
        name = reader["site"]
        about = status.get(name) or {}
        state, text = _site_state(name in on, reader, about)
        streams = (about.get("calls") or {}).get("streams", 0)
        command = decrypted.CAPTURE
        out.append(
            {
                "site": name,
                "enabled": name in on,
                "state": state,
                "text": text,
                "connector": reader["connector_name"] if name in on else "",
                "streams": streams if state == "reading" else 0,
                "command": command if state in ("card", "old", "command") else "",
                "alerts": _ways(c, user["tenant"], name),
            }
        )
    return out


def _ways(c, tenant, site):
    """Whether somebody is told about bad calls at this site."""
    held = run(
        c,
        "SELECT channels FROM alert_rules WHERE tenant=:t AND site=:s AND kind='calls'",
        t=tenant,
        s=site,
    ).scalar()
    return bool(held and json.loads(held))


def listing(user, site="", hours=24, show="", client="", part=""):
    """How the calls of the period were, what caused the bad ones, and the calls."""
    site = _scope(user, site)
    hours = next((s for s in SPANS if s >= hours), SPANS[-1])
    if show not in ("", "bad", *VERDICTS) or part not in ("", *PARTS):
        raise HTTPException(422, "Unknown filter")
    if not decrypted._address(client):
        raise HTTPException(422, "Unknown client")
    t = now()
    width = {24: HOUR, 168: 6 * HOUR, 720: DAY}[hours]
    since = t - hours * HOUR
    since -= since % width
    base = "tenant=:t AND (:s='' OR site=:s) AND last_at>=:a AND packets>=:p"
    params = {"t": user["tenant"], "s": site, "a": since, "p": SHORTEST}
    if client:
        base += " AND client=:who"
        params["who"] = client
    with db.engine.connect() as c:
        totals = dict.fromkeys(VERDICTS, 0)
        parts: dict = {}
        timeline: dict = {}
        services: dict = {}
        for r in run(
            c,
            f"""SELECT started-started%{width} AS at,verdict,cause,peer,COUNT(*) AS n
            FROM calls WHERE {base} GROUP BY 1,2,3,4""",
            **params,
        ):
            totals[r.verdict] += r.n
            at = timeline.setdefault(max(r.at, since), dict.fromkeys(VERDICTS, 0))
            at[r.verdict] += r.n
            name = SERVICES.get(r.peer, "Phones and other apps")
            held = services.setdefault(name, dict.fromkeys(VERDICTS, 0))
            held[r.verdict] += r.n
            if r.cause in CAUSES:
                key = CAUSES[r.cause][0]
                x = parts.setdefault(key, {"part": key, "title": PARTS[key], "poor": 0, "fair": 0})  # fmt: skip
                if r.verdict in x:
                    x[r.verdict] += r.n
        clients = run(
            c,
            f"""SELECT site,client,COUNT(*) AS n,
            SUM(CASE WHEN verdict='poor' THEN 1 ELSE 0 END) AS poor FROM calls
            WHERE {base} GROUP BY site,client
            HAVING SUM(CASE WHEN verdict='poor' THEN 1 ELSE 0 END)>0
            ORDER BY 4 DESC,3,2 LIMIT 8""",
            **params,
        ).all()
        narrowed = base
        if show == "bad":
            narrowed += " AND verdict IN ('poor','fair')"
        elif show:
            narrowed += " AND verdict=:v"
            params["v"] = show
        if part:
            codes = [k for k, (p, _) in CAUSES.items() if p == part]
            narrowed += f" AND cause IN ({','.join(repr(k) for k in codes)})"
        found = [
            dict(r)
            for r in run(
                c,
                f"SELECT * FROM calls WHERE {narrowed} ORDER BY started DESC,id LIMIT {SHOWN + 1}",
                **params,
            ).mappings()
        ]
        names: dict = {}
        for place in {r["site"] for r in found} | {r.site for r in clients}:
            asked = {r["client"] for r in found if r["site"] == place}
            asked |= {r["far"] for r in found if r["site"] == place and r["peer"] not in SERVICES}  # fmt: skip
            asked |= {r.client for r in clients if r.site == place} | {client}
            listed = sorted(asked)
            names[place] = {}
            for i in range(0, len(listed), 200):  # host_names takes 200 at once
                names[place] |= flow_analysis.host_names(c, user["tenant"], place, listed[i : i + 200])  # fmt: skip
        sites = _setup(c, user, site)
    return {
        "since": since,
        "until": t,
        "width": width,
        "hours": hours,
        "days": int(history.days("calls")),
        "totals": totals,
        "parts": sorted(parts.values(), key=lambda x: (-x["poor"], -x["fair"])),
        "services": sorted(
            ({"name": k, **v} for k, v in services.items()),
            key=lambda x: -sum(x[v] for v in VERDICTS),
        ),
        "timeline": [{"at": at, **v} for at, v in sorted(timeline.items())],
        "clients": [
            {
                "site": r.site,
                "client": r.client,
                "name": names[r.site].get(r.client, ""),
                "calls": r.n,
                "poor": r.poor,
            }
            for r in clients
        ],
        "calls": [_shown(r, names[r["site"]]) for r in found[:SHOWN]],
        "more": len(found) > SHOWN,
        "sites": sites,
    }


def detail(user, uid):
    """One call, minute by minute, with its cause and what speaks for it."""
    site = _scope(user, "")
    with db.engine.connect() as c:
        r = (
            run(
                c,
                "SELECT * FROM calls WHERE id=:i AND tenant=:t AND (:s='' OR site=:s)",
                i=uid,
                t=user["tenant"],
                s=site,
            )
            .mappings()
            .first()
        )
        if r is None:
            raise HTTPException(404, "Call not found")
        names = flow_analysis.host_names(c, user["tenant"], r["site"], [r["client"], r["far"]])  # fmt: skip
        minutes = [
            {
                "at": m["at"],
                "way": m["way"],
                "media": m["media"],
                "loss": percent(m["lost"], m["lost"] + m["packets"]),
                "jitter": None if m["jitter"] is None else round(m["jitter"] / 100, 1),
                "cuts": m["cuts"],
                "gap": m["gap"],
                "missed": bool(m["missed"]),
                "state": m["state"],
            }
            for m in run(
                c,
                "SELECT * FROM call_minutes WHERE call_id=:i ORDER BY at,way,media",
                i=uid,
            ).mappings()
        ]
    held = json.loads(r["detail"])
    advice = (held.get("wifi") or {}).get("fix")
    causes = []
    for x in held.get("causes") or []:
        shown = _title(x["code"]) | {
            k: x[k] for k in ("way", "what", "said", "minutes")
        }
        if advice and x["code"] in ("wifi", "wifi_only"):
            shown["fix"] = advice
        causes.append(shown)
    return {
        **_shown(r, names),
        "port": r["port"],
        "minutes": minutes,
        "causes": causes,
        "wifi": held.get("wifi"),
        "place": held.get("place"),
        "judged": not r["due"],
        "limits": LIMITS,
    }  # fmt: skip
