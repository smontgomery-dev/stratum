"""Wi-Fi health: why a client's wireless is bad, and what to do about it.

Everything here comes from what the controllers already reported with the last poll:
the client's own link (signal, noise, frames sent again), the radio it uses (how busy
the channel is, how many clients share it), its access point, and where it was in the
last hour (``client_observations``) or day (the controller's own roaming history).

``judge`` looks at one client and returns a verdict, the findings behind it with the most
likely cause first, and every check with its reading. A reading the controller did not
give is a check marked unknown with the reason, never a guess. Controllers differ a lot
here, docs/wifi-health.md lists what each one reports.

What the limits mean and where they come from is in docs/wifi-health.md too. Nothing here
contacts or changes a device, and nothing is stored.
"""

from __future__ import annotations

import itertools
import json
import os

import db
from db import now, run, vault

HOUR, DAY = 3600, 86400
# Signal in dBm. The same limits as the Clients list and the access point panel.
GOOD, WEAK = -67, -75
FELL = 15  # dB lost on one access point: the client walked away and did not let go
SNR, SNR_BAD = 20, 10  # dB over the noise
LOUD = -85  # dBm. A noise floor above this is not normal.
BUSY, FULL = 50, 70  # percent of airtime in use
OTHERS = 15  # percent of airtime taken by things that are not Wi-Fi
RETRIES, RETRIES_BAD = 20, 40  # percent of frames sent again
RADIO_RETRIES = 30  # the average of a whole radio. RF and channels uses the same limit.
CROWD, CROWD_BAD = 30, 50  # clients on one radio
SLOW, SLOW_BAD = 500, 2000  # milliseconds until a client works again after a roam
HOPS = 6  # moves between the same few access points in an hour
REJOINS = 4  # times a client joined the same access point again in an hour
QUIET_POWER = 8  # dBm. A radio this quiet covers little.
SETTLED = 3  # polls after which a client must have an address
LIMIT = 5000  # clients in one answer
PLATFORMS = ("c9800", "unifi", "fortiap", "meraki")
# In the order they are worth fixing when several are equally bad.
ORDER = (
    "address",
    "far",
    "signal",
    "channel",
    "noise",
    "crowd",
    "hopping",
    "rejoining",
    "roaming",
    "retries",
    "uplink",
    "band",
    "restart",
)
RANK = {"bad": 0, "warn": 1, "info": 2}
VERDICTS = {"bad": "poor", "warn": "fair"}

# Why a controller does not give a reading, by check. "" is the general answer.
MISSING = {
    "unifi": {
        "snr": "The console did not give the noise level for this client.",
        "channel": "The console did not answer the read of channel use with this API key.",
        "roaming": "UniFi does not report how long a move takes. Moves are counted from the polls.",
        "uplink": "UniFi does not report it with the wireless data. See the access point's switch port.",
    },
    "fortiap": {
        "roaming": "FortiGate does not report how long a move takes. Moves are counted from the polls.",
        "uplink": "The FortiGate reports this only for some access points.",
    },
    "meraki": {
        "signal": "Meraki does not give the signal of a client with its client list.",
        "snr": "Meraki does not give the noise level with its client list.",
        "crowd": "Meraki does not say which radio a client uses. It is known only for an SSID on one band.",
        "band": "Meraki does not say which band a client uses. It is known only for an SSID on one band.",
        "roaming": "Meraki does not report how long a move takes. Moves are counted from the polls.",
        "uplink": "Meraki does not report it with the wireless data. See the access point's switch port.",
    },
    "c9800": {
        "roaming": "The controller has no timed move for this client in the last day.",
    },
    "": {
        "signal": "The controller did not report a signal for this client.",
        "snr": "The controller did not report the noise around this client.",
        "channel": "The controller did not report how busy this channel is.",
        "retries": "The controller did not report it, or too few frames were sent to tell.",
        "crowd": "The controller did not say which radio this client uses.",
        "band": "The controller did not say which band this client uses.",
        "roaming": "The controller does not report how long a move takes.",
        "address": "Seen too briefly to tell, or this controller lists no addresses.",
        "uplink": "The controller did not report the access point's cable speed.",
    },
}


def missing(platform, key):
    return MISSING.get(platform, {}).get(key) or MISSING[""][key]


def many(n, one, more=None):
    return f"{n:,} {one if n == 1 else more or one + 's'}"


def took(ms):
    return f"{ms / 1000:.1f} seconds" if ms >= 1000 else f"{ms} ms"


# ------------------------------------------------------------------ one client


def quieter(rf, band):
    """A channel the access point heard to be clearly calmer than its own, or None."""
    scan = {s["channel"]: s for s in (rf or {}).get("scan") or []}
    mine = (rf or {}).get("channel")
    # On 2.4 GHz only these three do not overlap.
    pool = (1, 6, 11) if band == "2.4 GHz" else scan
    calm = [
        s
        for c, s in scan.items()
        if c in pool and c != mine and s["busy"] is not None and s["busy"] < 40
    ]
    if not calm or mine not in scan or scan[mine]["busy"] is None:
        return None
    best = min(calm, key=lambda s: (s["busy"] + 3 * (s["networks"] or 0), s["channel"]))
    return best["channel"] if scan[mine]["busy"] - best["busy"] >= 20 else None


def judge(f):
    """What is wrong with one client's Wi-Fi.

    f: platform, station (the row of the access point report), radio (the same report's
    radio), rf (that radio in the RF insight), ap (its row in the insight), ap_name,
    crowd (clients on the radio), same_channel (other own radios on it), faster (bands
    above 2.4 GHz on which this network has clients), addressed (other clients of this
    controller have an address), seen (``_seen``) and now.
    """
    station, platform = f["station"], f["platform"]
    radio, rf, ap = f.get("radio") or {}, f.get("rf") or {}, f.get("ap") or {}
    seen = f.get("seen") or {}
    name = f.get("ap_name") or "the access point"
    band = radio.get("band") or rf.get("band")
    channel = station.get("channel") or radio.get("channel") or rf.get("channel")
    rssi, snr = station.get("rssi"), station.get("snr")
    findings, checks = [], []

    def check(key, label, state, value=None, text=None):
        """One line of the list: ok, info, warn, bad, or unknown with the reason."""
        if state == "unknown" and text is None:
            text = missing(platform, key)
        checks.append(
            {"key": key, "label": label, "state": state, "value": value, "text": text}
        )

    def find(code, severity, title, text, fix, where="client", general=None):
        """where: what has to change, the client, its access point or the network.
        general: the advice for many clients at once, when fix speaks of this one."""
        findings.append(
            {
                "code": code,
                "severity": severity,
                "title": title,
                "text": text,
                "fix": fix,
                "general": general or fix,
                "where": where,
            }
        )

    # ---- signal
    if rssi is None:
        check("signal", "Signal", "unknown")
    else:
        state = "ok" if rssi >= GOOD else "warn" if rssi >= WEAK else "bad"
        best = seen.get("best_here")
        fell = best is not None and best >= GOOD and best - rssi >= FELL
        power = rf.get("power_dbm")
        nearer = "Bring the client closer or remove what is in between. If this spot matters, add or move an access point."
        quiet = (
            f" {name} sends at only {power} dBm on this radio, so raising its power is worth a try."
            if power is not None and power <= QUIET_POWER
            else ""
        )
        if state != "ok" and fell:
            find(
                "far",
                state,
                "Stays on an access point that is too far away",
                f"The signal from {name} fell from {best} to {rssi} dBm within the last hour, and the client did not move to another access point.",
                "Turn Wi-Fi off and on at the client, and it picks the nearest access point. If it happens often, let the controller help clients move (802.11k and 802.11v), or raise the lowest data rate so far clients let go.",
            )
        elif state != "ok":
            find(
                "signal",
                state,
                "Weak signal" if state == "bad" else "Signal could be better",
                f"{name} hears this client at {rssi} dBm. {WEAK} dBm or lower is weak, and {GOOD} dBm or better is good for calls and video.",
                nearer + quiet,
                "ap" if quiet else "client",
                nearer,
            )
        elif (
            seen.get("read", 0) >= 5
            and seen["weak"] * 2 >= seen["read"]
            and seen["weak"] >= 3
        ):
            state = "warn"
            find(
                "signal",
                "warn",
                "The signal comes and goes",
                f"It is good now ({rssi} dBm), but {seen['weak']} of {seen['read']} readings in the last hour were under {WEAK} dBm.",
                "Check where the client is used when it is slow. That place needs better coverage.",
            )
        check("signal", "Signal", state, f"{rssi} dBm")

    # ---- noise. A small distance to the noise from a weak signal is not a second problem.
    floor = rssi - snr if rssi is not None and snr is not None else rf.get("noise")
    if snr is None and rssi is not None and floor is not None:
        snr = rssi - floor
    if snr is None:
        check("snr", "Signal over noise", "unknown")
    else:
        state = "ok" if snr >= SNR else "warn" if snr >= SNR_BAD else "bad"
        if state != "ok" and (
            (floor is not None and floor > LOUD) or (rssi is not None and rssi >= GOOD)
        ):
            find(
                "noise",
                state,
                "Noise covers the signal",
                f"The signal is only {snr} dB over the noise{'' if floor is None else f', which is at {floor} dBm'}. At least {SNR} dB is needed, and 25 dB for calls.",
                "Look for something near the client or access point that sends on this band, such as a microwave, a camera, a wireless speaker or a video link."
                + (
                    " Moving to 5 GHz avoids most of them." if band == "2.4 GHz" else ""
                ),
                "network",
            )
        check("snr", "Signal over noise", state, f"{snr} dB")

    # ---- how busy the channel is
    used = radio.get("utilization")
    used = rf.get("utilization") if used is None else used
    if used is None:
        check("channel", "Channel use", "unknown")
    else:
        state = "ok" if used < BUSY else "warn" if used < FULL else "bad"
        if state != "ok":
            text = f"Channel {channel or '?'}{' (' + band + ')' if band else ''} is in use {used}% of the time, so every client on it waits its turn."
            own = None
            if rf.get("rx_util") is not None and rf.get("tx_util") is not None:
                own = rf["rx_util"] + rf["tx_util"]
            strange = rf.get("interference")
            if strange is not None and strange >= OTHERS:
                text += f" {strange}% is taken by things that are not Wi-Fi."
            elif own is not None and own * 2 < used:
                text += f" Only {own}% is traffic of {name} itself, the rest is other networks."
            shared = f.get("same_channel") or 0
            if shared:
                text += f" {many(shared, 'other access point')} of yours at this site {'uses' if shared == 1 else 'use'} it too."
            calm = quieter(rf, band)
            general = "Let the controller choose the channel, and use a narrower channel width so that access points overlap less."
            fix = (
                f"Move this radio to channel {calm}, which {name} hears as much quieter."
                if calm
                else general
            )
            if band == "2.4 GHz":
                more = " Move clients that can to 5 GHz, it has far more room."
                fix, general = fix + more, general + more
            find("channel", state, "Crowded channel", text, fix, "ap", general)
        check("channel", "Channel use", state, f"{used}%")

    # ---- clients on the radio
    crowd = f.get("crowd")
    if crowd is None:
        check("crowd", "Clients on this radio", "unknown")
    else:
        state = "ok" if crowd < CROWD else "warn" if crowd < CROWD_BAD else "bad"
        if state != "ok":
            find(
                "crowd",
                state,
                "Too many clients on one radio",
                f"{crowd} clients share the {band + ' ' if band else ''}radio of {name}.",
                "Add an access point here, or turn on load balancing so that clients spread over the ones nearby.",
                "ap",
            )
        check("crowd", "Clients on this radio", state, str(crowd))

    # ---- frames sent again
    again, whose = station.get("retries_pct"), "client"
    if again is None:
        again, whose = radio.get("retries_pct"), "radio"
        sent, repeated = rf.get("tx_frames"), rf.get("retries")
        if again is None and sent and repeated is not None:
            again = round(100 * repeated / (sent + repeated))
    if again is None:
        check("retries", "Frames sent again", "unknown")
    else:
        low, high = (
            (RETRIES, RETRIES_BAD) if whose == "client" else (RADIO_RETRIES, 101)
        )
        state = "ok" if again < low else "warn" if again < high else "bad"
        if state != "ok":
            find(
                "retries",
                state,
                "Many frames are lost on the air",
                f"{again}% of the frames {'for this client' if whose == 'client' else 'of this radio'} had to be sent again. Each repeat takes time from everyone on the channel.",
                "The other problems listed here usually cause this. Fix those first."
                if any(x["severity"] != "info" for x in findings)
                else "Nothing else here explains it. Look for another access point on the same channel that this client cannot hear, and update the client's Wi-Fi driver.",
                "network",
                "This mostly follows from a weak signal or a crowded channel. Fix those first.",
            )
        check(
            "retries",
            "Frames sent again",
            state,
            f"{again}%",
            None if whose == "client" else "Average of the radio, not of this client.",
        )

    # ---- band. Only a hint: many small devices know no other band.
    if band is None:
        check("band", "Band", "unknown")
    else:
        faster = f.get("faster") or []
        if band == "2.4 GHz" and faster:
            find(
                "band",
                "info",
                "Uses the slow 2.4 GHz band",
                f"Other clients of this network use {' and '.join(faster)}, which is faster and less crowded.",
                f"If the client supports {faster[0]}, set it to prefer that band, or turn on band steering. Many small devices only know 2.4 GHz.",
            )
        check(
            "band",
            "Band",
            "info" if band == "2.4 GHz" and faster else "ok",
            f"{band}{f', channel {channel}' if channel else ''}",
        )

    # ---- moving between access points
    events = station.get("mobility") or []
    recent = [e for e in events if e["stamp"] >= f["now"] - HOUR]
    pairs = list(itertools.pairwise(recent))
    hops = max(
        sum(a["ap_name"] != b["ap_name"] for a, b in pairs), seen.get("moves", 0)
    )
    rejoins = sum(a["ap_name"] == b["ap_name"] for a, b in pairs)
    places = max(len({e["ap_name"] for e in recent}), seen.get("aps", 0))
    moved = "ok"
    # A client that visits many access points is being carried around.
    if hops >= HOPS and places <= 3:
        moved = "warn"
        find(
            "hopping",
            "warn",
            "Jumps between access points",
            f"It changed access point {hops} times in the last hour, between the same {places}.",
            "The client hears them equally well. Lower the transmit power of one of them, or move them further apart.",
            "ap",
        )
    if rejoins >= REJOINS:
        moved = "warn"
        find(
            "rejoining",
            "warn",
            "Keeps losing the connection",
            f"It joined the same access point again {rejoins} times in the last hour.",
            "Update the client's Wi-Fi driver and turn off its Wi-Fi power saving. If more clients do this, look at Events and sign-ins for the reason.",
        )
    timed = [e for e in events if e.get("how") and e.get("ms")]
    if not timed:
        check(
            "roaming",
            "Moving between access points",
            "unknown" if moved == "ok" else moved,
            many(hops, "move") + " in the last hour" if seen or events else None,
            missing(platform, "roaming"),
        )
    else:
        slow = [e for e in timed if e["ms"] >= SLOW]
        worst = max(e["ms"] for e in timed)
        if slow:
            state = "bad" if worst >= SLOW_BAD else "warn"
            full = sum(e["how"] == "full" for e in slow)
            find(
                "roaming",
                state,
                "Slow roaming",
                f"{len(slow)} of {many(len(timed), 'move')} in the last day took over half a second, the slowest {took(worst)}. Calls and video stop for that long."
                + (
                    f" {full} of the slow ones {'was a full sign-in' if full == 1 else 'were full sign-ins'} instead of fast roaming."
                    if full
                    else ""
                ),
                "Turn on fast roaming (802.11r) for this network, and check that the client supports it."
                if full
                else "Fast roaming is already in use, so check the time the RADIUS server and DHCP need to answer.",
                "network",
            )
            moved = "bad" if state == "bad" else "warn"
        check(
            "roaming",
            "Moving between access points",
            moved,
            f"{many(len(timed), 'move')} in the last day, slowest {took(worst)}",
        )

    # ---- an address
    ip = station.get("ip")
    if ip and ip.startswith("169.254."):
        ip = None
        lost = "It gave itself the address of a client that found no DHCP server."
    else:
        lost = "The controller has seen no IP address from it, while other clients have one."
    if ip:
        check("address", "IP address", "ok", ip)
    elif station.get("ip") or (f.get("addressed") and seen.get("n", 0) >= SETTLED):
        find(
            "address",
            "bad" if station.get("ip") else "warn",
            "No IP address",
            f"It is connected to {name}, but it cannot reach anything. {lost}",
            "Check that the DHCP server for this network answers and has free addresses, and that the VLAN reaches the access point or controller.",
            "network",
        )
        check("address", "IP address", findings[-1]["severity"], station.get("ip"))
    else:
        check("address", "IP address", "unknown")

    # ---- the access point itself
    speed = ap.get("uplink_mbps")
    if speed is None:
        check("uplink", "Access point's cable", "unknown")
    else:
        text = f"{speed / 1000:g} Gbps" if speed >= 1000 else f"{speed} Mbps"
        if speed < 1000:
            find(
                "uplink",
                "warn",
                "The access point's cable is slow",
                f"{name} is connected at {text}, which all its clients share.",
                "Replace the cable, and check the speed of the switch port under Cables and optics.",
                "ap",
            )
        check("uplink", "Access point's cable", "ok" if speed >= 1000 else "warn", text)
    up = f["now"] - ap["booted"] if ap.get("booted") else None
    if up is not None and 0 <= up < HOUR:
        find(
            "restart",
            "info",
            "The access point restarted",
            f"{name} started {many(max(1, up // 60), 'minute')} ago, and every client on it had to connect again.",
            "If nobody restarted it, check its power and switch port.",
            "ap",
        )

    findings.sort(key=lambda x: (RANK[x["severity"]], ORDER.index(x["code"])))
    worst = findings[0]["severity"] if findings else None
    # Good needs a signal to say so. The other readings are about the air, not the client.
    verdict = VERDICTS.get(worst or "") or ("good" if rssi is not None else "unknown")
    return {"verdict": verdict, "findings": findings, "checks": checks}


# ------------------------------------------------------------------ what was reported


def _where(user, site, device):
    params = {
        "tenant": user["tenant"],
        "scope": user["scope"],
        "site": site,
        "uid": device,
    }
    return (
        """d.tenant=:tenant AND (:scope='' OR d.site=:scope)
        AND (:site='' OR d.site=:site) AND (:uid='' OR d.id=:uid)""",
        params,
    )


def _seen(c, where, params, station=""):
    """{(controller, station): the last hour}: how often it was seen, moved between
    access points and was weak, and the best signal on each access point."""
    found: dict = {}
    for r in run(
        c,
        f"""SELECT x.device,x.station,x.ap_id,COUNT(*) AS n,COUNT(x.rssi) AS readings,
        MAX(x.rssi) AS best,SUM(CASE WHEN x.rssi<:weak THEN 1 ELSE 0 END) AS weak,
        SUM(CASE WHEN x.ap_before<>x.ap_id THEN 1 ELSE 0 END) AS moves
        FROM (SELECT o.device,o.station,o.ap_id,o.rssi,
            LAG(o.ap_id) OVER (PARTITION BY o.device,o.station ORDER BY o.stamp) AS ap_before
            FROM client_observations o JOIN devices d ON d.id=o.device
            WHERE {where} AND o.stamp>=:cut AND (:station='' OR o.station=:station)) x
        GROUP BY x.device,x.station,x.ap_id""",
        weak=WEAK,
        cut=now() - HOUR,
        station=station,
        **params,
    ).mappings():
        s = found.setdefault(
            (r["device"], r["station"]),
            {"n": 0, "read": 0, "weak": 0, "moves": 0, "best": {}},
        )
        s["n"] += r["n"]
        s["read"] += r["readings"]
        s["weak"] += r["weak"] or 0
        s["moves"] += r["moves"] or 0
        s["best"][r["ap_id"]] = r["best"]
    return found


def _reports(c, where, params):
    """The current report of every controller: its access points, radios and clients."""
    cipher, t = vault(), now()
    interval = max(30, int(os.getenv("INTERVAL", "120")))
    found: dict = {}
    for d in run(
        c,
        f"""SELECT d.id,d.name,d.site,d.platform,d.due,d.latest,w.stamp AS rf_stamp,w.encrypted
        FROM devices d LEFT JOIN wireless_insights w ON w.device=d.id
        WHERE {where} AND (d.platform IN ('c9800','unifi','aos8','fortiap')
        OR (d.platform='meraki' AND d.address LIKE '%/%/%')) ORDER BY d.name""",
        **params,
    ).mappings():
        latest = json.loads(d["latest"] or "{}")
        stamp = latest.get("stamp")
        current = bool(stamp) and t <= (d["due"] or stamp + interval) + 60
        report: dict = {}
        # An RF report older than the last poll says nothing about now.
        if d["encrypted"] and current and d["rf_stamp"] >= stamp - 2 * interval:
            report = (
                json.loads(cipher.decrypt(d["encrypted"].encode())).get("report") or {}
            )
        found[d["id"]] = {
            "id": d["id"],
            "name": d["name"],
            "site": d["site"],
            "platform": d["platform"],
            "stamp": stamp,
            "current": current,
            # Aruba controllers report access points and counts, no single clients.
            "reads_clients": d["platform"] in PLATFORMS,
            "names": {
                p.get("id"): p.get("name") for p in latest.get("access_points") or []
            },
            "rf": {(r["ap"], r["slot"]): r for r in report.get("radios") or []},
            "aps": {a["id"]: a for a in report.get("aps") or []},
            "reports": {},
        }
    for r in run(
        c,
        f"""SELECT r.device,r.ap_id,r.encrypted FROM ap_reports r
        JOIN devices d ON d.id=r.device WHERE {where} ORDER BY r.device,r.ap_id""",
        **params,
    ).mappings():
        held = found.get(r["device"])
        if held and held["current"] and held["reads_clients"]:
            held["reports"][r["ap_id"]] = json.loads(
                cipher.decrypt(r["encrypted"].encode())
            )
    return found


def _judged(controllers, seen, only=None):
    """(controller, access point id, station, band, verdict) of every client, or of one."""
    # Own radios per site, band and channel: neighbors that share the air.
    air: dict = {}
    for d in controllers.values():
        for ap, report in d["reports"].items():
            for r in report.get("radios") or []:
                if r["band"] and r["channel"]:
                    air.setdefault((d["site"], r["band"], r["channel"]), set()).add(
                        (d["id"], ap)
                    )
    for d in controllers.values():
        bands: dict = {}
        addressed = 0
        for report in d["reports"].values():
            on = {r["slot"]: r["band"] for r in report.get("radios") or []}
            for s in report.get("clients") or []:
                addressed += bool(s["ip"])
                if on.get(s["slot"]) in ("5 GHz", "6 GHz"):
                    bands.setdefault(s["ssid"], set()).add(on[s["slot"]])
        for ap, report in d["reports"].items():
            radios = {r["slot"]: r for r in report.get("radios") or []}
            stations = report.get("clients") or []
            crowd: dict = {}
            for s in stations:
                crowd[s["slot"]] = crowd.get(s["slot"], 0) + 1
            for s in stations:
                if only and s.get("id") != only:
                    continue
                radio = radios.get(s["slot"])
                was = seen.get((d["id"], s.get("id")))
                key = radio and (d["site"], radio["band"], radio["channel"])
                yield (
                    d,
                    ap,
                    s,
                    radio["band"] if radio else None,
                    judge(
                        {
                            "platform": d["platform"],
                            "station": s,
                            "radio": radio,
                            "rf": d["rf"].get((ap, s["slot"])),
                            "ap": d["aps"].get(ap),
                            "ap_name": d["names"].get(ap),
                            "crowd": crowd[s["slot"]] if radio else None,
                            "same_channel": len(air.get(key, {0}) - {(d["id"], ap)})
                            if key and key in air
                            else 0,
                            "faster": sorted(bands.get(s["ssid"], ()))
                            if s["ssid"]
                            else [],
                            "addressed": addressed > 0,
                            "seen": was
                            and {
                                **was,
                                "aps": len(was["best"]),
                                "best_here": was["best"].get(ap),
                            },
                            "now": d["stamp"],
                        }
                    ),
                )


# ------------------------------------------------------------------ the answers


def listing(user, site="") -> dict:
    """Every wireless client with its verdict, worst first, and the causes that several
    clients share with the access points where they are."""
    from tenancy import require_clients

    require_clients(user)
    where, params = _where(user, site, "")
    with db.engine.connect() as c:
        controllers = _reports(c, where, params)
        seen = _seen(c, where, params)
    admin = user["role"] == "admin"
    clients: list[dict] = []
    causes: dict = {}
    totals = dict.fromkeys(("poor", "fair", "good", "unknown"), 0)
    for d, ap, s, band, health in _judged(controllers, seen):
        totals[health["verdict"]] += 1
        for x in health["findings"]:
            if x["severity"] == "info":
                continue
            cause = causes.setdefault(
                x["code"],
                {
                    "code": x["code"],
                    "title": x["title"],
                    "where": x["where"],
                    "fix": x["general"],
                    "clients": 0,
                    "poor": 0,
                    "aps": {},
                },
            )
            cause["clients"] += 1
            if x["severity"] == "bad":
                # Speak of the worst case: its title and its fix.
                if not cause["poor"]:
                    cause.update(title=x["title"], where=x["where"], fix=x["general"])
                cause["poor"] += 1
            at = cause["aps"].setdefault(
                (d["id"], ap), {"name": d["names"].get(ap), "site": d["site"], "n": 0}
            )
            at["n"] += 1
        first = health["findings"][0] if health["findings"] else None
        clients.append(
            {
                "id": s.get("id"),
                "controller": d["id"],
                "site": d["site"],
                "hostname": s["hostname"],
                "ip": s["ip"],
                "mac": s["mac"] if admin else "••:••:••:" + s["mac"][-8:],
                "ssid": s["ssid"],
                "ap_id": ap,
                "ap_name": d["names"].get(ap),
                "band": band,
                "rssi": s["rssi"],
                "verdict": health["verdict"],
                "cause": first and first["title"],
                "fix": first and first["fix"],
                "codes": [
                    x["code"] for x in health["findings"] if x["severity"] != "info"
                ],
            }
        )
    order = {"poor": 0, "fair": 1, "unknown": 2, "good": 3}
    clients.sort(
        key=lambda x: (order[x["verdict"]], -len(x["codes"]), x["rssi"] or 0, x["mac"])
    )
    shared = sorted(
        causes.values(),
        key=lambda x: (not x["poor"], -x["clients"], ORDER.index(x["code"])),
    )
    for x in shared:
        x["aps"] = sorted(x["aps"].values(), key=lambda a: (-a["n"], a["name"] or ""))[
            :5
        ]
    return {
        "clients": clients[:LIMIT],
        "total": len(clients),
        "limit": LIMIT,
        "totals": totals,
        "causes": shared,
        "controllers": [
            {
                k: d[k]
                for k in ("id", "name", "site", "platform", "stamp", "current")
                + ("reads_clients",)
            }
            for d in controllers.values()
        ],
    }


def client(user, uid, station) -> dict | None:
    """One client's verdict with every finding and check. None when it is not on now."""
    from tenancy import require_clients

    require_clients(user)
    where, params = _where(user, "", uid)
    with db.engine.connect() as c:
        site = run(c, f"SELECT d.site FROM devices d WHERE {where}", **params).scalar()
        if site is None:
            return None
        # The whole site, so that access points of a second controller count as neighbors.
        everywhere, wide = _where(user, site, "")
        controllers = _reports(c, everywhere, wide)
        seen = _seen(c, where, params, station)
    held = controllers.get(uid)
    if not held:
        return None
    for d, ap, s, band, health in _judged(controllers, seen, station):
        if d["id"] == uid:
            return {
                **health,
                "stamp": d["stamp"],
                "platform": d["platform"],
                "ap_name": d["names"].get(ap),
                "ssid": s["ssid"],
                "band": band,
                "rate_mbps": s.get("rate_mbps"),
                "streams": s.get("streams"),
            }
    return None
