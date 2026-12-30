"""Top talkers: the clients that send and receive the most traffic.

Two measurements are used, both already read by the poll:

* Wired. A switch port's reported receive and transmit rates are credited to the
  client learned on that port. A port with two to four learned addresses (a phone
  with a PC behind it) is listed as a shared port. Ports that lead to other switches,
  routers or access points, aggregates and ports with more addresses are skipped,
  because their traffic belongs to many clients. Today only IOS XE 17.12 reports
  per-port rates.
* Wireless. The Catalyst 9800 byte counters of each associated station. The
  difference between two polls is the traffic in between. A counter that went
  backwards (a reconnect or a move to another controller) starts again.

Each row stores bytes for the interval since the previous poll and an encrypted
identity. Clients are keyed by an HMAC of the organization and MAC, so one client
adds up across switches and access points without storing the MAC in the clear.
"""

import hmac
import json
import os

from sqlalchemy import text

from db import installation_key, now, run, vault
from issues import infrastructure

KEEP = 86400 + 3600
PER_POLL = 300
SHARED = 4
WINDOWS = (1, 24, 168, 720, 2160, 8760)  # hours; past a day from history.clients


def interval():
    return max(30, int(os.getenv("INTERVAL", "120")))


def token(tenant, key):
    return hmac.digest(
        installation_key(), f"stratum.talker.v1/{tenant}/{key}".encode(), "sha256"
    ).hex()[:32]


def number(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, str) and value.isdigit():
        value = int(value)
    if isinstance(value, (int, float)) and 0 <= value < 2**62:
        return int(value)
    return None


def wired(ports, neighbors, learned):
    """Rates in bits per second for clients on edge ports: (key, rx, tx, identity)."""
    by_port: dict = {}
    for item in learned or []:
        if isinstance(item, dict) and item.get("port") and item.get("mac"):
            by_port.setdefault(item["port"], {})[item["mac"]] = item
    out = []
    for p in ports or []:
        if not isinstance(p, dict):
            continue
        rx, tx = number(p.get("rx_bps")), number(p.get("tx_bps"))
        entries = list(by_port.get(p.get("port"), {}).values())
        if rx is None or tx is None or not rx + tx or not entries:
            continue
        if len(entries) > SHARED or infrastructure(p["port"], neighbors):
            continue
        if len(entries) == 1:
            e = entries[0]
            identity = {
                "kind": "wired",
                "mac": e["mac"],
                "ip": e.get("ip"),
                "name": e.get("name"),
                "port": p["port"],
                "vlan": e.get("vlan"),
            }
            key = "mac/" + e["mac"]
        else:
            names = sorted({e["name"] for e in entries if e.get("name")})
            identity = {
                "kind": "shared",
                "mac": None,
                "ip": None,
                "name": ", ".join(names[:SHARED]) or None,
                "port": p["port"],
                "vlan": entries[0].get("vlan"),
                "clients": len(entries),
            }
            key = None  # Keyed by device and port below.
        out.append((key, rx, tx, identity))
    return out


def wireless(details, names):
    """Byte counters of associated stations: (key, rx, tx, identity)."""
    out = []
    for ap, report in (details or {}).items():
        for station in (report or {}).get("clients") or []:
            rx, tx = number(station.get("bytes_rx")), number(station.get("bytes_tx"))
            if rx is None or tx is None or not station.get("mac"):
                continue
            out.append(
                (
                    "mac/" + station["mac"],
                    rx,
                    tx,
                    {
                        "kind": "wireless",
                        "mac": station["mac"],
                        "ip": station.get("ip"),
                        "name": station.get("hostname"),
                        "ap": (names or {}).get(ap),
                        "ssid": station.get("ssid"),
                    },
                )
            )
    return out


def moved(before, stamp, rx, tx):
    """Bytes since the last poll, or None after a gap or a counter that restarted."""
    if (
        before is None
        or not 0 < stamp - before.stamp <= 3 * interval()
        or rx < before.rx
        or tx < before.tx
    ):
        return None
    return rx - before.rx, tx - before.tx


def store(c, device, tenant, stamp, seconds, rates=(), counters=()):
    """Write one poll's traffic. Rates are bits per second, counters are byte totals.

    Returns what each counted station sent and received since the last poll, in bits
    per second by MAC, for the client list.
    """
    cipher = vault()
    rows, stations = [], {}
    for key, rx, tx, identity in rates:
        client = token(tenant, key or f"port/{device}/{identity['port']}")
        rows.append((client, rx * seconds // 8, tx * seconds // 8, identity))
    if counters:
        known = {
            r.client: r
            for r in run(
                c,
                "SELECT client,stamp,rx,tx FROM talker_counters WHERE device=:d",
                d=device,
            )
        }
        run(c, "DELETE FROM talker_counters WHERE device=:d", d=device)
        fresh, done = [], set()
        # A roaming station can still be listed at the access point it left. The larger
        # count is the one that keeps growing from poll to poll, whatever the order.
        for key, rx, tx, identity in sorted(counters, key=lambda s: -(s[1] + s[2])):
            client = token(tenant, key)
            if client in done:
                continue
            done.add(client)
            fresh.append({"d": device, "c": client, "t": stamp, "rx": rx, "tx": tx})
            before = known.get(client)
            change = moved(before, stamp, rx, tx)
            if change:
                span = stamp - before.stamp
                stations[identity["mac"]] = tuple(n * 8 // span for n in change)
            if change and any(change):
                rows.append((client, *change, identity))
        for start in range(0, len(fresh), 500):
            run_many(
                c,
                "INSERT INTO talker_counters VALUES(:d,:c,:t,:rx,:tx)",
                fresh[start : start + 500],
            )
    rows.sort(key=lambda r: r[1] + r[2], reverse=True)
    if rows:
        run_many(
            c,
            "INSERT INTO talker_usage VALUES(:d,:c,:t,:s,:rx,:tx,:identity)",
            [
                {
                    "d": device,
                    "c": client,
                    "t": stamp,
                    "s": seconds,
                    "rx": rx,
                    "tx": tx,
                    "identity": cipher.encrypt(json.dumps(identity).encode()).decode(),
                }
                for client, rx, tx, identity in rows[:PER_POLL]
            ],
        )
    run(
        c,
        "DELETE FROM talker_usage WHERE device=:d AND stamp<:cut",
        d=device,
        cut=stamp - KEEP,
    )
    return stations


def run_many(c, statement, rows):
    if rows:
        c.execute(text(statement), rows)


def mask(identity, admin):
    if admin:
        return identity
    mac = identity.get("mac")
    return dict(identity, mac="••:••:••:" + mac[-8:] if mac else None, ip=None)


def top(c, user, *, site="", hours=1, limit=25):
    """The clients with the most traffic in the window, largest first."""
    end = now()
    cut = end - hours * 3600
    scope = {"tenant": user["tenant"], "scope": user["scope"], "site": site, "cut": cut}
    where = """FROM talker_usage u JOIN devices d ON d.id=u.device
        WHERE d.tenant=:tenant AND (:scope='' OR d.site=:scope) AND (:site='' OR d.site=:site)
        AND u.stamp>=:cut"""
    # One pass over the window: per-client sums, with the totals read from them.
    ranked = run(
        c,
        f"""WITH per AS (SELECT u.client,SUM(u.rx) AS rx,SUM(u.tx) AS tx,MAX(u.stamp) AS last
        {where} GROUP BY u.client)
        SELECT client,rx,tx,last,(SELECT COUNT(*) FROM per) AS clients,
        (SELECT COALESCE(SUM(rx),0) FROM per) AS all_rx,
        (SELECT COALESCE(SUM(tx),0) FROM per) AS all_tx
        FROM per ORDER BY rx+tx DESC LIMIT :limit""",
        limit=limit,
        **scope,
    ).all()
    # Reporting devices by index probes, not a second scan of the window.
    reporting = run(
        c,
        """SELECT COUNT(*) FROM devices d WHERE d.tenant=:tenant
        AND (:scope='' OR d.site=:scope) AND (:site='' OR d.site=:site)
        AND EXISTS(SELECT 1 FROM talker_usage u WHERE u.device=d.id AND u.stamp>=:cut)""",
        **scope,
    ).scalar()
    totals = (
        (int(ranked[0].all_rx), int(ranked[0].all_tx), ranked[0].clients)
        if ranked
        else (0, 0, 0)
    )
    cipher = vault()
    admin = user["role"] == "admin"
    fresh = 2 * interval() + 60
    clients = []
    for r in ranked:
        latest = (
            run(
                c,
                f"""SELECT u.device,d.name,d.site,u.stamp,u.seconds,u.rx,u.tx,u.identity {where}
                AND u.client=:client ORDER BY u.stamp DESC LIMIT 1""",
                client=r.client,
                **scope,
            )
            .mappings()
            .first()
        )
        identity = json.loads(cipher.decrypt(latest["identity"].encode()))
        current = end - latest["stamp"] <= fresh and latest["seconds"] > 0
        clients.append(
            {
                "id": r.client,
                **mask(identity, admin),
                "device": latest["device"],
                "device_name": latest["name"],
                "site": latest["site"],
                "rx": int(r.rx),
                "tx": int(r.tx),
                "last": r.last,
                "rx_bps": latest["rx"] * 8 // latest["seconds"] if current else None,
                "tx_bps": latest["tx"] * 8 // latest["seconds"] if current else None,
            }
        )
    return {
        "hours": hours,
        "clients": clients,
        "total": {"rx": int(totals[0]), "tx": int(totals[1])},
        "client_count": totals[2],
        "reporting_devices": reporting,
    }
