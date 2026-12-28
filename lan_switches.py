"""Switches at a site that Stratum does not manage (Security › DHCP and ARP).

``look`` runs with each round of ipam.work (five minutes) and reads three sources:

``box``    LLDP, CDP and spanning tree that a site connector hears at its own port: the
           switch at the other end of its cable, and the one that leads the spanning tree.
``lldp``   A neighbor of a managed switch that calls itself a switch or router.
``crowd``  Several clients on one access port without a neighbor there. A cheap switch
           announces nothing, but the clients behind it show.

What a source shows when it is read for the first time was there before: it is listed,
and only what comes later raises an alert. An administrator marks a switch as known.

``listed`` is for site_scans.py, which reports every other new device, so that one
switch raises one alert.
"""

from __future__ import annotations

import json
import secrets
from collections import defaultdict

from pydantic import BaseModel, Field

import db
import netsearch
from client_identity import ip_text, mac_text, randomized
from db import now, run

HOUR = 3600
DAY = 86400
KEEP = 30 * DAY
ROWS = 100  # per site: whoever forges announcements cannot fill the table
CROWD = 4  # clients on one access port; a phone with a PC behind it makes two
SETTLE = 600  # a crowd must last: a client that moves leaves its MAC address behind
# How long after the first look a find still counts as "was there before". MAC tables
# fill up over a working day.
FIRST = {"box": HOUR, "lldp": HOUR, "crowd": DAY}
SPAN = 128  # the MAC addresses of one switch run on from each other

SWITCHING = {"bridge", "switch", "router"}
OTHERS = {"access-point", "telephone", "station"}
# Virtual machines on one host look like a crowd.
VIRTUAL = ("00:50:56", "00:0c:29", "00:05:69", "00:15:5d", "00:16:3e", "00:1c:42", "08:00:27", "bc:24:11", "50:6b:8d")  # fmt: skip


def _is_switch(roles):
    roles = {str(r).lower() for r in roles or []}
    return bool(roles & SWITCHING) and not roles & OTHERS


def _number(mac):
    return int(mac.replace(":", ""), 16)


def _near(mac, known):
    n = _number(mac)
    return any(abs(n - k) <= SPAN for k in known)


# ------------------------------------------------------------------ finding them


class _Managed:
    """What is in Stratum already: devices, firewalls and their MAC addresses."""

    def __init__(self, c):
        self.peers = netsearch._Peers()
        self.macs: dict[tuple, set] = defaultdict(set)
        self.devices = {}
        for d in run(c, "SELECT id,tenant,site,name,address,due,latest FROM devices"):
            latest = netsearch._latest(d)
            self.peers.add(d, latest)
            self.devices[d.id] = d, latest
        for f in run(c, "SELECT id,tenant,site,name,address FROM firewalls"):
            self.peers.add(f, {})
        for r in run(
            c,
            "SELECT tenant,site,mac FROM arp_bindings WHERE role IN ('gateway','device')",
        ):
            self.macs[r.tenant, r.site].add(_number(r.mac))

    def has(self, where, name, ip, mac):
        held = self.peers.names.get(where, {})
        if held.get(ip) or held.get(netsearch._host(name)):
            return True
        return bool(mac) and _near(mac, self.macs[where])


def _from_boxes(c, managed, t):
    """(where, source, finds) of every connector that listens."""
    import lan_box

    for r, report in lan_box._reports(c, t):
        where, finds = (r.tenant, r.site), []
        place = {"box": r.name}
        named = [x for x in report["switches"] if x["via"] != "STP"]
        for x in named:
            if _is_switch(x["roles"]):
                finds.append(
                    {
                        "how": "box",
                        "name": x["name"],
                        "mac": mac_text(x["mac"]),
                        "ip": ip_text(x["ip"]),
                        "model": x["model"],
                        "place": place | {"port": x["port"], "card": x["card"]},
                    }
                )
        own = {_number(m) for x in named if (m := mac_text(x["mac"]))}
        for x in report["switches"]:
            if x["via"] != "STP":
                continue
            for mac, leads in ((x["root"], True), (x["mac"], False)):
                mac = mac_text(mac)
                if not mac or _near(mac, own):
                    continue
                own.add(_number(mac))
                finds.append(
                    {
                        "how": "box",
                        "mac": mac,
                        "place": place | {"card": x["card"], "leads": leads},
                    }
                )
        yield where, f"box:{r.id}", finds


def _from_switches(managed, table, t):
    for uid, (d, latest) in managed.devices.items():
        if d.due and d.due + 60 < t:
            continue  # not answering now
        where, neighbors = (d.tenant, d.site), latest.get("neighbors")
        near = defaultdict(list)
        if isinstance(neighbors, list):
            finds = []
            for n in neighbors:
                if not isinstance(n, dict):
                    continue
                near[n.get("port")].append(n)
                if _is_switch(n.get("capabilities")):
                    finds.append(
                        {
                            "how": "lldp",
                            "name": netsearch._words(n.get("remote_name")),
                            "mac": mac_text(n.get("remote_name")),
                            "ip": ip_text(n.get("remote_address")),
                            "model": netsearch._words(n.get("platform")),
                            "place": {"device": uid, "port": n.get("port")},
                        }
                    )
            yield where, f"lldp:{uid}", finds
        ports = table.ports.get(uid)
        if not ports or not isinstance(neighbors, list):
            continue  # without neighbors an uplink cannot be told from a crowd
        details = {p.get("port"): p for p in latest.get("ports") or []}
        check, finds = managed.peers.managed(d), []
        for port, macs in ports.items():
            item = details.get(port)
            if not item or item.get("uplink"):
                continue
            how, _ = netsearch.explain(item, {"port": port}, near[port], check)
            if how not in ("learned", "shared"):
                continue
            real = {
                m
                for m in macs
                if not randomized(m)
                and not m.startswith(VIRTUAL)
                and (*where, m) not in table.wireless
            }
            if len(real) < CROWD or any(_near(m, managed.macs[where]) for m in real):
                continue
            finds.append(
                {
                    "how": "crowd",
                    "place": {"device": uid, "port": port, "clients": len(real)},
                }
            )
        yield where, f"crowd:{uid}", finds


def _same(rows, find):
    """The row of this switch, whoever saw it. Two MAC addresses are two switches, also
    with the same address or a factory name."""
    mac = find.get("mac")
    name, spot = netsearch._host(find.get("name")), _spot(find["place"])
    for r in rows:
        if mac and r["mac"] == mac:
            return r
    rows = [r for r in rows if not (mac and r["mac"])]
    for r in rows:
        if find.get("ip") and r["ip"] == find["ip"]:
            return r
    for r in rows:
        if name and netsearch._host(r["name"]) == name:
            return r
    if spot:
        for r in rows:
            nameless = "crowd" in (r["how"], find["how"])
            if nameless and _spot(json.loads(r["place"])) == spot:
                return r
    return None


def _spot(place):
    return (place["device"], place.get("port")) if place.get("device") else None


def look(c, table, sites, t):
    """One round of ipam.work."""
    managed = _Managed(c)
    rows: dict[tuple, list] = defaultdict(list)
    for r in run(c, "SELECT * FROM lan_switches ORDER BY first_seen,id").mappings():
        rows[r["tenant"], r["site"]].append(dict(r))
    for where, held in rows.items():
        for r in list(held):
            old = r["last_seen"] < t - KEEP and not r["accepted"]
            if old or managed.has(where, r["name"], r["ip"], r["mac"]):
                run(c, "DELETE FROM lan_switches WHERE id=:i", i=r["id"])
                held.remove(r)
    looks = {
        (r.tenant, r.site, r.source): r.first_look
        for r in run(c, "SELECT * FROM lan_switch_sources")
    }
    found = [*_from_boxes(c, managed, t), *_from_switches(managed, table, t)]
    for where, source, finds in found:
        if where not in sites:
            continue
        first = looks.get((*where, source), t)
        run(
            c,
            """INSERT INTO lan_switch_sources(tenant,site,source,first_look,last_look)
            VALUES(:a,:b,:s,:t,:t) ON CONFLICT(tenant,site,source) DO UPDATE SET last_look=excluded.last_look""",
            a=where[0],
            b=where[1],
            s=source,
            t=t,
        )
        for find in finds:
            if managed.has(where, find.get("name"), find.get("ip"), find.get("mac")):
                continue
            _keep(c, rows[where], where, source, find, first, t)
    run(c, "DELETE FROM lan_switch_sources WHERE last_look<:cut", cut=t - KEEP)


def _keep(c, rows, where, source, find, first, t):
    row = _same(rows, find)
    if row is None:
        if len(rows) >= ROWS:
            return
        spot = _spot(find["place"]) or (find["place"].get("box"), find["place"].get("card"))  # fmt: skip
        ref = find.get("mac") or netsearch._host(find.get("name")) or find.get("ip") or f"{spot[0]}:{spot[1]}"  # fmt: skip
        row = {
            "id": secrets.token_hex(12),
            **dict.fromkeys(("name", "mac", "ip", "model", "accepted")),
            "how": find["how"],
            "first_seen": t,
            "last_seen": t,
            # Known from before, as far as this source can tell.
            "baseline": int(t - first < FIRST[find["how"]]),
        }
        if not run(
            c,
            """INSERT INTO lan_switches(id,tenant,site,ref,how,source,place,first_seen,last_seen,baseline)
            VALUES(:i,:a,:b,:r,:h,:s,'{}',:t,:t,:l) ON CONFLICT(tenant,site,ref) DO NOTHING""",
            i=row["id"],
            a=where[0],
            b=where[1],
            r=ref[:200],
            h=find["how"],
            s=source,
            t=t,
            l=row["baseline"],
        ).rowcount:
            return
        rows.append(row)
    elif find["how"] == "crowd" and row["how"] != "crowd":
        return  # the neighbor itself says more
    elif row["how"] == "crowd" and row["last_seen"] < t - HOUR:
        row["first_seen"] = t  # gone in between, so it has to last again
    for key in ("name", "mac", "ip", "model"):
        row[key] = find.get(key) or row[key]
    row |= {"last_seen": t, "place": json.dumps(find["place"]), "source": source, "how": find["how"]}  # fmt: skip
    run(
        c,
        """UPDATE lan_switches SET how=:how,source=:source,name=:name,mac=:mac,ip=:ip,
        model=:model,place=:place,first_seen=:first_seen,last_seen=:last_seen WHERE id=:id""",
        **{k: row[k] for k in ("id", "how", "source", "name", "mac", "ip", "model", "place", "first_seen", "last_seen")},
    )  # fmt: skip


# ------------------------------------------------------------------ reading


def _rows(c, tenant, site):
    return [
        dict(r, place=json.loads(r["place"]))
        for r in run(
            c,
            """SELECT w.*,s.last_look FROM lan_switches w LEFT JOIN lan_switch_sources s
            ON s.tenant=w.tenant AND s.site=w.site AND s.source=w.source
            WHERE w.tenant=:t AND (:s='' OR w.site=:s) ORDER BY w.site,w.first_seen,w.id""",
            t=tenant,
            s=site,
        ).mappings()
    ]


def _present(r, t):
    """Still there: its source would have said so. A silent source proves nothing."""
    return r["last_seen"] > max(t - DAY, (r["last_look"] or 0) - HOUR)


def _settled(r):
    return r["how"] != "crowd" or r["last_seen"] - r["first_seen"] >= SETTLE


def _unknown(r, t):
    return not r["accepted"] and not r["baseline"] and _present(r, t) and _settled(r)


def listed(c, tenant, site):
    """MAC and IPv4 addresses of every switch kept here, known ones too."""
    return {
        r[key] for r in _rows(c, tenant, site) for key in ("mac", "ip") if r[key]
    }  # fmt: skip


def _title(r):
    return r["name"] or r["ip"] or r["mac"] or "without a name"


def alerts(c, tenant, site, names):
    """For lan_threats.alerts."""
    try:
        import site_scans

        elsewhere = site_scans.alerted(c, tenant, site)
    except (ImportError, AttributeError):
        elsewhere = set()
    t = now()
    for r in _rows(c, tenant, site):
        if r["baseline"]:
            continue
        p = r["place"]
        spot = f"{names.get(p.get('device'), 'a switch')} {p.get('port') or ''}".rstrip() if p.get("device") else f"Stratum Relay {p.get('relay')}"  # fmt: skip
        words = f" · {p['clients']} clients on {spot}" if r["how"] == "crowd" else f" · seen at {spot}"  # fmt: skip
        yield (
            f"switch/{r['id']}",
            "Possible unknown switch"
            if r["how"] == "crowd"
            else f"Unknown switch {_title(r)}",
            _unknown(r, t) and not {r["mac"], r["ip"]} & elsewhere,
            (words, " · marked as known or no longer seen"),
        )


def overview(c, tenant, site, where, mask, t):
    """The list on the page. ``where`` turns a place on a managed switch into words."""
    out = []
    for r in _rows(c, tenant, site):
        if not _settled(r):
            continue
        p = r["place"]
        out.append(
            {
                **{k: r[k] for k in ("id", "site", "how", "name", "ip", "model", "first_seen", "last_seen", "accepted", "accepted_by", "note")},
                "mac": mask(r["mac"]),
                "status": "known" if r["accepted"] else "before" if r["baseline"] else "unknown",
                "active": _present(r, t),
                "place": where(p) if p.get("device") else None,
                "box": p.get("box"),
                "port": p.get("port") if p.get("box") else None,
                "leads": bool(p.get("leads")),
                "clients": p.get("clients"),
            }
        )  # fmt: skip
    order = {"unknown": 0, "before": 1, "known": 2}
    out.sort(key=lambda x: (order[x["status"]], not x["active"], -x["last_seen"]))
    return out


class Decision(BaseModel):
    known: bool
    note: str = Field(default="", max_length=200)


def decide(user, uid, data: Decision):
    import ipam
    import lan_threats
    from tenancy import audit

    with db.engine.begin() as c:
        row = lan_threats._own(c, user, "lan_switches", uid)
        run(
            c,
            """UPDATE lan_switches SET accepted=:n,accepted_by=:a,note=:x WHERE id=:i""",
            n=now() if data.known else None,
            a=user["name"] if data.known else None,
            x=ipam._words(data.note, 200) if data.known else None,
            i=uid,
        )
        audit(
            c,
            user,
            "mark switch as known" if data.known else "mark switch as unknown",
            _title(row),
            row["site"],
        )
    return True
