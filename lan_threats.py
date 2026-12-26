"""Rogue DHCP servers and ARP spoofing (Security › DHCP and ARP).

A site connector hears the broadcasts of the VLANs on its own network port, and asks
there who gives out addresses (lan_box.py). Stratum puts that together with what the rest
of the network reports:

DHCP servers (``dhcp_sources``, one row per server and site)

- Switches with DHCP snooping log a server that answers on an untrusted port. ``work``
  reads those messages every minute. The switch has already dropped the answer.
- A client that accepts an offer names the server in its request (option 54). A site
  connector that gets a copy of client requests passes it on (``heard``).
- Firewall logs and flow records show who sends from the DHCP server port.
- A site connector heard its answer (``box``).

A server is fine when an administrator trusts it, or when it is one Stratum knows: one
whose own DHCP/DNS agent confirms the DHCP role (``_agents``), a managed device, a
firewall or the gateway of a subnet. Any other one is reported. An answer heard on the
network never makes a server trusted.

Servers with an agent are listed before anybody hears them, DNS servers too. They are
read from ``dhcp_servers`` each time, so the trust ends with the role or the agent.

ARP (``arp_bindings`` and ``arp_threats``)

Every gateway, managed device and DHCP server has one MAC address. The first one seen
is remembered. ``compare`` runs with each round of ipam.work (five minutes) on the same
ARP tables and finds:

``claim``    Another MAC address answers for a protected address.
``shared``   One client answers for addresses that belong to other clients.
``blocked``  A switch with ARP inspection dropped forged or unknown ARP packets.

A router may answer for others (proxy ARP, a failover pair), so the MAC addresses of
gateways and managed devices are never reported themselves. Nothing here changes a
device: a person decides.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import secrets
from collections import defaultdict
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, Field, field_validator

import db
import ipam
import platforms
from client_identity import ip_text, mac_text
from db import now, run

LOG = logging.getLogger(__name__)

EVERY = 60  # seconds between two looks at the switch logs
HOUR = 3600
DAY = 86400
ACTIVE = DAY  # a server heard this recently counts as present
KEEP = 30 * DAY  # one that nobody trusts is forgotten after this
SERVERS = 200  # servers kept per site: whoever forges packets cannot fill the table
CLIENTS = 50  # clients named per server
MESSAGES = 5000
QUIET = 1800  # an ARP finding is over when it was not seen for this long
SETTLE = 600  # "shared" must last this long: an address that changed hands looks alike
FORGED = 3  # addresses claimed in blocked packets that make them an attack

KINDS = {
    "claim": "Address claimed by another device",
    "shared": "One device answers for other clients",
    "blocked": "Forged ARP packets blocked",
}
ROLES = {
    "gateway": "Gateway",
    "device": "Managed device",
    "dhcp": "DHCP server",
    "dns": "DNS server",
}

_FIREWALLS = ",".join(f"'{p}'" for p in platforms.REGISTRY if platforms.is_firewall(p))

_MAC = r"(?:[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}|(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2})"
_IP = r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])"
# Only what a DHCP server sends. A client's own messages are dropped for other reasons.
_SERVER = re.compile(
    r"DHCP[_ ]?(?:OFFER|ACK|NAK)\b|blocked DHCP server|server packet|"
    r"unauthori[sz]ed (?:DHCP )?server|rogueDhcpServer|newDhcpServerAlert",
    re.IGNORECASE,
)
_SERVER_BOTH = re.compile(rf"server ip/mac\s+({_IP})/({_MAC})", re.IGNORECASE)
_SERVER_IP = re.compile(
    rf"server(?: ip)?(?: address)?\s*[:=]?\s*({_IP})", re.IGNORECASE
)
_SENDER_MAC = re.compile(
    rf"(?:MAC sa|source mac|src mac|response from|from)\s*[:=]?\s*({_MAC})",
    re.IGNORECASE,
)
_VLAN = re.compile(r"\bvlan\s*[:=]?\s*(?:[\w-]+\[)?(\d{1,4})\b", re.IGNORECASE)
# %SW_DAI-4-DHCP_SNOOPING_DENY: 1 Invalid ARPs (Req) on Gi1/0/3, vlan 10.
# ([sender MAC/sender IP/target MAC/target IP/time])
_INSPECTED = re.compile(rf"\[?({_MAC})/({_IP})/{_MAC}/{_IP}")
_INSPECTED_JUNOS = re.compile(rf"sender ip/mac\s+({_IP})/({_MAC})", re.IGNORECASE)
_TIMES = re.compile(r"\b(\d+) (?:Invalid ARPs|ARP_RE|untrusted DHCP)", re.IGNORECASE)


# ------------------------------------------------------------------ who belongs


def _agents(c, tenant="", site=""):
    """The servers whose own DHCP/DNS agent confirmed the DHCP or DNS role on them."""
    return [
        dict(r, ip=ip_text(r["address"]))
        for r in run(
            c,
            """SELECT id,tenant,site,name,hostname,address,last_seen,paired,scopes,names,
            dhcp_role,dns_role FROM dhcp_servers WHERE paired IS NOT NULL
            AND (dhcp_role IS NOT NULL OR dns_role IS NOT NULL)
            AND (:t='' OR tenant=:t) AND (:s='' OR site=:s) ORDER BY site,name""",
            t=tenant,
            s=site,
        ).mappings()
    ]


def _protected(c, tenant="", site=""):
    """(tenant, site) -> {IP: (role, label)} of the addresses worth impersonating."""
    out: dict[tuple, dict] = defaultdict(dict)
    params = {"t": tenant, "s": site}
    limit = "(:t='' OR tenant=:t) AND (:s='' OR site=:s)"
    for r in run(
        c,
        f"SELECT tenant,site,prefix,name,gateway,found FROM ipam_subnets WHERE hidden=0 AND {limit}",
        **params,
    ):
        ip = ip_text(r.gateway or json.loads(r.found or "{}").get("gateway"))
        if ip:
            out[r.tenant, r.site].setdefault(ip, ("gateway", r.name or r.prefix))
    for r in run(
        c,
        f"SELECT tenant,site,name,address FROM devices WHERE parent IS NULL AND {limit}",
        **params,
    ):
        if ip := ip_text(r.address):
            out[r.tenant, r.site].setdefault(ip, ("device", r.name))
    for r in _agents(c, tenant, site):
        if r["ip"]:
            role = "dhcp" if r["dhcp_role"] else "dns"
            out[r["tenant"], r["site"]].setdefault(r["ip"], (role, r["name"]))
    return out


def _known(c, tenant, site=""):
    """site -> ({IP: label}, {MAC: label}) of what may answer DHCP without being asked
    about: agents and their failover partners, managed devices, firewalls, gateways."""
    ips: dict[str, dict] = defaultdict(dict)
    macs: dict[str, dict] = defaultdict(dict)
    for (_, name), found in _protected(c, tenant, site).items():
        for ip, (role, label) in found.items():
            if role == "dns":  # its agent says that it is no DHCP server
                continue
            ips[name][ip] = f"{ROLES[role]} {label}"
    for r in run(
        c,
        "SELECT site,name,address FROM firewalls WHERE tenant=:t AND (:s='' OR site=:s)",
        t=tenant,
        s=site,
    ):
        if ip := ip_text(r.address):
            ips[r.site].setdefault(ip, f"Firewall {r.name}")
    for r in run(
        c,
        """SELECT d.site,d.name,s.partner FROM dhcp_scopes s JOIN dhcp_servers d ON d.id=s.server
        WHERE s.tenant=:t AND (:s='' OR d.site=:s) AND s.partner IS NOT NULL""",
        t=tenant,
        s=site,
    ):
        if ip := ip_text(r.partner):
            ips[r.site].setdefault(ip, f"Failover partner of {r.name}")
    for r in run(
        c,
        "SELECT site,ip,mac FROM arp_bindings WHERE tenant=:t AND (:s='' OR site=:s)",
        t=tenant,
        s=site,
    ):
        if r.ip in ips[r.site]:
            macs[r.site].setdefault(r.mac, ips[r.site][r.ip])
    return ips, macs


def _bound(c, tenant, site=""):
    return {
        (r.site, r.ip): r.mac
        for r in run(
            c,
            "SELECT site,ip,mac FROM arp_bindings WHERE tenant=:t AND (:s='' OR site=:s)",
            t=tenant,
            s=site,
        )
    }


def _status(row, known, bound):
    """("trusted" | "known" | "unknown", why) for one DHCP server."""
    if row["trusted"]:
        return "trusted", None
    ips, macs = known[0][row["site"]], known[1][row["site"]]
    ip, mac = row["ip"], row["mac"]
    if mac and mac in macs:
        return "known", macs[mac]
    if ip in ips and (not mac or bound.get((row["site"], ip)) in (None, mac)):
        return "known", ips[ip]
    return "unknown", None


# ------------------------------------------------------------------ DHCP servers


def _sources(c, tenant, site):
    return [
        dict(r, evidence=json.loads(r["evidence"]))
        for r in run(
            c,
            "SELECT * FROM dhcp_sources WHERE tenant=:t AND (:s='' OR site=:s)",
            t=tenant,
            s=site,
        ).mappings()
    ]


def _match(rows, ip, mac):
    """The row of this server. The same address with another MAC is another server."""
    for r in rows:
        if mac and r["mac"] == mac:
            return r
    for r in rows:
        if ip and r["ip"] == ip and not (mac and r["mac"]):
            return r
    return None


def _note(c, rows, tenant, site, ip, mac, how, seen, data, place=None):
    """Add one kind of evidence to a server, or keep a new server."""
    row = _match(rows, ip, mac)
    if not row and not ip and not mac:
        ref = "place:{device}:{port}".format(**place)
        row = next((r for r in rows if r["ref"] == ref), None)
    if not row:
        if len(rows) >= SERVERS:
            return None
        row = {
            "id": secrets.token_hex(12),
            "tenant": tenant,
            "site": site,
            "ref": f"{ip or '-'} {mac or '-'}"
            if ip or mac
            else "place:{device}:{port}".format(**place),
            "ip": ip,
            "mac": mac,
            "evidence": {},
            "first_seen": data.get("first") or seen,
            "last_seen": seen,
            "trusted": None,
        }
        if not run(
            c,
            """INSERT INTO dhcp_sources(id,tenant,site,ref,ip,mac,evidence,first_seen,last_seen)
            VALUES(:i,:t,:s,:r,:ip,:mac,'{}',:f,:l) ON CONFLICT(tenant,site,ref) DO NOTHING""",
            i=row["id"],
            t=tenant,
            s=site,
            r=row["ref"],
            ip=ip,
            mac=mac,
            f=row["first_seen"],
            l=seen,
        ).rowcount:
            return None  # another process was first; the next round finds its row
        rows.append(row)
    before = json.dumps(row, sort_keys=True, default=str)
    row["ip"], row["mac"] = row["ip"] or ip, row["mac"] or mac
    row["evidence"][how] = {**data, "seen": seen}
    if place and (place.get("port") or "place" not in row["evidence"]):
        row["evidence"]["place"] = place
    row["first_seen"] = row["first_seen"] or seen
    row["last_seen"] = max(row["last_seen"] or 0, seen)
    if json.dumps(row, sort_keys=True, default=str) != before:
        _save(c, row)
    return row


def _save(c, row):
    run(
        c,
        """UPDATE dhcp_sources SET ip=:ip,mac=:mac,evidence=:e,first_seen=:f,last_seen=:l
        WHERE id=:i""",
        ip=row["ip"],
        mac=row["mac"],
        e=json.dumps(row["evidence"]),
        f=row["first_seen"],
        l=row["last_seen"],
        i=row["id"],
    )


def heard(c, tenant, site, packets, t=None):
    """Client requests relayed by a site connector (client_identity.split)."""
    t = t or now()
    chosen: dict[str, set] = defaultdict(set)
    for p in packets:
        if p.get("server"):
            chosen[p["server"]].add(p["mac"])
    if not chosen:
        return
    rows = _sources(c, tenant, site)
    for ip, macs in chosen.items():
        row = _match(rows, ip, None)
        clients = dict((row or {"evidence": {}})["evidence"].get("requests", {}).get("clients", {}))  # fmt: skip
        clients.update(dict.fromkeys(macs, t))
        newest = sorted(clients.items(), key=lambda x: -x[1])[:CLIENTS]
        kept = {m: at for m, at in newest if at > t - DAY}
        _note(c, rows, tenant, site, ip, None, "requests", t, {"clients": kept})


def parse_server(text):
    """(IP, MAC, VLAN) of the DHCP server a switch complains about, or None."""
    if not _SERVER.search(text):
        return None
    vlan = _VLAN.search(text)
    vlan = int(vlan[1]) if vlan and 1 <= int(vlan[1]) <= 4094 else None
    if both := _SERVER_BOTH.search(text):
        return ip_text(both[1]), mac_text(both[2]), vlan
    mac, ip = _SENDER_MAC.search(text), _SERVER_IP.search(text)
    return ip_text(ip[1]) if ip else None, mac_text(mac[1]) if mac else None, vlan


def parse_arp(text):
    """[(claimed IP, sender MAC)] of the ARP packets a switch dropped."""
    out = [(ip_text(i), mac_text(m)) for m, i in _INSPECTED.findall(text)]
    out += [(ip_text(i), mac_text(m)) for i, m in _INSPECTED_JUNOS.findall(text)]
    return [x for x in out if x[0] and x[1]]


def _messages(c, kind, words, t):
    clause = " OR ".join(f"UPPER(COALESCE(m.tag,'')||' '||m.message) LIKE :w{i}" for i in range(len(words)))  # fmt: skip
    for r in run(
        c,
        f"""SELECT m.tenant,m.site,m.device,m.subject,m.stamp,m.tag,m.message
        FROM syslog_messages m WHERE m.kind=:k AND m.stamp>=:cut AND ({clause})
        ORDER BY m.stamp DESC LIMIT {MESSAGES}""",
        k=kind,
        cut=t - DAY,
        **{f"w{i}": f"%{w}%" for i, w in enumerate(words)},
    ):
        yield r, f"{r.tag or ''} {r.message}"


def _times(text):
    found = _TIMES.search(text)
    return max(1, min(int(found[1]), 100000)) if found else 1


def work(t=None):
    """One look at the DHCP snooping messages of the last 24 hours."""
    import dbfailover

    if dbfailover.mode() != "primary":
        return
    t = t or now()
    servers: dict[tuple, dict] = {}
    with db.engine.connect() as c:
        for r, text in _messages(c, "client_security", ("DHCP",), t):
            found = parse_server(text)
            if not found or not (found[0] or found[1] or r.device):
                continue
            ip, mac, vlan = found
            key = (r.tenant, r.site, ip, mac, None if ip or mac else r.device)
            item = servers.setdefault(
                key,
                {
                    "hits": 0,
                    "first": r.stamp,
                    "seen": r.stamp,
                    "place": {"device": r.device, "port": r.subject, "vlan": vlan},
                },
            )
            item["hits"] += _times(text)
            item["first"] = r.stamp
    held: dict[tuple, list] = {}
    with db.engine.begin() as c:
        for (tenant, site, ip, mac, _), item in servers.items():
            rows = held.get((tenant, site))
            if rows is None:
                rows = held[tenant, site] = _sources(c, tenant, site)
            _note(
                c, rows, tenant, site, ip, mac, "blocked", item["seen"],
                {"hits": item["hits"], "first": item["first"], "device": item["place"]["device"]},
                item["place"],
            )  # fmt: skip
        run(
            c,
            "DELETE FROM dhcp_sources WHERE trusted IS NULL AND COALESCE(last_seen,0)<:cut",
            cut=t - KEEP,
        )


async def worker():
    while True:
        try:
            await asyncio.to_thread(work)
        except Exception:
            LOG.exception("Checking for rogue DHCP servers failed.")
        await asyncio.sleep(EVERY)


def _traffic(c, sites, t):
    """Who sent from the DHCP server port, in firewall logs and flow records."""
    found: dict[tuple, dict] = {}
    for how, sql, cut in (
        (
            "firewall",
            """SELECT f.tenant,f.site,f.name AS via,x.src AS ip,MAX(x.bucket) AS seen
            FROM firewalls f JOIN firewall_flows x ON x.firewall=f.id
            WHERE x.bucket>=:cut AND x.dport=68 AND x.proto='udp'
            GROUP BY f.tenant,f.site,f.name,x.src""",
            t - 1800,
        ),
        (
            # "up" is client to server: 0 is what the server side sent (flow_collector).
            "flows",
            """SELECT e.tenant,e.site,e.address AS via,x.server AS ip,MAX(x.bucket) AS seen
            FROM flow_exporters e JOIN flow_usage x ON x.exporter=e.id
            WHERE x.step=300 AND x.bucket>=:cut AND x.port=67 AND x.proto=17 AND x.up=0
            GROUP BY e.tenant,e.site,e.address,x.server""",
            t - 1200,
        ),
    ):
        for r in run(c, sql, cut=cut):
            ip = ip_text(r.ip)
            if ip and (r.tenant, r.site) in sites and ip != "255.255.255.255":
                found[r.tenant, r.site, ip, how] = {"via": r.via, "seen": r.seen}
    return found


def _complete(c, table, sites, t):
    """Give every server its missing half (IP or MAC) and its switch port, and join two
    rows that turn out to be one server."""
    held = {}
    for (tenant, site, ip, how), item in _traffic(c, sites, t).items():
        rows = held.setdefault((tenant, site), _sources(c, tenant, site))
        _note(c, rows, tenant, site, ip, None, how, item["seen"], {"via": item["via"]})
    for r in run(c, "SELECT DISTINCT tenant,site FROM dhcp_sources").all():
        where = (r.tenant, r.site)
        rows = held.get(where) or _sources(c, *where)
        by_ip, by_mac = {}, {}
        for x in run(
            c,
            "SELECT ip,mac FROM ip_sightings WHERE tenant=:t AND site=:s AND last_seen>=:cut",
            t=r.tenant,
            s=r.site,
            cut=t - DAY,
        ):
            by_ip[x.ip] = x.mac
            by_mac.setdefault(x.mac, x.ip)
        merged: dict[str, dict] = {}
        for row in sorted(rows, key=lambda x: (not x["trusted"], x["first_seen"] or 0)):
            before = json.dumps(row, sort_keys=True, default=str)
            row["mac"] = row["mac"] or by_ip.get(row["ip"])
            row["ip"] = row["ip"] or by_mac.get(row["mac"])
            place = table.locate(*where, row["mac"])
            if place:
                row["evidence"]["place"] = place
            first = merged.setdefault(row["mac"], row) if row["mac"] else row
            if first is not row and first["ip"] in (None, row["ip"]):
                first["evidence"] = {**row["evidence"], **first["evidence"]}
                first["ip"] = first["ip"] or row["ip"]
                stamps = [x["last_seen"] for x in (first, row) if x["last_seen"]]
                first["last_seen"] = max(stamps, default=None)
                run(c, "DELETE FROM dhcp_sources WHERE id=:i", i=row["id"])
                _save(c, first)
            elif json.dumps(row, sort_keys=True, default=str) != before:
                _save(c, row)


# ------------------------------------------------------------------ ARP


class Table:
    """The ARP and MAC tables of one round, filled by ipam._seen."""

    def __init__(self):
        self.macs: dict[tuple, set] = defaultdict(set)  # (tenant, site, IP) -> MACs
        self.ips: dict[tuple, set] = defaultdict(set)  # (tenant, site, MAC) -> IPs
        self.places: dict[tuple, dict] = defaultdict(dict)
        self.crowd: dict[tuple, int] = defaultdict(int)  # MACs per switch port
        # The first of them, for lan_switches: device -> port -> MACs
        self.ports: dict[str, dict] = defaultdict(lambda: defaultdict(set))
        self.wireless: set[tuple] = set()  # (tenant, site, MAC)

    def place(self, row, item, mac):
        port = item.get("port")
        if not row.device or not isinstance(port, str):
            return
        self.crowd[row.device, port] += 1
        if len(self.ports[row.device][port]) < 20:
            self.ports[row.device][port].add(mac)
        places = self.places[row.tenant, row.site, mac]
        if len(places) < 40:
            places[row.device, port] = item.get("vlan")

    def add(self, row, ip, mac, source):
        if source == "firewall":  # a lease, not an answer to ARP
            return
        self.macs[row.tenant, row.site, ip].add(mac)
        self.ips[row.tenant, row.site, mac].add(ip)

    def locate(self, tenant, site, mac):
        """The port a MAC address is on: of all switches that learned it, the port with
        the fewest others. Uplinks carry many."""
        places = self.places.get((tenant, site, mac))
        if not places:
            return None
        device, port = min(places, key=lambda p: (self.crowd[p], p))
        return {
            "device": device,
            "port": port,
            "vlan": places[device, port],
            "others": self.crowd[device, port] - 1,
        }


def compare(c, table, sites, reporting, t):
    """One round of ipam.work: what the ARP tables and ARP messages say."""
    protected = {k: v for k, v in _protected(c).items() if k in sites}
    bindings = _bindings(c, table, protected, t)
    routers: dict[tuple, set] = defaultdict(set)
    for (tenant, site, _), b in bindings.items():
        if b["role"] in ("gateway", "device"):
            routers[tenant, site].add(b["mac"])
    found: dict[tuple, dict] = {}

    def add(kind, where, subject, severity, ip, mac, seen, **detail):
        item = found.setdefault(
            (*where, kind, subject),
            {"severity": severity, "ip": ip, "mac": mac, "seen": seen, "detail": {}},
        )
        item["seen"] = max(item["seen"], seen)
        item["detail"].update({k: v for k, v in detail.items() if v is not None})
        return item

    def claim(where, ip, mac, seen, **detail):
        b = bindings.get((*where, ip))
        role, label = protected[where][ip]
        item = add(
            "claim", where, f"{ip} {mac}", "high", ip, mac, seen,
            role=role, label=label, expected=b["mac"] if b else None, **detail,
        )  # fmt: skip
        own = sorted(table.ips.get((*where, mac), set()) - {ip})
        item["detail"]["own"] = own[:8]
        return item

    from suspicious import VIRTUAL_MAC

    for where, addresses in protected.items():
        for ip in addresses:
            b = bindings.get((*where, ip))
            seen = table.macs.get((*where, ip), set())
            real = {m for m in seen if not VIRTUAL_MAC.match(m)}
            if b:
                real -= {b["mac"]}
            elif len(real) < 2:
                continue
            for mac in real - routers[where]:
                claim(where, ip, mac, t, both=bool(b and b["mac"] in seen))
    _shared(c, table, protected, routers, add, t)
    for r, text in _messages(c, "duplicate_address", ("DUP", "CONFLICT"), t):
        where = (r.tenant, r.site)
        ips = [x for x in map(ip_text, re.findall(_IP, text)) if x]
        mac = next((mac_text(m) for m in re.findall(_MAC, text)), None)
        ip = next((x for x in ips if x in protected.get(where, {})), None)
        if not ip or not mac or VIRTUAL_MAC.match(mac) or mac in routers[where]:
            continue
        b = bindings.get((*where, ip))
        if b and b["mac"] == mac:
            continue
        item = claim(where, ip, mac, r.stamp, logged_by=r.device)
        item["detail"]["times"] = item["detail"].get("times", 0) + 1
    _inspected(c, protected, bindings, claim, add, sites, t)
    for (tenant, site, _, _), item in found.items():
        place = table.locate(tenant, site, item["mac"])
        if place:
            item["detail"]["place"] = place
    _keep(c, found, reporting, t)
    _complete(c, table, sites, t)


def _bindings(c, table, protected, t):
    """The known MAC address of every protected address; new ones are learned."""
    from suspicious import VIRTUAL_MAC

    held = {
        (r["tenant"], r["site"], r["ip"]): dict(r)
        for r in run(c, "SELECT * FROM arp_bindings").mappings()
    }
    routers = {
        (k[0], k[1], b["mac"])
        for k, b in held.items()
        if b["role"] in ("gateway", "device")
    }
    out = {}
    for where, addresses in protected.items():
        for ip, (role, label) in addresses.items():
            key = (*where, ip)
            seen = table.macs.get(key, set())
            b = held.pop(key, None)
            if not b:
                virtual = sorted(m for m in seen if VIRTUAL_MAC.match(m))
                if not virtual and len(seen) != 1:
                    continue  # not seen yet, or two at once: nobody knows who is right
                b = {"mac": (virtual or list(seen))[0], "role": role, "label": label}
                run(
                    c,
                    """INSERT INTO arp_bindings(tenant,site,ip,mac,role,label,learned,last_seen)
                    VALUES(:a,:b,:d,:m,:r,:l,:t,:t)""",
                    m=b["mac"],
                    r=role,
                    l=label,
                    t=t,
                    **dict(zip("abd", key, strict=True)),
                )
                out[key] = b
                continue
            mac = b["mac"]
            # Another managed router took the address over.
            if len(seen) == 1 and (*where, *seen) in routers and mac not in seen:
                (mac,) = seen
            if (
                mac != b["mac"]
                or (role, label) != (b["role"], b["label"])
                or (mac in seen and b["last_seen"] < t - HOUR)
            ):
                run(
                    c,
                    """UPDATE arp_bindings SET mac=:m,role=:r,label=:l,last_seen=:t
                    WHERE tenant=:a AND site=:b AND ip=:d""",
                    m=mac,
                    r=role,
                    l=label,
                    t=t if mac in seen else b["last_seen"],
                    **dict(zip("abd", key, strict=True)),
                )
            out[key] = {**b, "mac": mac, "role": role, "label": label}
    for key in held:  # no longer a gateway, managed device or DHCP server
        run(
            c,
            "DELETE FROM arp_bindings WHERE tenant=:a AND site=:b AND ip=:d",
            **dict(zip("abd", key, strict=True)),
        )
    return out


def _shared(c, table, protected, routers, add, t):
    """A client that answers for other clients: the other half of a man in the middle.

    An old ARP entry of a client that moved on looks similar. So one address is enough
    only when somebody else had it first and is still there; otherwise it takes two."""
    from suspicious import VIRTUAL_MAC

    several = {
        k: ips
        for k, ips in table.ips.items()
        if len(ips) > 1 and k[2] not in routers[k[:2]] and not VIRTUAL_MAC.match(k[2])
    }
    if not several:
        return
    leases = {
        (x["tenant"], x["site"], x["ip"]): x["mac"]
        for x in ipam._leases(c, t, current=True)
    }
    sightings = {
        (r.tenant, r.site, r.ip): r
        for r in run(
            c, "SELECT tenant,site,ip,mac,other,other_seen,since FROM ip_sightings"
        )
    }
    for (tenant, site, mac), ips in several.items():
        taken, sure = {}, False
        for ip in ips:
            if ip in protected.get((tenant, site), {}):
                continue  # a "claim"
            key = (tenant, site, ip)
            s = sightings.get(key)
            owner = leases.get(key)
            if s and s.mac != mac:
                taken[ip], sure = s.mac, True
            elif s and s.other and s.other == owner and s.since - (s.other_seen or 0) < HOUR:  # fmt: skip
                taken[ip], sure = owner, True
            elif owner and owner != mac:
                taken[ip] = owner
        if len(taken) >= (1 if sure else 2):
            add(
                "shared", (tenant, site), mac, "medium", None, mac, t,
                taken=[[ip, taken[ip]] for ip in sorted(taken)[:12]],
                count=len(taken), own=sorted(ips - set(taken))[:8],
            )  # fmt: skip


def _inspected(c, protected, bindings, claim, add, sites, t):
    """ARP packets that switches dropped (dynamic ARP inspection)."""
    dropped: dict[tuple, dict] = {}
    for r, text in _messages(c, "client_security", ("DAI", "ARP"), t):
        where = (r.tenant, r.site)
        if where not in sites:
            continue
        for ip, mac in parse_arp(text):
            b = bindings.get((*where, ip))
            if ip in protected.get(where, {}):
                if b and b["mac"] == mac:
                    continue
                item = claim(where, ip, mac, r.stamp, blocked=True, logged_by=r.device)
                item["detail"]["times"] = item["detail"].get("times", 0) + _times(text)
                item["detail"].setdefault("place", {"device": r.device, "port": r.subject})  # fmt: skip
                continue
            x = dropped.setdefault(
                (where, mac),
                {"ips": set(), "times": 0, "seen": r.stamp, "by": r.device, "port": r.subject},
            )  # fmt: skip
            x["times"] += _times(text)
            if len(x["ips"]) < 100:
                x["ips"].add(ip)
    for (where, mac), x in dropped.items():
        # One address: usually a client with a typed-in address that has no lease.
        severity = "high" if len(x["ips"]) >= FORGED else "low"
        add(
            "blocked", where, mac, severity, None, mac, x["seen"],
            addresses=sorted(x["ips"])[:12], count=len(x["ips"]), times=x["times"],
            blocked=True, logged_by=x["by"], place={"device": x["by"], "port": x["port"]},
        )  # fmt: skip


def _keep(c, found, reporting, t):
    held = {
        (r["tenant"], r["site"], r["kind"], r["subject"]): r
        for r in run(c, "SELECT * FROM arp_threats").mappings()
    }
    for key, item in found.items():
        row = held.get(key)
        fresh = not row or (row["closed"] and item["seen"] > row["closed"])
        if row and row["closed"] and not fresh:
            continue
        run(
            c,
            """INSERT INTO arp_threats(id,tenant,site,kind,subject,severity,ip,mac,detail,first_seen,last_seen)
            VALUES(:id,:a,:b,:d,:e,:sev,:ip,:mac,:detail,:first,:seen)
            ON CONFLICT(tenant,site,kind,subject) DO UPDATE SET severity=excluded.severity,
            detail=excluded.detail,first_seen=excluded.first_seen,last_seen=excluded.last_seen,closed=NULL""",
            id=secrets.token_hex(12),
            sev=item["severity"],
            ip=item["ip"],
            mac=item["mac"],
            detail=json.dumps(item["detail"]),
            first=item["seen"] if fresh else row["first_seen"],
            seen=item["seen"],
            **dict(zip("abde", key, strict=True)),
        )
    for key, row in held.items():
        if row["closed"] or key in found:
            continue
        # Without a report from the site nobody can say that it is over.
        if key[:2] not in reporting and row["last_seen"] > t - DAY:
            continue
        if row["last_seen"] < t - QUIET:
            run(c, "UPDATE arp_threats SET closed=:t WHERE id=:i", t=t, i=row["id"])
    run(
        c,
        "DELETE FROM arp_threats WHERE closed<:cut AND ignored IS NULL",
        cut=t - 7 * DAY,
    )


def settled(row) -> bool:
    return row["kind"] != "shared" or row["last_seen"] - row["first_seen"] >= SETTLE


# ------------------------------------------------------------------ alerts (alerts.py)


def _where_words(place, names):
    if not place or not place.get("device"):
        return ""
    return (
        f", {names.get(place['device'], 'a switch')} {place.get('port') or ''}".rstrip()
    )


def alerts(c, tenant, site):
    """key, label, down, words for each server and ARP finding of a site."""
    names = {
        r.id: r.name
        for r in run(
            c,
            "SELECT id,name FROM devices WHERE tenant=:t AND site=:s",
            t=tenant,
            s=site,
        )
    }
    known, bound, t = _known(c, tenant, site), _bound(c, tenant, site), now()
    for r in _sources(c, tenant, site):
        if not r["last_seen"]:
            continue
        down = _status(r, known, bound)[0] == "unknown" and r["last_seen"] > t - ACTIVE
        yield (
            f"dhcp/{r['id']}",
            f"Unknown DHCP server {r['ip'] or r['mac'] or ''}".rstrip(),
            down,
            (
                f" · answers clients{_where_words(r['evidence'].get('place'), names)}"
                if set(r["evidence"]) - {"blocked", "place"}
                else f" · blocked by a switch{_where_words(r['evidence'].get('place'), names)}",
                " · trusted or no longer seen",
            ),
        )
    for r in run(
        c, "SELECT * FROM arp_threats WHERE tenant=:t AND site=:s", t=tenant, s=site
    ).mappings():
        if r["severity"] == "low":
            continue
        d = json.loads(r["detail"])
        subject = (
            f"{ROLES[d['role']]} address {r['ip']}"
            if r["kind"] == "claim"
            else r["mac"]
        )
        yield (
            f"arp/{r['id']}",
            f"Possible ARP spoofing: {subject}",
            r["closed"] is None and r["ignored"] is None and settled(r),
            (
                f" · {KINDS[r['kind']].lower()}"
                + (f" ({r['mac']})" if r["kind"] == "claim" else "")
                + _where_words(d.get("place"), names),
                " · over",
            ),
        )
    import lan_switches

    yield from lan_switches.alerts(c, tenant, site, names)


# ------------------------------------------------------------------ reading


def _place(place, devices):
    d = devices.get((place or {}).get("device"))
    if not d:
        return None
    return {
        "device": d.id,
        "name": d.name,
        "port": place.get("port"),
        "vlan": place.get("vlan"),
        "others": place.get("others"),
    }


def overview(user, site=""):
    """DHCP servers, ARP findings and protected addresses of a site or of all sites."""
    params = ipam._user(user, site)
    site = params["site"] or params["scope"]
    tenant, admin, t = params["tenant"], user["role"] == "admin", now()
    mask = lambda mac: ipam._mask(mac, admin)
    with db.engine.connect() as c:
        devices = {
            r.id: r
            for r in run(
                c,
                "SELECT id,name FROM devices WHERE tenant=:t AND (:s='' OR site=:s)",
                t=tenant,
                s=site,
            )
        }
        name = lambda uid: devices[uid].name if uid in devices else None
        known, bound = _known(c, tenant, site), _bound(c, tenant, site)
        servers = []
        for r in _sources(c, tenant, site):
            e = r["evidence"]
            status, why = _status(r, known, bound)
            clients = e.get("requests", {}).get("clients", {})
            servers.append(
                {
                    **{k: r[k] for k in ("id", "site", "ip", "first_seen", "last_seen", "trusted", "trusted_by", "note")},
                    "mac": mask(r["mac"]),
                    "status": status,
                    "why": why,
                    "active": bool(r["last_seen"] and r["last_seen"] > t - ACTIVE),
                    "place": _place(e.get("place"), devices),
                    "clients": sum(1 for at in clients.values() if at > t - DAY),
                    "offers": {k: e["box"].get(k) for k in ("via", "vlan", "router", "dns")}
                    if "box" in e
                    else None,
                    "blocked": {
                        "times": e["blocked"]["hits"],
                        "by": name(e["blocked"].get("device")),
                        "seen": e["blocked"]["seen"],
                    }
                    if "blocked" in e
                    else None,
                    "heard": [k for k in ("box", "requests", "firewall", "flows") if k in e],
                }
            )  # fmt: skip
        threats = []
        for r in run(
            c,
            """SELECT * FROM arp_threats WHERE tenant=:t AND (:s='' OR site=:s)
            AND closed IS NULL ORDER BY last_seen DESC""",
            t=tenant,
            s=site,
        ).mappings():
            if not settled(r):
                continue
            d = json.loads(r["detail"])
            threats.append(
                {
                    **{k: r[k] for k in ("id", "site", "kind", "severity", "ip", "first_seen", "last_seen", "ignored", "ignored_by")},
                    "title": KINDS[r["kind"]],
                    "mac": mask(r["mac"]),
                    "place": _place(d.get("place"), devices),
                    "expected": mask(d.get("expected")),
                    "taken": [[ip, mask(m)] for ip, m in d.get("taken") or []],
                    "logged_by": name(d.get("logged_by")),
                    **{k: d.get(k) for k in ("role", "label", "own", "both", "count", "addresses", "times", "blocked")},
                }
            )  # fmt: skip
        protected = [
            {
                **{k: r[k] for k in ("site", "ip", "role", "label", "learned", "last_seen", "actor")},
                "mac": mask(r["mac"]),
            }
            for r in run(
                c,
                """SELECT * FROM arp_bindings WHERE tenant=:t AND (:s='' OR site=:s)
                ORDER BY site,role DESC,ip""",
                t=tenant,
                s=site,
            ).mappings()
        ]  # fmt: skip
        waiting = sum(len(v) for v in _protected(c, tenant, site).values()) - len(
            protected
        )
        coverage = _coverage(c, tenant, site, t)
        dns = _with_agents(c, tenant, site, servers, bound, devices, mask, t)
        import lan_box
        import lan_switches

        spot = lambda p: _place(p, devices)
        switches = lan_switches.overview(c, tenant, site, spot, mask, t)
        boxes, vlans = lan_box.boxes(c, tenant, site, t), lan_box.coverage(c, tenant, site, t)  # fmt: skip
        quiet = lan_box.quiet(c, tenant, site)
    coverage["boxes"] = sum(1 for b in boxes if b["code"] == "listening")
    order = {"unknown": 0, "trusted": 1, "known": 2}
    servers.sort(key=lambda s: (order[s["status"]], not s["active"], -(s["last_seen"] or 0)))  # fmt: skip
    return {
        "generated": t,
        "servers": servers,
        "dns": dns,
        "threats": threats,
        "protected": protected[:1000],
        "protected_total": len(protected),
        "waiting": max(0, waiting),
        "coverage": coverage,
        "switches": switches,
        "boxes": boxes,
        "vlans": vlans,
        "quiet": quiet,
        "counts": {
            "switches": sum(1 for s in switches if s["status"] == "unknown" and s["active"]),
            "servers": sum(1 for s in servers if s["status"] == "unknown" and s["active"]),
            "arp": sum(1 for x in threats if not x["ignored"] and x["severity"] != "low"),
        },
    }  # fmt: skip


def _with_agents(c, tenant, site, servers, bound, devices, mask, t):
    """Add the DHCP servers that only their agent named to the list, mark the ones that
    were heard too, and return the DNS servers."""
    dns = []
    for a in _agents(c, tenant, site):
        mac = bound.get((a["site"], a["ip"]))
        place = mac and (
            run(
                c,
                """SELECT device,port,vlan FROM client_places WHERE tenant=:t AND site=:s
                AND mac=:m AND last_seen>=:cut ORDER BY last_seen DESC LIMIT 1""",
                t=tenant,
                s=a["site"],
                m=mac,
                cut=t - DAY,
            )
            .mappings()
            .first()
        )
        item = {
            "id": f"agent:{a['id']}",
            "site": a["site"],
            "ip": a["ip"],
            "mac": mask(mac),
            "last_seen": a["last_seen"],
            "place": _place(place, devices),
        }
        agent = {
            "name": a["name"],
            "current": bool(a["last_seen"] and a["last_seen"] > t - 900),
        }
        if a["dns_role"]:
            dns.append({**item, "agent": agent, "names": a["names"]})
        if not a["dhcp_role"]:
            continue
        agent["scopes"] = len(json.loads(a["scopes"] or "[]"))
        heard = next(
            (
                s
                for s in servers
                if a["ip"]
                and (s["site"], s["ip"]) == (a["site"], a["ip"])
                and s["status"] != "unknown"
            ),
            None,
        )
        if heard:
            heard["agent"] = agent
            heard["last_seen"] = max(heard["last_seen"] or 0, a["last_seen"] or 0)
            heard["active"] = heard["last_seen"] > t - ACTIVE
            continue
        servers.append(
            {
                **item,
                "status": "known",
                "why": f"{ROLES['dhcp']} {a['name']}",
                "agent": agent,
                "active": bool(a["last_seen"] and a["last_seen"] > t - ACTIVE),
                "first_seen": a["paired"],
                "trusted": None,
                "trusted_by": None,
                "note": None,
                "clients": 0,
                "blocked": None,
                "offers": None,
                "heard": [],
            }
        )
    return dns


def _coverage(c, tenant, site, t):
    """How many sources of each kind report now, so that silence is not mistaken for
    safety."""

    def count(sql, cut):
        return run(c, sql, t=tenant, s=site, cut=cut).scalar() or 0

    own = "tenant=:t AND (:s='' OR site=:s)"
    return {
        "arp": count(
            f"""SELECT COUNT(*) FROM ip_sightings WHERE {own} AND source IN ('wired','wireless')
            AND last_seen>=:cut""",
            t - HOUR,
        ),
        "logs": count(
            # A firewall has no DHCP snooping. Its syslog counts below.
            f"""SELECT COUNT(*) FROM devices d WHERE {own}
            AND platform NOT IN ({_FIREWALLS}) AND EXISTS(
            SELECT 1 FROM syslog_messages m WHERE m.device=d.id AND m.stamp>=:cut)""",
            t - 7 * DAY,
        ),
        "requests": count(
            f"SELECT COUNT(*) FROM client_identities WHERE {own} AND prl IS NOT NULL AND last_seen>=:cut",
            t - DAY,
        ),
        "firewalls": count(
            f"SELECT COUNT(*) FROM firewalls WHERE {own} AND last_seen>=:cut", t - DAY
        ),
        "flows": count(
            f"SELECT COUNT(*) FROM flow_exporters WHERE {own} AND last_seen>=:cut",
            t - DAY,
        ),
        "agents": count(
            f"""SELECT COUNT(*) FROM dhcp_servers WHERE {own} AND paired IS NOT NULL
            AND dhcp_role IS NOT NULL AND last_seen>=:cut""",
            t - 900,
        ),
    }


# ------------------------------------------------------------------ changes


class Trusted(BaseModel):
    site: str = Field(min_length=1, max_length=80)
    ip: str = Field(min_length=7, max_length=45)
    note: str = Field(default="", max_length=200)

    @field_validator("ip")
    @classmethod
    def _ip(cls, value):
        if not ip_text(value):
            raise ValueError("Write the server's address like 10.1.2.3")
        return ip_text(value)


class Decision(BaseModel):
    trusted: bool
    note: str = Field(default="", max_length=200)


class ArpDecision(BaseModel):
    action: Literal["accept", "ignore", "watch"]


def _own(c, user, table, uid):
    """The row, when this administrator may decide about it."""
    from tenancy import require_admin

    require_admin(user)
    row = (
        run(
            c,
            f"""SELECT * FROM {table} WHERE id=:i AND tenant=:t AND (:s='' OR site=:s)""",
            i=uid,
            t=user["tenant"],
            s=user["scope"] or "",
        )
        .mappings()
        .first()
    )
    if not row:
        raise HTTPException(404, "That entry is gone")
    return row


def trust_new(user, data: Trusted):
    """Trust a server before it was ever heard."""
    from tenancy import audit

    with db.engine.begin() as c:
        ipam._change(c, user, data.site)
        rows = _sources(c, user["tenant"], data.site)
        same = [r for r in rows if r["ip"] == data.ip]
        if len(same) > 1:
            raise HTTPException(
                409, "Two servers use that address. Trust the right one in the list"
            )
        uid = same[0]["id"] if same else secrets.token_hex(12)
        if not same:
            run(
                c,
                """INSERT INTO dhcp_sources(id,tenant,site,ref,ip,evidence)
                VALUES(:i,:t,:s,:r,:ip,'{}')""",
                i=uid,
                t=user["tenant"],
                s=data.site,
                r=f"{data.ip} -",
                ip=data.ip,
            )
        _trust(c, user, uid, True, data.note)
        audit(c, user, "trust DHCP server", data.ip, data.site)
    return {"id": uid}


def _trust(c, user, uid, on, note):
    run(
        c,
        "UPDATE dhcp_sources SET trusted=:n,trusted_by=:a,note=:x WHERE id=:i",
        n=now() if on else None,
        a=user["name"] if on else None,
        x=ipam._words(note, 200) if on else None,
        i=uid,
    )


def trust(user, uid, data: Decision):
    from tenancy import audit

    with db.engine.begin() as c:
        row = _own(c, user, "dhcp_sources", uid)
        if not data.trusted and not row["last_seen"]:  # only ever typed in
            run(c, "DELETE FROM dhcp_sources WHERE id=:i", i=uid)
        else:
            _trust(c, user, uid, data.trusted, data.note)
        audit(
            c,
            user,
            "trust DHCP server" if data.trusted else "stop trusting DHCP server",
            row["ip"] or row["mac"] or "unnamed",
            row["site"],
        )
    return True


def decide(user, uid, data: ArpDecision):
    """Take the new MAC address as the right one, or stop showing a finding."""
    from tenancy import audit

    with db.engine.begin() as c:
        row = _own(c, user, "arp_threats", uid)
        if data.action == "accept":
            if row["kind"] != "claim":
                raise HTTPException(422, "Only a claimed address has a right owner")
            d = json.loads(row["detail"])
            t = now()
            run(
                c,
                """INSERT INTO arp_bindings(tenant,site,ip,mac,role,label,learned,last_seen,actor)
                VALUES(:t,:s,:ip,:m,:r,:l,:n,:n,:a) ON CONFLICT(tenant,site,ip) DO UPDATE SET
                mac=excluded.mac,learned=excluded.learned,last_seen=excluded.last_seen,actor=excluded.actor""",
                t=row["tenant"],
                s=row["site"],
                ip=row["ip"],
                m=row["mac"],
                r=d["role"],
                l=d["label"],
                n=t,
                a=user["name"],
            )
            run(c, "UPDATE arp_threats SET closed=:n WHERE id=:i", n=t, i=uid)
        else:
            on = data.action == "ignore"
            run(
                c,
                "UPDATE arp_threats SET ignored=:n,ignored_by=:a WHERE id=:i",
                n=now() if on else None,
                a=user["name"] if on else None,
                i=uid,
            )
        audit(
            c,
            user,
            {
                "accept": "accept new MAC address",
                "ignore": "ignore ARP finding",
                "watch": "watch ARP finding again",
            }[data.action],
            f"{row['ip'] or row['mac']} · {KINDS[row['kind']]}",
            row["site"],
        )
    return True
