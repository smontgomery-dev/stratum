"""Segmentation check (Security › Segmentation): can the guest, camera and phone networks
of a site reach its servers, and which rules would close the gaps.

Everything comes from what Stratum already reads. Nothing here contacts or changes a device.

- Networks: the subnets of Network › IP addresses, and those a UniFi or Meraki site lists.
  What each is for is guessed from its name and its devices, and a person can say it.
- The way between two networks: the routing tables, from the gateway of the first network,
  over other routers of the site, to the second one.
- What is let through on the way: FortiGate policies (firewall_rules.py) and the access
  lists in the newest configuration backup of a switch (acl.py).
- Proof: connections in flow records that got an answer.

"Blocked" and "open" are said only when every device on the way could be read. Otherwise the
answer is "not known", with what is missing. A rule that depends on something Stratum cannot
settle (a user, a schedule, a domain name) makes the answer "partly", never "blocked".
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import threading
from collections import defaultdict

from cryptography.fernet import InvalidToken
from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

import acl
import backups
import db
import firewall_rules
import flow_analysis
import impact
import impact_scope
import ipam
import mac_vendors
import platforms
import routing
from db import now, run

HOUR, DAY = 3600, 86400
ROUTES_KEPT = 2 * DAY  # An older routing table says nothing about today.
SEEN = 7 * DAY  # Devices of a network.
FLOW_ROWS = 20000
HOPS = 6
PROBES = 600  # Port ranges that are told apart on one way.
SHOWN = 12  # Port ranges and connections sent to the browser.
KEEPS = 40
LIVE = 60  # Seconds the summary for the menu is kept.

ROLES = {
    "office": "Office",
    "remote": "Remote access (VPN)",
    "guest": "Guests",
    "server": "Servers",
    "application": "Applications",
    "database": "Databases",
    "storage": "Storage and backup",
    "management": "Network management",
    "camera": "Cameras",
    "phone": "Phones",
    "iot": "Other devices",
    "industrial": "Industrial systems",
    "payment": "Payment terminals",
    "dmz": "DMZ",
    "untrusted": "Untrusted",
    "quarantine": "Quarantine",
    "lab": "Test and lab",
    "transit": "Transit",
    "other": "Something else",
}
# The same, as the list on the page shows them.
GROUPS = (
    ("People", ("office", "remote", "guest")),
    ("Servers", ("server", "application", "database", "storage", "management")),
    ("Devices", ("camera", "phone", "iot", "industrial", "payment")),
    ("Kept apart", ("dmz", "untrusted", "quarantine", "lab")),
    ("Other", ("transit", "other")),
)
CORE = ("server", "application", "database", "storage", "management")
PEOPLE = ("office", "remote")
SPECIAL = ("industrial", "payment")  # Devices that are protected from the others too.
# What each kind of network should not reach. One that is not here is not checked: office
# and VPN users need servers, and a transit network only carries the traffic of others.
LIMITS = {
    "quarantine": tuple(r for r in ROLES if r not in ("quarantine", "transit")),
    "untrusted": (*CORE, *PEOPLE, *SPECIAL, "camera", "phone", "iot", "lab"),
    "guest": (*CORE, *PEOPLE, *SPECIAL, "lab"),
    "dmz": (*CORE, *PEOPLE, *SPECIAL, "camera", "phone", "iot", "lab"),
    "camera": (*CORE, *SPECIAL),
    "phone": (*CORE, *SPECIAL),
    "iot": (*CORE, *SPECIAL),
    "industrial": (*CORE, *PEOPLE, "payment"),
    "payment": (*CORE, *PEOPLE, "industrial", "lab"),
    "lab": (*CORE, *SPECIAL),
    "office": ("payment",),
    "remote": ("payment",),
}
STRANGERS = ("quarantine", "untrusted", "guest")  # Nothing inside is meant for these.
# The first pattern that fits the name of a network, in this order.
WORDS = (
    ("quarantine", r"quarantined?|remediation"),
    ("guest", r"guests?|gasten?|gaeste|visitors?|byod|hotspot|public wi ?fi"),
    ("untrusted", r"untrust(?:ed)?"),
    ("dmz", r"dmz\d*|perimeter|extranet"),
    ("payment", r"pos|pci(?: dss)?|payments?|card ?holders?|cash registers?"),
    ("camera", r"cameras?|cams?|cctv|nvr|surveillance|ipcams?"),
    ("phone", r"voice|voip|phones?|telephony|telefon(?:ie|y)?|sip|pbx"),
    ("industrial", r"ot|scada|plcs?|ics|industrial|bms"),
    ("lab", r"labs?|test(?:ing)?|dev|development|staging|sandbox|qa|uat"),
    ("transit", r"transit|p2p|point to point|uplinks?|interconnect|wan\d*|peering"),
    ("management", r"mgmt|management|oob|out of band|network devices"),
    ("database", r"databases?|dbs?|sql|oracle"),
    ("storage", r"storage|san|nas|iscsi|nfs|backups?"),
    ("application", r"applications?|apps?"),
    ("server", r"servers?|srv|data ?cent(?:er|re)|hypervisors?|vmware|esxi"),
    ("iot", r"iot|printers?|building|hvac|sensors?|smart|media|signage|things"),
    ("remote", r"vpn|remote (?:access|users?)|anyconnect|globalprotect"),
    ("office", r"users?|staff|office|corp(?:orate)?|clients?|workstations?|employees|desktops?"),
)  # fmt: skip
CAMERAS = re.compile(
    r"(?i)\b(?:axis\b|hikvision|dahua|hanwha|verkada|avigilon|reolink|mobotix|vivotek"
    r"|amcrest|uniview|lorex|foscam|geovision|arecont|pelco|milesight)"
)
# Ports only a server answers on. Printers and cameras have web pages, so those do not count.
SERVES = {
    25,
    53,
    88,
    135,
    139,
    143,
    389,
    445,
    636,
    993,
    1433,
    1521,
    3268,
    3306,
    3389,
    5432,
}
# What a separated network may still need from a server.
NEEDS = {("tcp", 53): "DNS", ("udp", 53): "DNS", ("udp", 67): "DHCP", ("udp", 68): "DHCP", ("udp", 123): "NTP"}  # fmt: skip
CALLS = {("udp", 5060): "SIP", ("tcp", 5060): "SIP", ("tcp", 5061): "SIP TLS", ("udp", 69): "TFTP"}  # fmt: skip
WEB = {80, 443, 8080, 8443}
STATES = ("open", "partly", "needed", "blocked", "unknown")
ALL = (0, 2**32 - 1)
CISCO = {"ios", "iosxe", "nxos", "eos", "os10", "aoscx"}
RANK = {"high": 0, "medium": 1, "low": 2, None: 3}


# ------------------------------------------------------------------ rules of any device


class Rule:
    """One rule as address numbers and ports. ``sure`` is False when it also depends on
    something else, so whether it matches is not certain."""

    __slots__ = ("allow", "dst", "ports", "ref", "src", "sure")

    def __init__(self, allow, src, dst, ports, sure, ref):
        self.allow, self.src, self.dst = allow, src, dst
        self.ports, self.sure, self.ref = ports, sure, ref  # ports None: everything

    def serves(self, protocol, port):
        return self.ports is None or any(
            p == protocol and (port is None or low <= port <= high)
            for p, low, high in self.ports
        )


def _fit(spans, wanted):
    """2 when wanted lies in the spans, 1 when it overlaps them, else 0."""
    if firewall_rules.inside([wanted], spans):
        return 2
    return int(any(low <= wanted[1] and high >= wanted[0] for low, high in spans))


def _span(net):
    return int(net.network_address), int(net.broadcast_address)


class Filter:
    """The rules traffic meets at one device in one direction. What none allows is blocked."""

    def __init__(self, kind, device, rules, **more):
        self.kind, self.device, self.rules = kind, device, rules
        self.more = more

    def between(self, source, target):
        """The rules that can match anything between two networks."""
        a, b = _span(source), _span(target)
        out = []
        for r in self.rules:
            fits = _fit(r.src, a), _fit(r.dst, b)
            if all(fits):
                out.append((r, r.sure and fits == (2, 2)))
        return out


def _judge(near, protocol, port):
    """(state, whether nearly everything passes, the allowing rules met) of one port."""
    maybe: set = set()
    met = []
    for r, whole in near:
        if not r.serves(protocol, port):
            continue
        if r.allow:
            met.append(r)
        if whole:
            state = r.allow if maybe <= {r.allow} else None
            return state, r.allow, met
        maybe.add(r.allow)
    return (None if True in maybe else False), False, met


def _complement(spans):
    out, at = [], 0
    for low, high in spans:
        if low > at:
            out.append((at, low - 1))
        at = high + 1
    if at <= ALL[1]:
        out.append((at, ALL[1]))
    return out


class Policies:
    """The policies of one FortiGate."""

    def __init__(self, device, data, stamp):
        self.device, self.data, self.stamp = device, data, stamp
        self.book = firewall_rules.Rules(data)
        self.zones = data.get("zones")

    def names(self, port):
        """The interface and the zones it is in: a policy can name either."""
        return {port} | {z["name"] for z in self.zones or () if port in z["members"]}

    def named(self, port):
        """What a new policy has to name: an interface in a zone cannot be used itself."""
        return next((z["name"] for z in self.zones or () if port in z["members"]), port)

    def vdom(self, ways):
        held = {r["vdom"] for r in self.data["rules"]}
        if len(held) < 2:
            return next(iter(held), "root")
        near = {
            r["vdom"]
            for r in self.data["rules"]
            if ways & set(r["srcintf"]) or ways & set(r["dstintf"])
        }
        return next(iter(near)) if len(near) == 1 else None

    def _side(self, rule, key):
        """(spans, sure) of one end, or None when it cannot be a network of the site."""
        cloud = rule["isdb_" + key]
        if cloud:
            # Fortinet's own lists hold public addresses.
            custom = any(n.startswith(("custom", "dynamic", "unknown")) for n in cloud)
            return ([ALL], False) if custom else None
        if not rule[key]:
            return None  # IPv6 only
        reach = self.book.end(rule, key)
        abroad = {
            name
            for name in reach.names
            if (self.book.objects.get((rule["vdom"], 4, name)) or {}).get("type")
            == "geography"
        }
        other = reach.names - abroad
        if key in rule["negated"]:
            return ([ALL], False) if other else (_complement(reach.spans), True)
        if other:
            return [ALL], False
        return (reach.spans, True) if reach.spans else None

    def _ports(self, rule):
        if rule["isdb_dst"]:
            return None, True
        offer = self.book.offer(rule["vdom"], rule["service"])
        if offer.full:
            return None, "service" not in rule["negated"]
        if offer.names or "service" in rule["negated"]:
            return None, False
        out = []
        for kind, spans in offer.spans.items():
            if kind == "ip":
                for name in ("tcp", "udp", "icmp"):
                    number = firewall_rules.NUMBERS[name]
                    if any(low <= number <= high for low, high in spans):
                        out.append((name, 0, 65535))
            else:
                out += [(kind, low, high) for low, high in spans]
        return out, True

    def between(self, port_in, port_out):
        """The Filter from one interface to another, or why there is none."""
        ways_in, ways_out = self.names(port_in), self.names(port_out)
        vdom = self.vdom(ways_in | ways_out)
        if vdom is None:
            return "vdom"
        if vdom in self.data["policy_mode"]:
            return "mode"
        rules = []
        for z in self.zones or ():
            if z["open"] and {port_in, port_out} <= set(z["members"]):
                ref: dict = {
                    "text": f"Zone {z['name']} lets its interfaces talk to each other"
                }
                rules.append(Rule(True, [ALL], [ALL], None, True, ref))
        foreign = False
        for r in self.data["rules"]:
            if not r["enabled"] or r["vdom"] != vdom or r["action"] == "other":
                continue
            if not all(
                "any" in r[k] or ways & set(r[k])
                for k, ways in (("srcintf", ways_in), ("dstintf", ways_out))
            ):
                # Before zones were read, a policy can name one that holds the interface.
                foreign |= self.zones is None and r["action"] == "accept"
                continue
            src, dst = self._side(r, "src"), self._side(r, "dst")
            if not src or not dst:
                continue
            ports, exact = self._ports(r)
            sure = (
                src[1]
                and dst[1]
                and exact
                and r["whole"]
                and r["schedule"] == "always"
                and not r["who"]
                and not r["extras"]
            )
            ref = {
                "rule": r["id"],
                "name": r["name"],
                "key": firewall_rules.key_of(r),
                "users": bool(r["who"]),
            }
            rules.append(
                Rule(r["action"] == "accept", src[0], dst[0], ports, sure, ref)
            )
        known = {
            n for r in self.data["rules"] for k in ("srcintf", "dstintf") for n in r[k]
        }
        if foreign and not {port_in, port_out} <= known:
            return "zones"
        return Filter(
            "firewall",
            self.device,
            rules,
            vdom=vdom,
            port_in=self.named(port_in),
            port_out=self.named(port_out),
            policies=self,
        )


_parsed: dict[str, tuple | None] = {}


def _lists(c, version, platform):
    """The IPv4 access lists of one configuration backup, or None when it can't be read.
    A backup never changes, so its lists are kept in memory. The configuration is not."""
    if version not in _parsed:
        held = run(
            c, "SELECT encrypted FROM config_versions WHERE id=:v", v=version
        ).scalar()
        try:
            found = acl.parse(platform, backups.text_of(held))
        except (InvalidToken, ValueError, TypeError, KeyError, AttributeError):
            found = None
        if len(_parsed) > 1000:
            _parsed.clear()
        _parsed[version] = (
            None if found is None else tuple(a for a in found if a.family == "ipv4")
        )
    return _parsed[version]


def _place(name):
    """One spelling of an interface in a routing table and in a configuration."""
    vlan = impact_scope.vlan_of(name) or impact_scope.vlan_of(
        re.sub(r"(?i)^(?:interface ?)?vlan ?", "vlan ", str(name or ""))
    )
    return f"vlan{vlan}" if vlan else impact.port_key(name)


def _entries(found):
    """An access list as Rules."""
    out = []
    for r in found.rules:
        if r.action not in ("permit", "deny") or r.established:
            continue  # A remark, or answers only.
        sure = not r.partial and not r.source_ports and not r.icmp_type
        ends = []
        for listed in (r.sources, r.destinations):
            spans = []
            for text in listed:
                try:
                    spans.append(_span(ipaddress.IPv4Network(text, strict=False)))
                except ValueError:
                    spans, sure = [ALL], False
                    break
            ends.append(firewall_rules.merged(spans) if spans else [ALL])
        ports: list | None = None
        if r.protocol not in ("ip", "any", ""):
            if r.protocol not in ("tcp", "udp", "icmp"):
                if not r.partial:
                    continue  # Another protocol.
            else:
                ports = []
                for p in r.destination_ports or [None]:
                    held = p.bounds() if p else (0, 65535)
                    if held is None:  # "not equal"
                        held, sure = (0, 65535), False
                    ports.append((r.protocol, *held))
        ref = {"text": f"{found.name}, entry {r.seq}" if r.seq else found.name}
        out.append(
            Rule(
                r.action == "permit",
                ends[0],
                ends[1],
                ports,
                sure,
                {**ref, "seq": r.seq, "list": found.name},
            )
        )
    return out


# ------------------------------------------------------------------ one site


class Room:
    """A network of the site and what it is for."""

    def __init__(self, prefix):
        self.prefix = prefix
        self.vlan = self.name = self.gateway = self.role = self.how = None
        self.guess: str | None = None
        self.servers: dict[str, str] = {}
        self.kinds: dict[str, int] = defaultdict(int)
        self.devices = 0

    def label(self):
        first = f"VLAN {self.vlan}" if self.vlan else str(self.prefix)
        return f"{self.name} ({first})" if self.name else first

    def public(self):
        return {
            "prefix": str(self.prefix),
            "vlan": self.vlan,
            "name": self.name,
            "label": self.label(),
            "role": self.role,
            "guess": self.guess,
            "how": self.how,
            "devices": self.devices,
            "servers": [
                {"ip": ip, "what": what}
                for ip, what in sorted(
                    self.servers.items(), key=lambda x: ipaddress.IPv4Address(x[0])
                )[:SHOWN]
            ],
            "server_count": len(self.servers),
        }


def role_of(name):
    """What the name of a network says it is for, or None."""
    text = " ".join(
        re.findall(r"[a-z]+|\d+", str(name or "").lower().replace("wi-fi", "wifi"))
    )
    return next((r for r, w in WORDS if re.search(rf"\b(?:{w})\b", text)), None)


class Site:
    def __init__(self, c, tenant, name):
        self.tenant, self.name, self.t = tenant, name, now()
        self.where = {"t": tenant, "s": name}
        self.rooms: dict[str, Room] = {}
        self._devices(c)
        self._networks(c)
        self._contents(c)
        self._flows(c)
        self._purpose(c)
        self._policies(c)
        self._backups(c)

    # ---- reading

    def _devices(self, c):
        self.devices = {}
        self.tables: dict[str, list] = {}
        self.own: dict[str, dict] = defaultdict(dict)  # device: {address: interface}
        for r in run(
            c,
            """SELECT d.id,d.name,d.platform,d.address,d.latest,v.current_view,v.stamp
            FROM devices d LEFT JOIN routing_views v ON v.device=d.id
            WHERE d.tenant=:t AND d.site=:s ORDER BY d.name,d.id""",
            **self.where,
        ):
            self.devices[r.id] = {"id": r.id, "name": r.name, "platform": r.platform, "address": r.address}  # fmt: skip
            try:
                latest = json.loads(r.latest or "{}")
                self.devices[r.id]["networks"] = (
                    (latest.get("meraki") or {}).get("vlans")
                    or (latest.get("unifi") or {}).get("networks")
                    or []
                )
            except (ValueError, AttributeError):
                self.devices[r.id]["networks"] = []
            if ipam.ip_text(r.address):
                self.own[r.id][r.address] = None
            if not r.current_view or r.stamp < self.t - ROUTES_KEPT:
                continue
            try:
                rows = json.loads(r.current_view).get("IPv4") or []
            except (ValueError, AttributeError):
                continue
            table = []
            for x in rows:
                try:
                    net = ipaddress.IPv4Network(x["prefix"])
                except (ValueError, KeyError, TypeError):
                    continue
                table.append((net, x))
                if net.prefixlen == 32 and x.get("interface") and not x.get("next_hop"):
                    self.own[r.id][str(net.network_address)] = x["interface"]
            self.tables[r.id] = table

    def _room(self, prefix):
        return self.rooms.setdefault(str(prefix), Room(prefix))

    def _networks(self, c):
        for r in run(
            c,
            """SELECT prefix,name,vlan,gateway,found FROM ipam_subnets
            WHERE tenant=:t AND site=:s AND hidden=0""",
            **self.where,
        ).mappings():
            net = impact_scope.network(r["prefix"])
            if not net or not ipam.worth_listing(net):
                continue
            found = json.loads(r["found"] or "{}")
            room = self._room(net)
            room.name = r["name"] or found.get("name")
            room.vlan = r["vlan"] or found.get("vlan")
            room.gateway = r["gateway"] or found.get("gateway")
        self.controllers = {}
        for d in self.devices.values():
            for n in d["networks"]:
                net = impact_scope.network(n.get("subnet")) if n.get("subnet") else None
                if not net or not ipam.worth_listing(net):
                    continue
                room = self._room(net)
                room.name = room.name or n.get("name")
                try:
                    room.vlan = room.vlan or int(n.get("vlan") or 0) or None
                except (TypeError, ValueError):
                    pass
                if n.get("purpose") == "guest":
                    room.guess, room.how = "guest", "controller"
                self.controllers[str(net)] = d
        # The quarantine network Stratum made itself needs no guess.
        for r in run(
            c,
            """SELECT subnet,vlan FROM quarantine_networks
            WHERE tenant=:t AND site=:s AND state<>'building'""",
            **self.where,
        ):
            net = impact_scope.network(r.subnet)
            if net:
                room = self._room(net)
                room.name = room.name or "Quarantine"
                room.vlan = room.vlan or r.vlan
                room.guess, room.how = "quarantine", "stratum"
        self.lengths = sorted(
            {r.prefix.prefixlen for r in self.rooms.values()}, reverse=True
        )

    def find(self, ip):
        try:
            number = int(ipaddress.IPv4Address(str(ip)))
        except ValueError:
            return None
        for size in self.lengths:
            net = ipaddress.IPv4Network((number >> (32 - size) << (32 - size), size))
            if str(net) in self.rooms:
                return self.rooms[str(net)]
        return None

    def _contents(self, c):
        """What is in each network: cameras and phones, servers, network devices."""
        known = {
            r.mac: r
            for r in run(
                c,
                """SELECT mac,os,category,hostname FROM client_identities
                WHERE tenant=:t AND site=:s""",
                **self.where,
            )
        }
        self.names = {}
        rows = run(
            c,
            """SELECT ip,mac,name FROM ip_sightings
            WHERE tenant=:t AND site=:s AND last_seen>=:cut""",
            cut=self.t - SEEN,
            **self.where,
        ).all()
        vendors = mac_vendors.names({r.mac for r in rows})
        managed = {d["address"] for d in self.devices.values()}
        for r in rows:
            room = self.find(r.ip)
            if not room:
                continue
            room.devices += 1
            who = known.get(r.mac)
            name = r.name or (who.hostname if who else None)
            if name:
                self.names[r.ip] = name
            if CAMERAS.search(vendors.get(r.mac) or ""):
                room.kinds["camera"] += 1
            elif who and who.category == "phone-voip":
                room.kinds["phone"] += 1
            if (
                who
                and re.search(r"(?i)\bserver\b", who.os or "")
                and r.ip not in managed
            ):
                room.servers[r.ip] = who.os
        for d in self.devices.values():
            room = self.find(d["address"]) if d["address"] else None
            if room:
                room.kinds["managed"] += 1
        self.services = []  # (address, protocol, port, what)
        for r in run(
            c,
            """SELECT id,name,address,names,scopes FROM dhcp_servers
            WHERE tenant=:t AND site=:s""",
            **self.where,
        ):
            what = []
            if json.loads(r.scopes or "[]"):
                what.append("DHCP")
                self.services.append((r.address, "udp", 67, "DHCP"))
            if r.names:
                what.append("DNS")
                self.services += [(r.address, p, 53, "DNS") for p in ("udp", "tcp")]
            self._server(r.address, r.name, " and ".join(what))
        for r in run(
            c,
            "SELECT name,address FROM radius_servers WHERE tenant=:t AND site=:s",
            **self.where,
        ):
            self._server(r.address, r.name, "RADIUS")

    def _server(self, ip, name, what):
        room = self.find(ip)
        if room:
            room.servers[ip] = f"{name}, {what}" if what else name
            self.names.setdefault(ip, name)

    def _flows(self, c):
        """Connections between two networks of the site that got an answer."""
        self.seen: dict[tuple, dict] = {}
        self.watched = False
        exporters = run(
            c,
            """SELECT id FROM flow_exporters
            WHERE tenant=:t AND site=:s AND last_seen>:cut""",
            cut=self.t - DAY,
            **self.where,
        ).scalars()
        held: dict[tuple, dict] = {}
        for uid in exporters.all():
            self.watched = True
            for r in run(
                c,
                """SELECT client,server,proto,port,up,SUM(bytes) AS bytes,MAX(bucket) AS last
                FROM flow_usage WHERE exporter=:e AND step=3600 AND bucket>=:cut AND port>0
                AND proto IN (6,17) AND (server LIKE '10.%' OR server LIKE '192.168.%' OR server LIKE '172.%')
                GROUP BY client,server,proto,port,up ORDER BY SUM(bytes) DESC LIMIT :n""",
                e=uid,
                cut=self.t // HOUR * HOUR - DAY,
                n=FLOW_ROWS,
            ):
                key = (r.client, r.server, "tcp" if r.proto == 6 else "udp", r.port)
                x = held.setdefault(key, {"ways": set(), "bytes": 0, "last": 0})
                x["ways"].add(r.up)
                x["bytes"] += int(r.bytes)
                x["last"] = max(x["last"], int(r.last))
        users = defaultdict(set)
        for (client, server, protocol, port), x in held.items():
            # A switch also counts what it drops, so only an answer is proof.
            if len(x["ways"]) < 2:
                continue
            a, b = self.find(client), self.find(server)
            if not b:
                continue
            if port in SERVES:
                users[server].add(client)
            if not a or a is b:
                continue
            pair = self.seen.setdefault((str(a.prefix), str(b.prefix)), {})
            y = pair.setdefault(
                (server, protocol, port), {"clients": set(), "bytes": 0, "last": 0}
            )
            y["clients"].add(client)
            y["bytes"] += x["bytes"]
            y["last"] = max(y["last"], x["last"])
        managed = {d["address"] for d in self.devices.values()}
        gateways = {ip for own in self.own.values() for ip in own}
        for ip, clients in users.items():
            room = self.find(ip)
            if (
                len(clients) > 2
                and ip not in room.servers
                and ip not in managed | gateways
            ):
                room.servers[ip] = f"{self.names.get(ip) or 'A server'}, used by {len(clients)} devices"  # fmt: skip

    def _purpose(self, c):
        said = {
            r.prefix: r.role
            for r in run(
                c,
                "SELECT prefix,role FROM segment_roles WHERE tenant=:t AND site=:s",
                **self.where,
            )
        }
        for key, room in self.rooms.items():
            if not room.guess:
                room.guess, room.how = role_of(room.name), "name"
            if not room.guess:
                room.how = "devices"
                most = max(room.devices, 1)
                for kind in ("camera", "phone"):
                    if room.kinds[kind] >= 3 and room.kinds[kind] >= 0.7 * most:
                        room.guess = kind
                if not room.guess and len(room.servers) >= 2 and len(room.servers) >= most / 2:  # fmt: skip
                    room.guess = "server"
                if not room.guess and room.kinds["managed"] >= 3 and room.kinds["managed"] >= most / 2:  # fmt: skip
                    room.guess = "management"
            if not room.guess:
                room.how = None
            room.role = room.guess
            if key in said:
                room.role, room.how = said[key], "person"

    def _policies(self, c):
        self.firewalls = {}
        for r in run(
            c,
            """SELECT f.device,f.state,f.stamp,f.rules FROM firewall_rules f
            JOIN devices d ON d.id=f.device WHERE d.tenant=:t AND d.site=:s""",
            **self.where,
        ):
            if r.rules and r.device in self.devices:
                self.firewalls[r.device] = Policies(
                    self.devices[r.device], json.loads(r.rules), r.stamp
                )

    def _backups(self, c):
        self.lists: dict[str, tuple | None] = {}
        newest = run(
            c,
            """SELECT v.device,v.id FROM site_versions v WHERE v.tenant=:t AND v.site=:s
            AND v.sequence_no=(SELECT MAX(sequence_no) FROM site_versions n
                WHERE n.device=v.device)""",
            **self.where,
        ).all()
        for device, version in newest:
            platform = self.devices[device]["platform"] or ""
            spec = platforms.get(platform)
            # Only devices that route can filter between networks.
            if (
                device in self.tables
                and spec
                and spec.acl
                and spec.has(platforms.ACL_READ)
            ):
                self.lists[device] = _lists(c, version, platform)

    # ---- the way from one network to another

    def _access(self, device, port, way):
        """The access list on an interface: a Filter, None when there is none, or why
        Stratum cannot tell."""
        d = self.devices[device]
        held = self.lists.get(device)
        if held is None:
            return "backup"
        place = _place(port)
        cx = d["platform"] == "aoscx" and place.startswith("vlan")
        for found in held:
            for where, direction in found.bindings:
                if _place(where) == place and direction == (
                    f"routed-{way}" if cx else way
                ):
                    return Filter(
                        "list", d, _entries(found), port=port, way=way, list=found
                    )
        return None

    def gateways(self, room):
        """[(device, interface, VRF)] that route for a network."""
        out = []
        for device, table in self.tables.items():
            for net, x in table:
                if net == room.prefix and x.get("protocol") == "Connected":
                    out.append((device, x.get("interface") or "", x.get("vrf")))
                    break
        exact = [g for g in out if room.gateway and room.gateway in self.own[g[0]]]
        return exact or out

    def _owner(self, hop, beside):
        """The router with an address, else the only other one in its network."""
        for device, own in self.own.items():
            if hop in own and device != beside and device in self.tables:
                return device
        near = []
        for device, table in self.tables.items():
            if device == beside:
                continue
            for net, x in table:
                if x.get("protocol") == "Connected" and net.prefixlen < 32 and ipaddress.IPv4Address(hop) in net:  # fmt: skip
                    # One that is known to have another address here is not the one.
                    if not any(
                        ipaddress.IPv4Address(a) in net for a in self.own[device]
                    ):
                        near.append(device)
                    break
        return near[0] if len(near) == 1 else None

    def _enters(self, device, hop):
        """(interface, VRF) at which traffic for a next hop comes in."""
        best = None
        for net, x in self.tables[device]:
            if (
                x.get("protocol") != "Connected"
                or ipaddress.IPv4Address(hop) not in net
            ):
                continue
            if net.prefixlen < 32 and (best is None or net.prefixlen > best[0]):
                best = (net.prefixlen, x.get("interface") or "", x.get("vrf"))
        return best[1:] if best else ("", None)

    def way(self, start, target):
        """(filters met, outcome, missing) from a gateway. outcome: "there", "none" (no
        route) or "lost" (Stratum cannot follow it). missing: [(why, device)]."""
        device, port, vrf = start
        met: list[Filter] = []
        missing: list[tuple] = []
        path: list[dict] = []
        for _ in range(HOPS):
            d = self.devices[device]
            if d in path:
                return met, "lost", [*missing, ("loop", d)], path
            path.append(d)
            wall = d["platform"] in routing.FIREWALLS
            fits = [
                (net, x)
                for net, x in self.tables[device]
                if target.prefix.subnet_of(net) and x.get("vrf") == vrf
            ]
            if not fits:
                return met, "none", missing, path
            size = max(net.prefixlen for net, _ in fits)
            route = next(x for net, x in fits if net.prefixlen == size)
            out = route.get("interface") or ""
            hop = route.get("next_hop")
            if not out and hop:
                out = self._enters(device, hop)[0]
            if out.lower().startswith(("null", "blackhole", "discard")):
                return met, "none", missing, path
            there = route.get("protocol") == "Connected"
            onward = None if there or not hop else self._owner(hop, device)
            if wall:
                book = self.firewalls.get(device)
                if size == 0 and not onward and self._outside(book, out):
                    # To the internet, where a private network is not found.
                    return met, "none", missing, path
                if not book:
                    missing.append(
                        ("rules" if d["platform"] == "fortigate" else "vendor", d)
                    )
                else:
                    found = book.between(port, out)
                    if isinstance(found, str):
                        missing.append((found, d))
                    else:
                        met.append(found)
            else:
                for name, direction in ((port, "in"), (out, "out")):
                    found = self._access(device, name, direction)
                    if isinstance(found, str):
                        if (found, d) not in missing:
                            missing.append((found, d))
                    elif found:
                        met.append(found)
            if there:
                return met, "there", missing, path
            if not onward:
                return met, "lost", [*missing, ("hop", {**d, "hop": hop})], path
            port, vrf = self._enters(onward, hop)
            device = onward
        return met, "lost", missing, path

    @staticmethod
    def _outside(book, port):
        if re.fullmatch(r"wan\d*|virtual-wan-link", port):
            return True
        return bool(book) and any(port == name for _, name in book.data["wan"])

    # ---- the answer for two networks

    def check(self, source, target):
        """What the first network can open towards the second one."""
        starts = self.gateways(source)
        if not starts:
            answer = self._answer("unknown")
            made = self.controllers.get(str(source.prefix))
            answer["missing"] = [("controller", made) if made else ("gateway", None)]
        else:
            answers = [self._along(g, source, target) for g in starts]
            answer = answers[0]
            if len({(a["state"], str(a["opened"])) for a in answers}) > 1:
                answer = self._answer("unknown")
                answer["missing"] = [("gateways", self.devices[g[0]]) for g in starts]
        self._proof(answer, source, target)
        self._rate(answer, source, target)
        return answer

    @staticmethod
    def _answer(state):
        return {"state": state, "opened": [], "by": [], "missing": [], "path": [], "filters": []}  # fmt: skip

    def _along(self, start, source, target):
        met, outcome, missing, path = self.way(start, target)
        answer = self._answer("blocked")
        answer.update(path=path, filters=met)
        if outcome == "none":
            answer["why"] = "route"
            return answer
        near = [f.between(source.prefix, target.prefix) for f in met]
        ports = self._ports(near)
        if ports is None:
            answer.update(state="unknown", missing=[("many", path[-1])])
            return answer
        opened: list[list] = []
        rules: dict[tuple, tuple] = {}
        more_than_needed: set[int] = set()
        wide = True
        for protocol, low, high in ports:
            states, almost = [], True
            for f, rows in zip(met, near, strict=True):
                state, most, allowing = _judge(rows, protocol, low)
                states.append(state)
                almost &= most
                if state is not False:
                    for r in allowing:
                        rules.setdefault((f.device["id"], str(r.ref)), (f, r))
                        if self._extra(source.role, protocol, low, high):
                            more_than_needed.add(id(r))
            if False in states:
                wide &= protocol == "icmp"
                continue
            wide &= almost or protocol == "icmp"
            last = opened[-1] if opened else None
            part = None in states
            if last and last[0] == protocol and last[2] == low - 1 and last[3] == part:
                last[2] = high
            else:
                opened.append([protocol, low, high, part])
        blocked = not opened
        if blocked:
            # One device that blocks everything is enough, whatever the others do.
            answer["by"] = [{"device": f.device["name"], "id": f.device["id"], "kind": f.kind} for f in met]  # fmt: skip
            answer["why"] = "rules"
            return answer
        if missing or outcome == "lost":
            answer.update(state="unknown", missing=missing)
            return answer
        order = {
            id(r): (n, m) for n, f in enumerate(met) for m, r in enumerate(f.rules)
        }
        found = sorted(rules.values(), key=lambda x: order[id(x[1])])
        answer.update(
            state="open" if wide else "partly",
            opened=opened,
            exact=not any(x[3] for x in opened),
            by=[
                {
                    "device": f.device["name"],
                    "id": f.device["id"],
                    "kind": f.kind,
                    "extra": id(r) in more_than_needed,
                    **r.ref,
                }
                for f, r in found
            ],
        )
        return answer

    @staticmethod
    def _ports(near):
        """The port ranges between which some rule on the way changes its mind."""
        cuts = {"tcp": {1}, "udp": {1}}
        for rows in near:
            for r, _ in rows:
                for protocol, low, high in r.ports or ():
                    if protocol in cuts:
                        cuts[protocol] |= {max(low, 1), high + 1}
        out = []
        for protocol, marks in cuts.items():
            edges = [p for p in sorted(marks) if p <= 65535]
            for low, after in zip(edges, [*edges[1:], 65536], strict=True):
                out.append((protocol, low, after - 1))
        return [*out, ("icmp", 0, 0)] if len(out) <= PROBES else None

    def _proof(self, answer, source, target):
        seen = self.seen.get((str(source.prefix), str(target.prefix)), {})
        rows = []
        for (server, protocol, port), x in seen.items():
            # Rules can have been closed since. Then only the last two hours count.
            if answer["state"] == "blocked" and x["last"] + HOUR < self.t - 2 * HOUR:
                continue
            rows.append(
                {
                    "server": server,
                    "name": self.names.get(server),
                    "protocol": protocol,
                    "port": port,
                    "service": flow_analysis.SERVICES.get(port),
                    "clients": len(x["clients"]),
                    "bytes": x["bytes"],
                    "last": min(x["last"] + HOUR, self.t),
                    "needed": self._needed(source.role, protocol, port),
                }
            )
        rows.sort(key=lambda r: (r["needed"], -r["bytes"], r["server"], r["port"]))
        answer["seen"] = rows
        answer["proved"] = any(not r["needed"] for r in rows)

    @staticmethod
    def _needed(role, protocol, port):
        return (protocol, port) in NEEDS or (
            role == "phone" and (protocol, port) in CALLS
        )

    def _extra(self, role, protocol, low, high):
        """Whether these ports are more than a network like this needs."""
        if protocol == "icmp":
            return False
        if role == "phone" and protocol == "udp" and low >= 1024:
            return False  # Voice itself uses high ports that differ per phone system.
        return not all(
            self._needed(role, protocol, p) for p in range(low, min(high, low + 3) + 1)
        )

    def _rate(self, answer, source, target):
        """The severity, and the ports that are more than a network like this needs."""
        extra = [x for x in answer["opened"] if self._extra(source.role, *x[:3])]
        if answer["state"] == "partly" and not extra:
            answer["state"] = "needed"
        answer["extra"] = extra
        risky = sorted(
            {
                name
                for protocol, low, high, _ in extra
                if protocol == "tcp"
                for port, name in firewall_rules.RISKY.items()
                if low <= port <= high
            }
        )
        if target.role == "management" and any(
            low <= p <= high for protocol, low, high, _ in extra for p in WEB
        ):
            risky.append("web pages of network devices")
        severity = None
        if answer["state"] == "open":
            severe = target.role in (*CORE, *SPECIAL) or target.servers
            mild = source.role in ("phone", "lab", *PEOPLE)
            severity = "high" if severe and not mild else "medium"
        elif answer["state"] == "partly":
            severity = (
                "medium"
                if risky
                or source.role == "quarantine"
                or any(x[2] - x[1] > 1000 for x in extra)
                else "low"
            )
        elif answer["proved"]:
            severity = "high" if source.role in STRANGERS else "medium"
        if severity and source.role == "quarantine" and answer["state"] == "open":
            severity = "high"
        answer.update(
            severity=severity, risky=risky if answer["state"] == "partly" else []
        )

    # ---- all of it

    def pairs(self):
        """[(source, target)] the check is about."""
        rooms = sorted(self.rooms.values(), key=lambda r: (r.vlan or 9999, r.prefix))
        out = []
        for role, kept in LIMITS.items():
            for a in rooms:
                if a.role == role:
                    out += [(a, b) for b in rooms if self._apart(a, b, kept)]
        return out

    @staticmethod
    def _apart(a, b, kept):
        """Whether the first network should not reach the second one."""
        if a.prefix.overlaps(b.prefix):
            return False
        if b.role in kept or (a.role == "quarantine" and b.role is None):
            return True
        # A network that is not said to be for servers but has some.
        plain = b.role in (None, "other", *PEOPLE)
        return plain and bool(b.servers) and a.role not in PEOPLE

    def mixed(self):
        """Cameras and phones that sit in the same network as servers: no rule helps."""
        out = []
        for room in self.rooms.values():
            if not room.servers or room.role in (
                "camera",
                "phone",
                "guest",
                "quarantine",
                "transit",
            ):
                continue
            for kind in ("camera", "phone"):
                if room.kinds[kind]:
                    out.append({"room": str(room.prefix), "kind": kind, "count": room.kinds[kind]})  # fmt: skip
        return out


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()[:32]


def _mark(answer):
    """What was open when somebody said that it may be."""
    return _digest([answer["state"], [x[:3] for x in answer["opened"]]])


# ------------------------------------------------------------------ the page


def _sites(c, user, site=""):
    from tenancy import require_admin

    require_admin(user)
    if user["scope"] and site and site != user["scope"]:
        raise HTTPException(403, "Site unavailable")
    return list(
        run(
            c,
            """SELECT name FROM sites WHERE tenant=:t AND (:scope='' OR name=:scope)
            AND (:s='' OR name=:s) ORDER BY name""",
            t=user["tenant"],
            scope=user["scope"] or "",
            s=site or "",
        ).scalars()
    )


def _missing(found):
    out = []
    for why, d in found:
        item = {"why": why, "device": (d or {}).get("name"), "id": (d or {}).get("id"), "hop": (d or {}).get("hop")}  # fmt: skip
        if item not in out:
            out.append(item)
    return out


def _one(c, tenant, name):
    site = Site(c, tenant, name)
    accepted = {
        (r["source"], r["target"]): r
        for r in run(
            c,
            "SELECT * FROM segment_accepted WHERE tenant=:t AND site=:s",
            t=tenant,
            s=name,
        ).mappings()
    }
    checks = []
    for a, b in site.pairs():
        x = site.check(a, b)
        kept = accepted.get((str(a.prefix), str(b.prefix)))
        if kept and kept["mark"] != _mark(x):
            kept = None  # Something else is open now.
        checks.append(
            {
                "source": str(a.prefix),
                "target": str(b.prefix),
                "state": x["state"],
                "severity": x["severity"],
                "why": x.get("why"),
                "opened": [x_[:] for x_ in x["extra"][:SHOWN]],
                "opened_count": len(x["extra"]),
                "exact": x.get("exact", True),
                "risky": x["risky"],
                "by": x["by"][:5],
                "path": [d["name"] for d in x["path"]],
                "missing": _missing(x["missing"]),
                "seen": x["seen"][:SHOWN],
                "proved": x["proved"],
                "plan": _planned(x) is not None,
                "accepted": {k: kept[k] for k in ("note", "actor", "updated")}
                if kept
                else None,
            }
        )
    checks.sort(key=lambda x: (bool(x["accepted"]), RANK[x["severity"]], STATES.index(x["state"])))  # fmt: skip
    return {
        "site": name,
        "networks": [
            r.public()
            for r in sorted(
                site.rooms.values(), key=lambda r: (r.vlan or 9999, r.prefix)
            )
        ],
        "checks": checks,
        "mixed": site.mixed(),
        "flows": site.watched,
    }


def report(user, site=""):
    with db.engine.connect() as c:
        sites = [_one(c, user["tenant"], name) for name in _sites(c, user, site)]
    return {"generated": now(), "roles": ROLES, "groups": GROUPS, "sites": sites}


_kept: dict[tuple, tuple] = {}
_lock = threading.Lock()


def _alerts(c, tenant, name):
    """What the menu needs of one site, kept for a minute."""
    key, t = (tenant, name), now()
    with _lock:
        held = _kept.get(key)
    if held and t - held[0] < LIVE:
        return held[1]
    one = _one(c, tenant, name)
    labels = {n["prefix"]: n["label"] for n in one["networks"]}
    live = [x for x in one["checks"] if not x["accepted"]]
    out = {
        "checked": len(one["checks"]),
        "networks": len(one["networks"]),
        "unknown": sum(x["state"] == "unknown" and not x["proved"] for x in live),
        "low": sum(x["severity"] == "low" for x in live),
        "alerts": [
            {
                "item": f"{x['source']}>{x['target']}",
                "site": name,
                "severity": x["severity"],
                "source": labels[x["source"]],
                "target": labels[x["target"]],
            }
            for x in live
            if x["severity"] in ("high", "medium")
        ],
    }
    with _lock:
        if len(_kept) > 2000:
            _kept.clear()
        _kept[key] = (t, out)
    return out


def summary(user, site=""):
    """Counts and alerts for the menu and Security › Overview."""
    with db.engine.connect() as c:
        found = [_alerts(c, user["tenant"], name) for name in _sites(c, user, site)]
    return {
        **{
            k: sum(x[k] for x in found)
            for k in ("checked", "networks", "unknown", "low")
        },
        "alerts": [a for x in found for a in x["alerts"]],
    }


# ------------------------------------------------------------------ what a person decides


class Purpose(BaseModel):
    model_config = ConfigDict(extra="forbid")
    site: str = Field(min_length=1, max_length=80)
    prefix: str = Field(min_length=9, max_length=18)
    role: str = Field(pattern="^(|" + "|".join(ROLES) + ")$")  # empty: Stratum's guess


class Accept(BaseModel):
    model_config = ConfigDict(extra="forbid")
    site: str = Field(min_length=1, max_length=80)
    source: str = Field(min_length=9, max_length=18)
    target: str = Field(min_length=9, max_length=18)
    accept: bool = True
    note: str = Field(default="", max_length=200)


def _load(c, user, name, *prefixes):
    if not _sites(c, user, name):
        raise HTTPException(404, "Site unavailable")
    site = Site(c, user["tenant"], name)
    rooms = [site.rooms.get(p) for p in prefixes]
    if None in rooms:
        raise HTTPException(404, "That network is gone")
    return site, rooms


def _forget(user, name):
    with _lock:
        _kept.pop((user["tenant"], name), None)


def set_role(user, data: Purpose):
    """Say what a network is for, or leave it to Stratum again."""
    from tenancy import audit

    with db.engine.begin() as c:
        _, (room,) = _load(c, user, data.site, data.prefix)
        key = {"t": user["tenant"], "s": data.site, "p": data.prefix}
        run(
            c,
            "DELETE FROM segment_roles WHERE tenant=:t AND site=:s AND prefix=:p",
            **key,
        )
        if data.role:
            run(
                c,
                """INSERT INTO segment_roles(tenant,site,prefix,role,updated,actor)
                VALUES(:t,:s,:p,:r,:now,:a)""",
                r=data.role,
                now=now(),
                a=user["name"],
                **key,
            )
        said = ROLES.get(data.role, "decided by Stratum")
        audit(c, user, "set network purpose", f"{room.label()} · {said}", data.site)
    _forget(user, data.site)
    return True


def accept(user, data: Accept):
    """Mark an open way between two networks as meant to be so, or take that back. It
    counts until more or something else is open."""
    from tenancy import audit

    with db.engine.begin() as c:
        site, (a, b) = _load(c, user, data.site, data.source, data.target)
        key = {"t": user["tenant"], "s": data.site, "a": data.source, "b": data.target}
        run(
            c,
            "DELETE FROM segment_accepted WHERE tenant=:t AND site=:s AND source=:a AND target=:b",
            **key,
        )
        if data.accept:
            note = "".join(ch for ch in data.note if ch.isprintable()).strip()
            run(
                c,
                """INSERT INTO segment_accepted(tenant,site,source,target,mark,note,updated,actor)
                VALUES(:t,:s,:a,:b,:m,:n,:now,:who)""",
                m=_mark(site.check(a, b)),
                n=note,
                now=now(),
                who=user["name"],
                **key,
            )
        audit(
            c,
            user,
            "accept open networks" if data.accept else "review open networks again",
            f"{a.label()} to {b.label()}",
            data.site,
        )
    _forget(user, data.site)
    return True


# ------------------------------------------------------------------ the rules to add


def _planned(answer):
    """The device where a block fits, or None: the last firewall on the way, else the
    switch that is the gateway of the network."""
    if answer["state"] not in ("open", "partly"):
        return None
    walls = [f for f in answer["filters"] if f.kind == "firewall"]
    if walls:
        return walls[-1] if walls[-1].more["policies"].data["complete"] else None
    d = answer["path"][0] if answer["path"] else None
    return d if d and d["platform"] in CISCO else None


def _wanted(site, a, b, seen, keep):
    """[(server, protocol, port, what, ticked, clients)] that can stay open."""
    out = {}
    for server, protocol, port, what in site.services:
        if site.find(server) is b:
            out[server, protocol, port] = {"what": what, "tick": True, "clients": 0}
    for r in seen:
        x = out.setdefault((r["server"], r["protocol"], r["port"]), {"tick": False, "clients": 0})  # fmt: skip
        x.setdefault("what", r["service"] or f"{r['protocol'].upper()} {r['port']}")
        x["clients"] = r["clients"]
        # Cameras and phones were put there to talk to something. Strangers were not.
        x["tick"] |= r["needed"] or a.role not in STRANGERS
    rows = []
    for (server, protocol, port), x in list(out.items())[:KEEPS]:
        key = f"{server}|{protocol}|{port}"
        rows.append(
            {
                "key": key,
                "server": server,
                "name": site.names.get(server),
                "protocol": protocol,
                "port": port,
                "what": x["what"],
                "clients": x["clients"],
                "keep": x["tick"] if keep is None else key in keep,
            }
        )
    return rows


def plan(user, name, source, target, keep=None):
    """The rules that close a gap, as lines for the device, and what they would stop."""
    chosen = None if keep is None else set(filter(None, keep.split(",")))
    with db.engine.connect() as c:
        site, (a, b) = _load(c, user, name, source, target)
    answer = site.check(a, b)
    at = _planned(answer)
    if at is None:
        raise HTTPException(409, "Nothing to close here, or Stratum cannot write rules for this device")  # fmt: skip
    rows = _wanted(site, a, b, answer["seen"], chosen)
    kept = [r for r in rows if r["keep"]]
    if isinstance(at, Filter):
        lines, notes = _fortigate(at, answer, a, b, kept)
        device, kind = at.device, "firewall"
    else:
        lines, notes = _switch(site, at, answer, a, b, kept)
        device, kind = at, "switch"
    above = []
    for x in answer["by"]:
        if x["id"] == device["id"]:
            if x["extra"]:
                break
            above.append(x.get("text") or f"rule {x.get('name') or x['rule']}")
    if above:
        notes.append(f"Left as it is, because it allows only what a network like this needs: {', '.join(above[:5])}.")  # fmt: skip
    if not site.watched:
        notes.append(
            "This site sends no flow records, so Stratum cannot see what uses this "
            "connection. Ask who needs it first."
        )
    return {
        "device": {"id": device["id"], "name": device["name"], "kind": kind},
        "source": a.label(),
        "target": b.label(),
        "connections": rows,
        "lines": "\n".join(lines),
        "notes": notes,
    }


def _quoted(text):
    if not re.fullmatch(r"[^\"\\\x00-\x1f?]{1,79}", text):
        raise HTTPException(409, f"The name {text[:80]!r} cannot be written safely. Add the rule by hand.")  # fmt: skip
    return f'"{text}"'


def _fortigate(at, answer, a, b, kept):
    """FortiOS lines: address and service objects, one policy per server that stays
    reachable, the block, and their place above the first policy that lets it through."""
    vdom, book = at.more["vdom"], at.more["policies"]
    mine = [r for r in book.data["rules"] if r["vdom"] == vdom]
    first = next((r["id"] for r in mine if r["id"] in _policy_ids(answer, at)), None)
    number = max((r["id"] for r in mine), default=0) + 1

    def tag(net):
        return f"seg-{str(net).replace('/', '-')}"

    lines = ["config firewall address"]
    nets = [a.prefix, b.prefix] + [
        ipaddress.IPv4Network(ip + "/32")
        for ip in dict.fromkeys(r["server"] for r in kept)
    ]
    for net in dict.fromkeys(nets):
        lines += [f'    edit "{tag(net)}"', f"        set subnet {net.network_address} {net.netmask}", "    next"]  # fmt: skip
    lines.append("end")
    if kept:
        lines.append("config firewall service custom")
        for protocol, port in dict.fromkeys((r["protocol"], r["port"]) for r in kept):
            lines += [f'    edit "seg-{protocol}-{port}"', f"        set {protocol}-portrange {port}", "    next"]  # fmt: skip
        lines.append("end")
    policies = []
    for server in dict.fromkeys(r["server"] for r in kept):
        held = [
            f'"seg-{r["protocol"]}-{r["port"]}"' for r in kept if r["server"] == server
        ]
        policies.append(
            ("accept", tag(ipaddress.IPv4Network(server + "/32")), " ".join(held))
        )
    policies.append(("deny", tag(b.prefix), '"ALL"'))
    lines.append("config firewall policy")
    for n, (action, to, service) in enumerate(policies, number):
        lines += [
            f"    edit {n}",
            f'        set name "segment-{n}"',
            f"        set srcintf {_quoted(at.more['port_in'])}",
            f"        set dstintf {_quoted(at.more['port_out'])}",
            f'        set srcaddr "{tag(a.prefix)}"',
            f'        set dstaddr "{to}"',
            f"        set action {action}",
            '        set schedule "always"',
            f"        set service {service}",
            "        set logtraffic all",
            "    next",
        ]
    if first is not None:
        lines += [f"    move {n} before {first}" for n in range(number, number + len(policies))]  # fmt: skip
    lines.append("end")
    notes = [
        (
            "The new rules go above the rule that lets this traffic through. Check that their "
            "numbers are still free: a number in use would change that rule."
        ),
        "Connections that are open already go on until they end.",
    ]
    if first is None:
        notes.append("The traffic passes inside a zone, where a rule does not stop it. Turn "
                     "off “Allow intra-zone traffic” for the zone first, and allow what is "
                     "needed with rules.")  # fmt: skip
    if len({r["vdom"] for r in book.data["rules"]}) > 1:
        lines = ["config vdom", f"edit {_quoted(vdom)}", *lines, "end"]
    return lines, notes


def _policy_ids(answer, at):
    """The policies on this firewall that let more through than the first network needs.
    The new block goes above those, and below a rule that allows only DNS, for example."""
    names = {
        x.get("key") for x in answer["by"] if x["kind"] == "firewall" and x["extra"]
    }
    return {
        r["id"]
        for r in at.more["policies"].data["rules"]
        if r["vdom"] == at.more["vdom"] and firewall_rules.key_of(r) in names
    }


def _switch(site, d, answer, a, b, kept):
    """An access list on the gateway of the network, for traffic that comes from it."""
    port = next(p for device, p, _ in site.gateways(a) if device == d["id"])
    held = next(
        (f.more["list"] for f in answer["filters"] if f.kind == "list" and f.device is d and f.more["way"] == "in"),
        None,
    )  # fmt: skip
    ours, theirs = str(a.prefix), str(b.prefix)
    rules = [acl.Rule("permit", "tcp", [ours], [theirs], established=True)]
    for r in kept:
        ports = [acl.PortMatch("eq", r["port"])]
        rules.append(acl.Rule("permit", r["protocol"], [ours], [r["server"] + "/32"], destination_ports=ports))  # fmt: skip
    rules.append(acl.Rule("deny", "ip", [ours], [theirs]))
    notes = [
        (
            "The first entry lets answers through, so servers can still open TCP connections to "
            "these devices. What servers fetch over UDP stops, such as SNMP or some video "
            "streams."
        ),
        "Try it outside working hours, and save the configuration only when everything works.",
    ]
    if held is None:
        name = f"SEG-{'VLAN' + str(a.vlan) if a.vlan else str(a.prefix.network_address)}-IN"
        rules.append(acl.Rule("permit"))
        for n, r in enumerate(rules, 1):
            r.seq = 10 * n
        bind = [] if d["platform"] == "aoscx" else [(port, "in")]
        lines, more = acl.render(
            d["platform"], acl.AccessList(name, "ipv4", rules), bind
        )
        if d["platform"] == "aoscx":
            vlan = impact_scope.vlan_of(port)
            lines += [f"interface {f'vlan {vlan}' if vlan else port}", f"    apply access-list ip {name} {'routed-in' if vlan else 'in'}"]  # fmt: skip
        return lines, notes + more
    if held.kind == "standard":
        raise HTTPException(409, f"{held.name} is a standard access list, which cannot name a destination. Replace it with an extended one.")  # fmt: skip
    seqs = [r.seq for r in held.rules]
    place = min(
        (x["seq"] for x in answer["by"] if x["kind"] == "list" and x["extra"] and x["id"] == d["id"] and x["list"] == held.name and x["seq"]),
        default=None,
    )  # fmt: skip
    before = max((s for s in seqs if s is not None and place and s < place), default=0)
    if None in seqs or place is None or place - before - 1 < len(rules):
        notes.insert(0, f"{held.name} has no room or no numbers where these entries belong. Put them above the entry that lets the traffic through now, for example by numbering the list again.")  # fmt: skip
        for r in rules:
            r.seq = None
    else:
        notes.insert(0, f"The entries go into {held.name}, above entry {place}, which lets the traffic through now.")  # fmt: skip
        for n, r in enumerate(rules, before + 1):
            r.seq = n
    lines, more = acl.render(
        d["platform"], acl.AccessList(held.name, "ipv4", rules), []
    )
    return lines, notes + more
