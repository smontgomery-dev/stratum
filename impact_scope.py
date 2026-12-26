"""What a change can affect besides the connections it cuts: networks, services and ports.

``impact.py`` works out what is disconnected. This module adds the rest of the Change
impact tab, from data Stratum already has:

- Networks: which device is the gateway of which VLAN or subnet, from the switch
  configuration read for the Configure page, routing tables and IP addresses (ipam.py).
- Services: DHCP and DNS servers, RADIUS servers, what synthetic monitoring checks, VPN,
  wireless controllers, site connectors, and what flow records show clients using.
- Ports: the ports that go down at both ends, or carry a VLAN that changes.

A change on the Configure page (switch_config.py) names one item before and after. A VLAN,
gateway, route, access list or spanning tree setting cuts no cable, so ``Scope`` follows
who depends on that item instead. "lost" is what stops working, "may" what can.

It says what it cannot see. Nothing here reads or changes a device.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections import defaultdict
from urllib.parse import urlsplit

import drivers
import flow_analysis
import impact
import netsearch
import port_config
import radius_logs
import synthetics
from db import now, run

DAY = 86400
ADDRESSES = 1000  # servers or clients looked up in flow records
USED = 200  # services taken from flow records
PER_SERVER = 4  # services named for one server
# Settings that share a gateway address between two switches.
SHARED = ("standby", "vrrp", "hsrp", "glbp", "active-gateway", "ip virtual-router")
INTERNET = ipaddress.IPv4Network("1.1.1.1/32")  # stands for any public address
ANY = ipaddress.IPv4Network("0.0.0.0/0")


# ------------------------------------------------------------------ small readings


def network(text):
    """An IPv4 network from "10.0.20.1/24" or "10.0.20.0/24", or None."""
    try:
        return ipaddress.IPv4Interface(str(text)).network
    except ValueError:
        return None


def _address(text):
    try:
        return ipaddress.IPv4Address(str(text))
    except ValueError:
        return None


def vlan_of(name):
    """20 for "Vlan20", "vlan 20" and "irb.20"; None for other interfaces."""
    found = re.fullmatch(r"(?i)(?:vlan|vl|irb\.|ve) ?-?(\d{1,4})", str(name or ""))
    return int(found[1]) if found and 0 < int(found[1]) < 4095 else None


def vlans(text):
    """The VLANs of "10,20,30-40", "all" or "none", or None when it says nothing."""
    try:
        return set(drivers.vlan_members(text)) if text else None
    except (ValueError, TypeError):
        return None


def _chunks(items, size=400):
    items = list(items)
    for at in range(0, len(items), size):
        part = items[at : at + size]
        yield (
            ",".join(f":x{i}" for i in range(len(part))),
            {f"x{i}": v for i, v in enumerate(part)},
        )


def verdict(rules, source, destination, protocol, port=None):
    """What an access list does with new traffic between two networks: "permit", "deny",
    or "part" when only some of it is allowed or a rule cannot be read."""
    partly = set()
    for r in rules:
        if r["protocol"] not in ("ip", protocol) or r["established"]:
            continue
        try:
            if r["port"]:
                low, _, high = r["port"].partition("-")
                if port is None or not int(low) <= port <= int(high or low):
                    continue
            ends = [
                ANY if r[k] == "any" else ipaddress.IPv4Network(r[k], strict=False)
                for k in ("source", "destination")
            ]
        except ValueError:
            return "part"
        if not (ends[0].overlaps(source) and ends[1].overlaps(destination)):
            continue
        if source.subnet_of(ends[0]) and destination.subnet_of(ends[1]):
            return r["action"] if partly <= {r["action"]} else "part"
        partly.add(r["action"])
    # What no rule names is blocked.
    return "part" if "permit" in partly else "deny"


# ------------------------------------------------------------------ networks


class Net4:
    """A subnet at a site: its VLAN, its gateway, and which devices have an address in it."""

    def __init__(self, site, prefix):
        self.site, self.prefix = site, prefix
        self.vlan = self.name = self.gateway = None
        self.owners: dict[str, dict] = {}  # device id: {"port", "address", "shared"}
        self.routers: dict[str, str] = {}  # {device: interface} from its routing table
        self.clients: list = []

    def label(self):
        first = f"VLAN {self.vlan}" if self.vlan else str(self.prefix)
        return f"{first} {self.name}" if self.name else first


def members(c, device, port):
    """The ports of a port-channel, from the configuration read for the Configure page."""
    number = re.search(r"(\d+)$", port)
    text = run(
        c,
        """SELECT result FROM port_jobs WHERE port=:p AND device=:d AND result IS NOT NULL
        AND code<>'ssh_key' ORDER BY seq DESC LIMIT 1""",
        p=port_config.SWITCH,
        d=device,
    ).scalar()
    state = json.loads(text).get("settings") if text else None
    for lag in (state or {}).get("lags", ()) if number else ():
        if lag["id"] == int(number[1]):
            return lag["members"]
    return []


class Networks:
    def __init__(self, c, net, seen, ids):
        self.net = net
        self.all: dict[tuple, Net4] = {}
        self.states: dict[str, dict] = {}
        self.tables: dict[str, list] = {}
        self._addresses(c)
        self._read(c, ids)
        self._place(seen)

    def at(self, site, prefix):
        key = (site, str(prefix))
        if key not in self.all:
            self.all[key] = Net4(site, prefix)
        return self.all[key]

    def _addresses(self, c):
        """The subnets ipam.py keeps, with what people wrote there first."""
        for r in run(
            c,
            "SELECT site,prefix,name,vlan,gateway,found FROM ipam_subnets WHERE tenant=:t AND hidden=0",
            t=self.net.tenant,
        ).mappings():
            prefix = network(r["prefix"])
            if not prefix or r["site"] not in self.net.sites:
                continue
            found = json.loads(r["found"] or "{}")
            n = self.at(r["site"], prefix)
            n.name = r["name"] or found.get("name")
            n.vlan = r["vlan"] or found.get("vlan")
            n.gateway = r["gateway"] or found.get("gateway")
            for label in found.get("routers") or []:
                name, _, port = str(label).rpartition(" ")
                n.routers[name or port] = port if name else ""

    def _read(self, c, ids):
        """Addresses and routes of the devices the change is about."""
        for marks, params in _chunks(sorted(ids)):
            for r in run(
                c,
                f"SELECT device,current_view FROM routing_views WHERE device IN ({marks})",
                **params,
            ):
                self._table(r.device, r.current_view)
            for r in run(
                c,
                f"""SELECT device,result FROM port_jobs WHERE port=:p AND result IS NOT NULL
                AND code<>'ssh_key' AND device IN ({marks}) ORDER BY seq""",
                p=port_config.SWITCH,
                **params,
            ):
                state = json.loads(r.result).get("settings")
                if state:
                    self.states[r.device] = state
        for device, state in self.states.items():
            for row in state["interfaces"]:
                if row["enabled"] and row["kind"] in ("vlan", "port"):
                    shared = any(x.startswith(SHARED) for x in row["other"])
                    for text in filter(None, (row["address"], *row["secondary"])):
                        self._own(device, row["name"], text, shared)
            names = {v["id"]: v["name"] for v in state["vlans"]}
            for n in self.all.values():
                if device in n.owners and not n.name:
                    n.name = names.get(n.vlan)

        for n in self.all.values():
            # Read earlier by ipam.py, also when neither of the two above is kept now.
            for device in ids:
                d = self.net.nodes[device]
                if d.name in n.routers and d.site == n.site and device not in n.owners:
                    n.owners[device] = {
                        "port": n.routers[d.name],
                        "address": n.gateway if len(n.routers) == 1 else None,
                        "shared": False,
                    }

    def _table(self, device, text):
        try:
            rows = json.loads(text).get("IPv4") or []
        except (ValueError, AttributeError):
            return
        self.tables[device] = rows
        local = defaultdict(list)
        for x in rows:
            if str(x.get("prefix")).endswith("/32") and x.get("interface"):
                local[x["interface"]].append(x["prefix"][:-3])
        for x in rows:
            prefix = network(x.get("prefix"))
            if x.get("protocol") != "Connected" or not prefix or prefix.prefixlen > 30:
                continue
            port = x.get("interface") or ""
            held = next((a for a in local[port] if _address(a) in prefix), None)
            self._own(device, port, f"{held}/{prefix.prefixlen}" if held else prefix)

    def _own(self, device, port, text, shared=False):
        prefix = network(text)
        if not prefix or prefix.prefixlen > 30:
            return
        n = self.at(self.net.nodes[device].site, prefix)
        n.vlan = n.vlan or vlan_of(port)
        address = str(text).split("/")[0]
        n.owners[device] = {
            "port": port,
            "address": None if address == str(prefix.network_address) else address,
            "shared": shared,
        }

    def _place(self, seen):
        """Every client in its subnet, by address, else by VLAN."""
        self.lengths = lengths = defaultdict(set)
        by_vlan = {}
        for (site, _), n in self.all.items():
            lengths[site].add(n.prefix.prefixlen)
            if n.vlan:
                by_vlan.setdefault((site, n.vlan), n)
        self.of: dict[tuple, Net4] = {}
        for r in seen:
            n = self.find(r["site"], r["ip"]) or by_vlan.get((r["site"], r["vlan"]))
            if n:
                n.clients.append(r)
                self.of[r["site"], r["mac"]] = n

    def find(self, site, ip):
        number = _address(ip) if ip else None
        if number is None:
            return None
        for size in sorted(self.lengths[site], reverse=True):
            key = ipaddress.IPv4Network(
                (int(number) >> (32 - size) << (32 - size), size)
            )
            if (site, str(key)) in self.all:
                return self.all[site, str(key)]
        return None

    def serves(self, n, gone):
        """How a network depends on devices that go away: "lost" when its gateway goes,
        "may" when another device can take over, None when it does not depend on them."""
        ours = {i: o for i, o in n.owners.items() if i in gone}
        if not ours:
            return None
        exact = [o for o in ours.values() if o["address"] and o["address"] == n.gateway]
        names = {self.net.nodes[i].name for i in gone}
        others = {r for r in n.routers if r not in names} | {
            self.net.nodes[i].name for i in n.owners if i not in gone
        }
        if any(o["shared"] for o in ours.values()):
            return "may"
        if exact:
            return "lost"
        if not n.gateway or any(not o["address"] for o in ours.values()):
            return "may" if others else "lost"
        # Clients were told an address that none of these has.
        return None if others else "may"


# ------------------------------------------------------------------ services


class Service:
    def __init__(self, kind, name, site, address, detail="", port=None, protocol="tcp"):
        self.kind, self.name, self.site, self.address = kind, name, site, address
        self.detail, self.port, self.protocol = detail, port, protocol
        self.users = 0


def _configured(c, user, net, seen):
    """Services that are set up in Stratum, with the address of their server. Only of
    the sites this person has access to."""
    out, params = [], {"t": net.tenant}
    scopes = defaultdict(list)
    for r in run(
        c,
        "SELECT server,prefix,name FROM dhcp_scopes WHERE tenant=:t AND active=1",
        **params,
    ):
        scopes[r.server].append(r.name or r.prefix)
    for r in run(c, "SELECT * FROM dhcp_servers WHERE tenant=:t", **params).mappings():
        held = scopes[r["id"]]
        if held:
            detail = f"Gives addresses to {impact.listed(sorted(held), 3)}"
            out.append(
                Service("DHCP", r["name"], r["site"], r["address"], detail, 67, "udp")
            )
        if r["names"]:
            out.append(
                Service(
                    "DNS",
                    r["name"],
                    r["site"],
                    r["address"],
                    "Looks up names",
                    53,
                    "udp",
                )
            )
    for r in run(
        c, "SELECT * FROM radius_servers WHERE tenant=:t", **params
    ).mappings():
        what = f"Network sign-in, {radius_logs.KINDS.get(r['kind'], r['kind'])}"
        out.append(
            Service(
                "RADIUS", r["name"], r["site"], r["address"], what, r["port"], "udp"
            )
        )
    names = {}
    for r in seen:
        if r["ip"] and r["name"]:
            names.setdefault(netsearch._host(r["name"]), r["ip"])
    limited = synthetics._chosen(c, net.tenant)
    for r in run(
        c,
        """SELECT id,name,kind,spec,everywhere FROM synthetic_checks
        WHERE tenant=:t AND enabled=1""",
        **params,
    ):
        if not r.everywhere and not any(
            impact._may_see(user, site) for site in limited.get(r.id, [])
        ):
            continue
        spec = json.loads(r.spec)
        for kind, host, port, protocol in _checked(r.kind, spec):
            address = str(_address(host) or "") or _named(c, net, host, names)
            if address:
                what = "Checked by synthetic monitoring"
                out.append(Service(kind, r.name, None, address, what, port, protocol))
    return out


def _checked(kind, spec):
    if kind == "dns" and spec.get("server"):
        yield "DNS", spec["server"], 53, "udp"
    elif kind == "http":
        url = urlsplit(spec["url"])
        yield (
            "Web",
            url.hostname or "",
            url.port or (80 if url.scheme == "http" else 443),
            "tcp",
        )
    elif kind == "voice":
        yield "Calls", spec["host"], spec.get("sip") or 5060, "udp"


def _named(c, net, host, names):
    """The inside address of a server name, from DHCP and DNS records and clients."""
    found = run(
        c,
        "SELECT ip FROM client_dns_names WHERE tenant=:t AND LOWER(name)=:n ORDER BY last_seen DESC LIMIT 1",
        t=net.tenant,
        n=host.lower(),
    ).scalar()
    return found or names.get(netsearch._host(host))


def _flows(c, net, column, addresses):
    """[(client, server, protocol, port, service, clients)] of the last day, from the flow
    records of these sites, for some servers or some clients."""
    exporters = [
        r[0]
        for r in run(
            c,
            "SELECT id,site FROM flow_exporters WHERE tenant=:t AND last_seen>:cut",
            t=net.tenant,
            cut=now() - DAY,
        )
        if r[1] in net.sites
    ]
    if not exporters:
        return None
    held = defaultdict(set)
    cut = now() // 3600 * 3600 - DAY
    for marks, params in _chunks(sorted(addresses)[:ADDRESSES]):
        for uid in exporters:
            for r in run(
                c,
                f"""SELECT DISTINCT client,server,proto,port,app FROM flow_usage
                WHERE exporter=:e AND step=3600 AND bucket>=:cut AND port>0
                AND {column} IN ({marks}) LIMIT 5000""",
                e=uid,
                cut=cut,
                **params,
            ):
                if r.app or r.port in flow_analysis.SERVICES:
                    held[r.server, r.proto, r.port, r.app].add(r.client)
    return held


# ------------------------------------------------------------------ the scope of a change


class Scope:
    """Everything besides the cut: ``networks``, ``services``, ``ports``, and for a change
    that cuts no cable also ``devices`` and ``clients``."""

    def __init__(self, c, user, net, cut, hang, seen, subject, effect, change):
        self.c, self.user, self.net = c, user, net
        self.cut, self.hang, self.seen = cut, hang, seen
        self.subject, self.effect, self.change = subject, effect, change
        self.state = "may" if effect in ("change", "depends") else "lost"
        self.gone = cut.down | cut.lost
        self.nets = Networks(c, net, seen, self.gone | subject)
        self.networks: list[dict] = []
        self.ports: list[dict] = []
        self.services: list[dict] = []
        self.devices: list[dict] = []
        self.clients: list[dict] = []
        self.alerts: list[tuple[str | None, str]] = []  # (site, sentence)
        self.notes: list[str] = []
        self.hit: dict[tuple, str] = {}  # client (site, mac): state
        self.quiet: set[tuple] = set()  # of those, whose own services go on
        self.summary = ""
        self._held: set = set()
        self._gateways(self.gone, self.state)
        self._cut_ports()
        self.known = [
            s
            for s in _configured(c, user, net, seen)
            if s.site is None or impact._may_see(user, s.site)
        ]
        if change:
            topic = getattr(self, "on_" + change.topic, None)
            if topic:
                topic(self.net.nodes[next(iter(subject))], change.before, change.after)
        self._services()
        self._say()

    # ---- helpers

    def _add(self, group, key, **item):
        if (group, key) not in self._held:
            self._held.add((group, key))
            getattr(self, group).append(item)

    def _network(self, n, state, detail):
        parts = [str(n.prefix) if n.vlan else "", detail]
        if n.clients:
            parts.append(impact.count(len(n.clients), "client"))
        self._add(
            "networks",
            (n.site, str(n.prefix)),
            name=n.label(),
            where=" · ".join(filter(None, parts)),
            site=n.site,
            state=state,
        )

    def _client(self, r, state, serves=True):
        """``serves``: whether a service on it is affected too."""
        key = (r["site"], r["mac"])
        if key in self.hang.hit or key in self.hit:
            return
        self.hit[key] = state
        if not serves:
            self.quiet.add(key)
        self.clients.append(
            {
                "name": r["nickname"] or r["name"] or r["ip"] or r["mac"],
                "ip": r["ip"],
                "where": self.hang._where(r["device"], r["port"])
                if r["device"] in self.net.nodes
                else "",
                "site": r["site"],
                "state": state,
            }
        )

    def _device(self, d, state, detail=""):
        if d.id not in self.gone and not d.offline:
            role = impact.ROLES.get(d.role, ("switch",))[0]
            self._add(
                "devices",
                d.id,
                id=d.id,
                name=d.name,
                site=d.site,
                role=role,
                where=detail,
                state=state,
            )

    def _port(self, d, port, state, detail):
        self._add(
            "ports",
            (d.id, impact.port_key(port)),
            name=f"{d.name} · {port}",
            where=detail,
            site=d.site,
            state=state,
        )

    def _called(self, d):
        """The name of a device, unless its site is one the person may not see."""
        sees = impact._may_see(self.user, d.site)
        return d.name if sees else "a device at another site"

    def _peers(self, d):
        """{port key: what is at the other end}"""
        out = {}
        for x in self.net.cables:
            for end, port, far in x.ends():
                if end == d.id and port:
                    out[impact.port_key(port)] = self._called(self.net.nodes[far])
        for n in d.neighbors:
            if self.net.peer(d, n):
                continue  # named above, or hidden in the network diagram
            name = n.get("remote_name") or n.get("remote_address")
            if name:
                out.setdefault(impact.port_key(n["port"]), str(name)[:80])
        return out

    # ---- a cut

    def _cut_ports(self):
        for i in self.cut.down:
            d = self.net.nodes[i]
            peers = self._peers(d)
            for key, p in (d.ports or {}).items():
                if d.up(p["port"]):
                    self._port(d, p["port"], self.state, peers.get(key, ""))
        for i, key in self.cut.ports:
            d = self.net.nodes[i]
            real = (d.ports or {}).get(key)
            self._port(
                d,
                real["port"] if real else key,
                self.state,
                self._peers(d).get(key, ""),
            )
        for x in self.cut.cables:
            for end, port, far in x.ends():
                d = self.net.nodes[end]
                if port and end not in self.cut.down and self.net.usable(x):
                    self._port(d, port, self.state, self._called(self.net.nodes[far]))

    def _gateways(self, gone, state):
        """Networks whose gateway is on a device that goes away."""
        for n in self.nets.all.values():
            how = self.nets.serves(n, gone)
            if not how:
                continue
            others = sorted(set(n.routers) - {self.net.nodes[i].name for i in gone})
            if how == "may" and state == "lost":
                detail = (
                    f"{impact.listed(others)} can take over as gateway"
                    if others
                    else "Its gateway address may be shared with another device"
                )
                self._network(n, "may", detail)
            else:
                self._network(n, state, "Its gateway is here")
                if state == "lost":
                    self._left(n)

    def _left(self, n):
        """Clients that stay connected and still lose every other network."""
        for r in n.clients:
            self._client(r, "may")

    # ---- the Configure page, one topic each. ``d`` is the switch.

    def _behind(self, d):
        """Devices whose only way out leads through the switch."""
        return impact.Cut(self.net, {d.id}, [], self.cut.exits).lost

    def _carries(self, d, vlan, state):
        """Ports of the switch in a VLAN, and the trunks that may carry it."""
        peers, trunks = self._peers(d), []
        for key, p in (d.ports or {}).items():
            here = str(p.get("vlan"))
            if here == str(vlan):
                self._port(d, p["port"], state, peers.get(key, "") or f"In VLAN {vlan}")
            elif here == "trunk" and d.up(p["port"]):
                trunks.append((key, p["port"]))
        for key, port in trunks:
            to = peers.get(key)
            self._port(d, port, "may", f"Trunk to {to}" if to else "Trunk")
        return {k for k, _ in trunks}

    def on_vlans(self, d, before, after):
        if after:
            return
        vlan = before["id"]
        trunks = self._carries(d, vlan, "lost")
        behind = self._behind(d)
        for r in self.seen:
            if r["vlan"] != vlan or r["site"] != d.site:
                continue
            if r["device"] == d.id and impact.port_key(r["port"]) not in trunks:
                self._client(r, "lost" if r["kind"] == "wired" else "may")
            elif r["device"] in behind or r["device"] == d.id:
                self._client(r, "may")
        for x in self.net.cables:
            for end, port, far in x.ends():
                if (
                    end == d.id
                    and port
                    and impact.port_key(port) in trunks
                    and far in behind
                ):
                    self._device(
                        self.net.nodes[far], "may", f"Gets VLAN {vlan} over {port}"
                    )
        for n in self.nets.all.values():
            if n.vlan == vlan and n.site == d.site:
                self._network(n, "may", "Its VLAN goes away on this switch")
        lost = sum(s == "lost" for s in self.hit.values())
        if lost:
            self.alerts.append(
                (
                    d.site,
                    (
                        f"{impact.count(lost, 'client')} in VLAN {vlan} on {d.name} "
                        f"{'loses its' if lost == 1 else 'lose their'} connection."
                    ),
                )
            )

    def on_interfaces(self, d, before, after):
        if not before:
            return
        moved = bool(after) and before["vrf"] != after["vrf"]
        off = before["enabled"] and (not after or not after["enabled"] or moved)
        held = [x for x in (before["address"], *before["secondary"]) if x]
        kept = [x for x in (after.get("address"), *after.get("secondary", ())) if x]
        gone = (
            held
            if off
            else [x for x in held if x not in kept]
            if before["enabled"]
            else []
        )
        vlan = vlan_of(before["name"])
        for text in gone:
            self._gateway_goes(d, before, text, vlan)
        if off or gone:
            return
        relays = [x for x in before["relays"] if x not in after["relays"]]
        nets = [
            n
            for n in (self.nets.at(d.site, network(x)) for x in held if network(x))
            if n
        ]
        if relays:
            for n in nets:
                self._relays(n, relays, bool(after["relays"]))
        for way in ("acl_in", "acl_out"):
            if before[way] != after[way]:
                lists = self._lists(d)
                for n in nets:
                    self._filter(
                        n,
                        way,
                        lists.get(before[way]),
                        lists.get(after[way]),
                        before[way],
                        after[way],
                    )

    def _gateway_goes(self, d, row, text, vlan):
        prefix = network(text)
        if not prefix or row["kind"] == "loopback":
            self.notes.append(
                f"{row['name']} is not the gateway of a network. Routing protocols, tunnels or "
                "sign-in servers can still use its address."
            )
            return
        n = self.nets.at(d.site, prefix)
        shared = any(x.startswith(SHARED) for x in row["other"])
        others = sorted(set(n.routers) - {d.name})
        # Clients that were told another address do not use this one.
        other = n.gateway and n.gateway != text.split("/")[0]
        state = "may" if shared or others or other else "lost"
        why = (
            f"{impact.listed(others)} also has an address here"
            if others
            else f"Clients use gateway {n.gateway}"
            if other
            else "Shares its gateway address with another device"
            if shared
            else f"Loses its gateway {text.split('/')[0]}"
        )
        self._network(n, state, why)
        for r in n.clients:
            self._client(r, "may")
        for x in self.net.nodes.values():
            if (
                x.address
                and x.id != d.id
                and x.site == d.site
                and _address(x.address) in prefix
            ):
                self._device(x, "may", "Its management address is in this network")
        if vlan:
            self._carries(d, vlan, "may")
        if state == "lost":
            count = impact.count(len(n.clients), "client")
            self.alerts.append(
                (
                    d.site,
                    f"{n.label()} loses its gateway"
                    + (
                        f". Its {count} can then reach only their own network."
                        if len(n.clients) > 1
                        else ", so its devices can reach only their own network."
                    ),
                )
            )

    def _relays(self, n, gone, left):
        names = {s.address: s.name for s in self.known if s.kind == "DHCP"}
        who = impact.listed([f"{names[x]} ({x})" if x in names else x for x in gone])
        self._add(
            "services",
            ("relay", str(n.prefix)),
            name=f"DHCP for {n.label()}",
            where=f"No longer asks {who}",
            site=n.site,
            state="may" if left else "lost",
        )
        if not left:
            self.alerts.append(
                (
                    n.site,
                    f"New devices in {n.label()} get no address unless a DHCP server is in that network.",
                )
            )

    def _lists(self, d):
        state = self.nets.states.get(d.id) or {}
        return {a["name"]: a for a in state.get("acls", ())}

    def on_acls(self, d, before, after):
        name = (before or after)["name"]
        state = self.nets.states.get(d.id) or {"interfaces": []}
        used = False
        for row in state["interfaces"]:
            for way in ("acl_in", "acl_out"):
                if row[way] != name or not row["enabled"]:
                    continue
                used = True
                for text in (row["address"], *row["secondary"]):
                    prefix = network(text) if text else None
                    if prefix:
                        n = self.nets.at(d.site, prefix)
                        self._filter(n, way, before or None, after or None, name, name)
        if not used:
            self.notes.append(
                f"No IP interface of {d.name} uses {name}. SNMP, sign-ins to the switch and NAT "
                "can use a list too, and Stratum does not check those."
            )

    def _filter(self, n, way, old, new, was, name):
        """What an access list on a network's interface stops that worked before."""
        if not name:
            self._network(n, "may", f"No longer filtered by {was}")
            return
        inward = way == "acl_in"
        detail = f"Filtered by {name}, traffic {'from' if inward else 'to'} its devices"
        self._network(n, "may", detail)
        for r in n.clients:
            self._client(r, "may")
        if not new or new["rules"] is None:
            self.notes.append(
                f"Stratum cannot read every rule of {name}, so it cannot say which services it blocks."
            )
            return
        # A list that does not exist, or that Stratum cannot read, blocks nothing it knows of.
        rules = old["rules"] if old else None
        blocked = []
        for label, who, source, target, protocol, port in self._traffic(n, inward):
            then = verdict(new["rules"], source, target, protocol, port)
            before = (
                verdict(rules, source, target, protocol, port) if rules else "permit"
            )
            if then == "permit" or then == before or before == "deny":
                continue
            self._add(
                "services",
                ("list", str(n.prefix), label),
                name=label,
                where=" · ".join(
                    filter(
                        None,
                        (
                            f"{'From' if inward else 'To'} {n.label()}",
                            who,
                            f"{'Blocked' if then == 'deny' else 'Partly blocked'} by {name}",
                        ),
                    )
                ),
                site=n.site,
                state="lost" if then == "deny" else "may",
            )
            if then == "deny":
                blocked.append(label)
        if blocked:
            self.alerts.append(
                (
                    n.site,
                    (
                        f"{name} blocks {impact.listed(blocked, 3)} "
                        f"{'for' if inward else 'in'} {n.label()}."
                    ),
                )
            )
        self.notes.append(
            "Access lists are compared with the services Stratum knows, new connections only. Other "
            "traffic is not checked."
        )

    def _traffic(self, n, inward):
        """(label, detail, source, destination, protocol, port) a network is known to use."""
        out = {}
        if inward:
            state = [o for i, o in self.nets.states.items() if i in n.owners]
            relayed = any(
                row["relays"] and network(row["address"]) == n.prefix
                for s in state
                for row in s["interfaces"]
                if row["address"]
            )
            if relayed or any(s.kind == "DHCP" for s in self.known if s.site == n.site):
                out["DHCP"] = (
                    "DHCP",
                    "New devices get no address",
                    ipaddress.IPv4Network("0.0.0.0/32"),
                    ipaddress.IPv4Network("255.255.255.255/32"),
                    "udp",
                    67,
                )
            out["internet"] = ("Internet (HTTPS)", "", n.prefix, INTERNET, "tcp", 443)
        for s in self.known:
            at = _address(s.address)
            if (
                at is None
                or s.kind == "RADIUS"
                and inward
                or s.kind == "DHCP"
                and inward
            ):
                continue
            if (at in n.prefix) != inward and (at.is_private or not inward):
                spot = ipaddress.IPv4Network(f"{at}/32")
                ends = (n.prefix, spot) if inward else (ANY, spot)
                out[s.kind, s.address] = (
                    f"{s.kind} on {s.name}",
                    "",
                    *ends,
                    s.protocol,
                    s.port,
                )
        addresses = [r["ip"] for r in n.clients if r["ip"]]
        column = "client" if inward else "server"
        for (server, proto, port, app), who in (
            _flows(self.c, self.net, column, addresses) or {}
        ).items():
            at, protocol = _address(server), {6: "tcp", 17: "udp"}.get(proto)
            if (
                at is None
                or not protocol
                or (at in n.prefix) == inward
                or len(out) > USED
            ):
                continue
            label = flow_analysis.service_name(app, proto, port)
            if inward and at.is_global:
                key, label, spot = (label, None), f"{label} on the internet", INTERNET
            else:
                key, spot = (label, server), ipaddress.IPv4Network(f"{at}/32")
                label = f"{label} on {self._name(server)}"
            ends = (n.prefix, spot) if inward else (ANY, spot)
            used = f"Used by {impact.count(len(who), 'client')} today"
            if key in out and not out[key][1]:
                out[key] = (out[key][0], used, *out[key][2:])
            out.setdefault(key, (label, used, *ends, protocol, port))
        return list(out.values())

    def on_routes(self, d, before, after):
        """Networks whose best route is the one that changes, before or after."""
        now_, then = self._table(d), self._table(d)
        vrf = (before or after)["vrf"]
        if before:
            then = [
                x
                for x in then
                if x[:2] != (network(before["prefix"]), before["next_hop"])
            ]
        if after:
            then.append(
                (network(after["prefix"]), after["next_hop"], after["distance"] or 1)
            )
        if vrf:
            self.notes.append(
                f"This route is in VRF {vrf}. Stratum does not know which networks belong to it."
            )
            return
        touched = {network(x["prefix"]) for x in (before, after) if x}
        for n in self.nets.all.values():
            old, new = self._best(now_, n.prefix), self._best(then, n.prefix)
            if n.prefix in touched and not (old or new):
                continue
            if (
                {x[0] for x in (old, new) if x} & touched
                and old != new
                and d.id not in n.owners
            ):
                state = "lost" if old and not new else "may"
                self._network(
                    n,
                    state,
                    f"Reached over {new[1]} instead" if new else "No other route to it",
                )
                for r in n.clients:
                    self._client(r, "may")
        for x in self.net.nodes.values():
            at = _address(x.address)
            if not at or x.id == d.id or ANY in touched:
                continue  # a default route is said once, for everything it carries
            one = ipaddress.IPv4Network(f"{at}/32")
            old, new = self._best(now_, one), self._best(then, one)
            if old != new and {y[0] for y in (old, new) if y} & touched:
                self._device(
                    x,
                    "may",
                    f"Reached over {new[1]} instead" if new else "No other route to it",
                )
        self._way_out(d, touched, now_, then)

    def _table(self, d):
        """[(prefix, next hop, distance)] the switch has now, connected networks at 0."""
        rows = {}
        for x in (self.nets.states.get(d.id) or {}).get("routes", ()):
            if not x["vrf"] and network(x["prefix"]):
                rows[network(x["prefix"]), x["next_hop"]] = x["distance"] or 1
        for x in self.nets.tables.get(d.id, ()):
            prefix = network(x.get("prefix"))
            if not prefix or x.get("vrf") not in (None, "default"):
                continue
            if x.get("protocol") in ("Connected", "Local"):
                rows[prefix, "connected"] = 0
            elif x.get("next_hop") and x.get("protocol") != "Static":
                rows.setdefault((prefix, x["next_hop"]), x.get("distance") or 200)
        for n in self.nets.all.values():
            if d.id in n.owners:
                rows[n.prefix, "connected"] = 0
        return [(*k, v) for k, v in rows.items()]

    @staticmethod
    def _best(rows, prefix):
        fits = [x for x in rows if prefix.subnet_of(x[0])]
        return min(fits, key=lambda x: (-x[0].prefixlen, x[2], x[1]), default=None)

    def _way_out(self, d, touched, now_, then):
        """The internet, for the networks this switch routes."""
        old, new = self._best(now_, INTERNET), self._best(then, INTERNET)
        if old == new or not {x[0] for x in (old, new) if x} & touched:
            return
        ours = [n for n in self.nets.all.values() if d.id in n.owners]
        state = "lost" if not new else "may"
        for n in ours:
            self._network(n, "may", "Uses this switch as its way out")
            for r in n.clients:
                self._client(r, "may", serves=False)
        self._add(
            "services",
            ("internet", d.site),
            name="Internet and every other network",
            where=f"Goes to {new[1]} instead"
            if new
            else f"{d.name} has no other way out",
            site=d.site,
            state=state,
        )
        if not new:
            many = (
                f"{impact.count(len(ours), 'network')} behind it"
                if ours
                else "what is behind it"
            )
            self.alerts.append(
                (d.site, f"{d.name} loses its way out, and with it {many}.")
            )

    def on_routing(self, d, before, after):
        if after["enabled"]:
            return
        for n in self.nets.all.values():
            if d.id in n.owners:
                self._network(n, "lost", f"{d.name} stops passing its traffic on")
                self._left(n)
        if self.networks:
            self.alerts.append(
                (
                    d.site,
                    (
                        f"{impact.count(len(self.networks), 'network')} on {d.name} can no longer "
                        "reach each other or the internet over it."
                    ),
                )
            )

    def on_stp(self, d, before, after):
        near = impact._near(self.net, set(self.net.nodes), self.net.cables)
        found = {
            i
            for i in impact._reach({d.id}, near) - {d.id}
            if self.net.nodes[i].site == d.site and self.net.nodes[i].role == "switch"
        }
        for i in sorted(found):
            self._device(self.net.nodes[i], "may", "In the same switched network")
        for r in self.seen:
            if r["device"] in found | {d.id}:
                self._client(r, "may")
        peers = self._peers(d)
        for key, p in (d.ports or {}).items():
            if str(p.get("vlan")) == "trunk" and d.up(p["port"]):
                self._port(
                    d,
                    p["port"],
                    "may",
                    f"Trunk to {peers[key]}" if key in peers else "Trunk",
                )
        if found:
            self.summary = (
                f"The network of {impact.count(len(found), 'other switch', 'other switches')} and "
                f"{impact.count(len(self.hit), 'client')} can pause for up to 30 seconds."
            )
        self.notes.append(
            "Stratum does not know which links spanning tree blocks now, so it cannot say which one takes over."
        )

    # ---- services

    def _name(self, address):
        if not hasattr(self, "_names"):
            self._names = {}
            for r in self.seen:
                if r["ip"] and (r["nickname"] or r["name"]):
                    self._names.setdefault(r["ip"], r["nickname"] or r["name"])
        d = self.net.by_address.get(address)
        return d.name if d else self._names.get(address, address)

    def _services(self):
        """Services whose server is cut off or in an affected network."""
        spots = {}
        for r in self.seen:
            if r["ip"]:
                spots.setdefault(r["ip"], r)
        # A route or gateway that changes affects its servers; an access list was compared
        # service by service, and a VLAN's clients are in ``hit``.
        listed = (
            self.change
            and self.change.topic in ("acls", "stp")
            or any(k[0] == "services" and k[1][0] == "list" for k in self._held)
        )
        states, lost = {}, []
        for ip, r in spots.items():
            key = (r["site"], r["mac"])
            if key in self.hang.hit:
                states[ip] = self.state
            elif key in self.hit and key not in self.quiet and not listed:
                states[ip] = self.hit[key]
        for d in self.net.nodes.values():
            if d.id in self.gone and d.address:
                states[d.address] = self.state
        held = {}
        for s in self.known:
            if s.address in states:
                held[s.address, s.kind] = s
            elif (
                s.address not in spots
                and s.address not in self.net.by_address
                and s.site in self.net.sites
            ):
                lost.append(f"{s.name} ({s.kind})")
        flows = _flows(self.c, self.net, "server", states) if states else {}
        extra = defaultdict(list)
        for (server, proto, port, app), who in (flows or {}).items():
            label = flow_analysis.service_name(app, proto, port)
            if (server, label) in held:
                held[server, label].users = max(held[server, label].users, len(who))
            else:
                extra[server, label].append(len(who))
        counts = defaultdict(int)
        rows = [(k, s.kind, s.name, s.detail, s.users) for k, s in held.items()]
        most = sorted(extra.items(), key=lambda x: (-max(x[1]), x[0]))[:USED]
        for (server, label), who in most:
            counts[server] += 1
            if counts[server] <= PER_SERVER:
                rows.append(((server, label), label, self._name(server), "", max(who)))
        for (server, kind), label, name, detail, users in rows:
            used = f"used by {impact.count(users, 'client')} today" if users else ""
            spot = spots.get(server)
            host = self.net.by_address.get(server)
            site = spot["site"] if spot else host.site if host else self.net.sites[0]
            self._add(
                "services",
                (server, kind),
                name=f"{label} on {name}",
                where=" · ".join(
                    filter(None, (server if server != name else "", detail, used))
                ),
                site=site,
                state=states[server],
            )
        self._own_services()
        subject = self.cut.down | self.cut.touched() | self.subject
        if lost and subject:
            self.notes.append(
                f"Stratum does not know where {impact.listed(sorted(set(lost)))} "
                f"{'is' if len(set(lost)) == 1 else 'are'} plugged in, so "
                f"{'it is' if len(set(lost)) == 1 else 'they are'} not counted."
            )
        if (
            flows is None
            or not states
            and _flows(self.c, self.net, "server", ["-"]) is None
        ):
            self.notes.append(
                "No device here sends flow records, so services are only those set up in Stratum: DHCP, DNS, "
                "RADIUS, VPN and synthetic monitoring. Turn on Flow analysis to see what clients use."
            )

    def _own_services(self):
        """What the devices themselves provide: VPN and Wi-Fi control."""
        ids = sorted(self.gone)
        for marks, params in _chunks(ids):
            for r in run(
                self.c,
                f"SELECT device,name,peer,description FROM firewall_tunnels WHERE status='up' AND device IN ({marks})",
                **params,
            ):
                d = self.net.nodes[r.device]
                self._add(
                    "services",
                    ("tunnel", r.device, r.name),
                    name=f"VPN tunnel {r.name}",
                    where=" · ".join(
                        filter(None, (d.name, r.peer and f"to {r.peer}", r.description))
                    ),
                    site=d.site,
                    state=self.state,
                )
            for r in run(
                self.c,
                f"""SELECT device,COUNT(*) AS n FROM vpn_sessions WHERE ended=0 AND seen>:cut
                AND device IN ({marks}) GROUP BY device""",
                cut=now() - 900,
                **params,
            ):
                d = self.net.nodes[r.device]
                self._add(
                    "services",
                    ("client-vpn", r.device),
                    name=f"Client VPN on {d.name}",
                    where=f"{impact.count(r.n, 'person', 'people')} connected now",
                    site=d.site,
                    state=self.state,
                )
        for i in ids:
            d = self.net.nodes[i]
            if d.role == "controller" and d.platform not in impact.CLOUD:
                self._add(
                    "services",
                    ("wifi", i),
                    name=f"Wi-Fi control on {d.name}",
                    where=impact.count(
                        len(d.latest.get("access_points") or []), "access point"
                    ),
                    site=d.site,
                    state=self.state,
                )

    # ---- the words

    def _say(self):
        if self.effect == "restart" or self.effect == "shut":
            stay = sum(self.nets.of.get(k) is not None for k in self.hit)
            lost = [n for n in self.networks if n["state"] == "lost"]
            if lost and stay:
                names = impact.listed([n["name"] for n in lost], 3)
                self.alerts.append(
                    (
                        lost[0]["site"],
                        (
                            f"{names} {'loses its' if len(lost) == 1 else 'lose their'} gateway. "
                            f"{impact.count(stay, 'more client')} {'stays' if stay == 1 else 'stay'} connected but "
                            f"{'reaches' if stay == 1 else 'reach'} only {'its' if stay == 1 else 'their'} own network."
                        ),
                    )
                )
        blind = sorted(
            self.net.nodes[i].name
            for i in self.cut.down | self.subject
            if i not in self.nets.states
            and i not in self.nets.tables
            and self.net.nodes[i].role in ("switch", "firewall")
        )
        if blind:
            self.notes.append(
                f"Stratum has not read the IP interfaces of {impact.listed(blind)}, so networks that use "
                f"{'it' if len(blind) == 1 else 'them'} as gateway can be missing. On a switch, open Configure "
                "once to read them."
            )
