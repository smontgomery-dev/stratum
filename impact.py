"""What a change would disconnect, shown before it is sent.

A restart of a device, or a port that is shut, bounced or changed, is played through on
the network Stratum already knows, and ``assess`` answers what loses its connection:
devices, access points, phones, virtual machines, clients and whole sites.

Three steps:

- The network: devices and the cables between them, from LLDP and CDP reports and the
  corrections people made in the network diagram (diagrams.py). Both ends of a cable are
  matched to one, as diagram.js does in the browser.
- The cut: the device, or the cables of the port, are taken away. What can no longer reach
  the site's internet link (wan.py), or a firewall, or else the larger part of the network,
  is cut off. A device with a second path is not.
- The clients: where netsearch.py last placed each one. Those on a port or access point
  that is gone lose their connection.

impact_scope.py adds what else depends on it: networks, services and ports, and changes
that cut no cable, such as a gateway address or an access list.

It says what it does not know: devices without a known cable, neighbors that are not in
Stratum, old reports. Nothing here reads or changes a device.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, ValidationError

import db
import impact_scope
import issues
import netsearch
import platforms
import port_config
import switch_config
from db import now, run
from tenancy import require_admin, scope

SITES = 20  # sites followed over direct cables between them
SHOWN = 60  # names sent per list; the counts are always complete
OLD = 600  # a report older than this is mentioned

ROLES = {
    "firewall": ("firewall", "firewalls"),
    "controller": ("controller", "controllers"),
    "host": ("virtual host", "virtual hosts"),
    "ups": ("UPS", "UPS units"),
}
# Access points of these go on serving clients while the controller is away.
CLOUD = ("unifi", "meraki")


class Target(BaseModel):
    model_config = ConfigDict(extra="forbid")
    device: str = Field(min_length=1, max_length=80)
    # Without a port the whole device goes down.
    port: str | None = Field(None, min_length=1, max_length=120)


class Change(BaseModel):
    """One item before and after, as the Configure page and the port form review it."""

    model_config = ConfigDict(extra="forbid")
    topic: Literal[
        "vlans",
        "interfaces",
        "routes",
        "lags",
        "stp",
        "acls",
        "routing",
        "vrfs",
        "port",
    ]
    before: dict = Field(default_factory=dict)
    after: dict = Field(default_factory=dict)


ITEMS = {
    "vlans": switch_config.VlanItem,
    "interfaces": switch_config.InterfaceItem,
    "routes": switch_config.RouteItem,
    "lags": switch_config.LagItem,
    "stp": switch_config.StpItem,
    "acls": switch_config.AclItem,
    "routing": switch_config.RoutingForm,
    "port": port_config.Stored,
}


class Question(BaseModel):
    model_config = ConfigDict(extra="forbid")
    targets: list[Target] = Field(min_length=1, max_length=2000)
    # "depends" is for command lines Stratum cannot read: all that relies on the device.
    effect: Literal["restart", "shut", "bounce", "change", "depends"] = "restart"
    change: Change | None = None


# ------------------------------------------------------------------ names


_SHORT = (
    (r"^interface", ""),
    (r"^twentyfivegig(?:e|abitethernet)", "twe"),
    (r"^twogigabitethernet", "tw"),
    (r"^fivegigabitethernet", "fi"),
    (r"^tengig(?:e|abitethernet)", "te"),
    (r"^fortygigabitethernet", "fo"),
    (r"^hundredgig(?:e|abitethernet)", "hu"),
    (r"^gigabitethernet", "gi"),
    (r"^fastethernet", "fa"),
    (r"^ethernet", "eth"),
    (r"^et(?=\d)", "eth"),
    (r"^port-channel", "po"),
    (r"^port(?=\d)", ""),
)


def port_key(name) -> str:
    """One spelling for a port both ends of a cable write differently (diagram.js portKey)."""
    text = re.sub(r"\s+", "", str(name or "").lower())
    for pattern, short in _SHORT:
        text = re.sub(pattern, short, text)
    return re.sub(r"^((?:ge|xe|et|mge|fe|ae)-?[\d/:]+)\.\d+$", r"\1", text)


def same(a, b) -> bool:
    return port_key(a) == port_key(b)


def _loose(a, b) -> bool:
    return not a or not b or same(a, b)


def count(n, one, many=None):
    return f"{n:,} {one if n == 1 else many or one + 's'}"


def listed(items, limit=4):
    """ "a, b and c", or "a, b, c, d and 5 more"."""
    items = list(items)
    if len(items) > limit:
        return f"{', '.join(items[:limit])} and {len(items) - limit:,} more"
    if len(items) > 1:
        return f"{', '.join(items[:-1])} and {items[-1]}"
    return "".join(items)


# ------------------------------------------------------------------ the network


class Node:
    def __init__(self, row, t):
        self.id, self.name, self.site = row["id"], row["name"], row["site"]
        self.address, self.platform = row["address"], row["platform"]
        try:
            latest = json.loads(row["latest"] or "{}")
        except ValueError:
            latest = {}
        self.latest = latest if isinstance(latest, dict) else {}
        found = self.latest.get("ports")
        self.ports = (
            {port_key(p["port"]): p for p in found if _named(p)}
            if isinstance(found, list)
            else None
        )
        reported = self.latest.get("neighbors")
        self.reads = isinstance(reported, list)
        self.neighbors = [n for n in reported if _named(n)] if self.reads else []
        self.stamp = self.latest.get("stamp") or 0
        # As app.js status(): no recent report, or none that worked.
        self.offline = (
            not self.stamp
            or bool(row["due"] and t > row["due"] + 60)
            or self.latest.get("status") in ("error", "ignored")
        )
        known = platforms.REGISTRY.get(self.platform)
        self.role = known.role if known else "switch"
        member = self.latest.get("unifi_member") or {}
        self.gateway = self.role == "firewall" or member.get("role") == "gateway"

    def port(self, name):
        return (self.ports or {}).get(port_key(name)) if name else None

    def up(self, name):
        """True or False for a port the device reports, else None."""
        item = self.port(name)
        return issues.port_state(item.get("state")) == "up" if item else None


def _named(item):
    return isinstance(item, dict) and isinstance(item.get("port"), str)


class Cable:
    __slots__ = ("a", "b", "manual", "pa", "pb")

    def __init__(self, a, pa, b, pb, manual=False):
        self.a, self.pa, self.b, self.pb, self.manual = a, pa, b, pb, manual

    def ends(self):
        return ((self.a, self.pa, self.b), (self.b, self.pb, self.a))


class Network:
    """The devices of the sites a change can reach, and the cables between them."""

    def __init__(self, c, tenant, sites):
        self.c, self.tenant, self.t = c, tenant, now()
        self.nodes: dict[str, Node] = {}
        self.sites: list[str] = []
        self.cables: list[Cable] = []
        waiting = sorted(sites)
        while waiting and len(self.sites) < SITES:
            self._load(waiting)
            waiting = self._beyond()
        self._names()
        self._link()

    def _load(self, sites):
        for site in sites:
            self.sites.append(site)
            for row in run(
                self.c,
                """SELECT id,name,site,address,platform,due,latest FROM devices
                WHERE tenant=:t AND site=:s""",
                t=self.tenant,
                s=site,
            ).mappings():
                self.nodes[row["id"]] = Node(row, self.t)

    def _beyond(self):
        """Other sites that a device here is cabled to. Only a neighbor whose address
        and name are both those of a device there counts: "core" exists at many sites."""
        here = {d.address for d in self.nodes.values()}
        asked = {
            n["remote_address"]: netsearch._host(n.get("remote_name"))
            for d in self.nodes.values()
            for n in d.neighbors
            if n.get("remote_address") and n["remote_address"] not in here
        }
        found = set()
        addresses = sorted(asked)
        for at in range(0, len(addresses), 400):
            part = addresses[at : at + 400]
            marks = ",".join(f":a{i}" for i in range(len(part)))
            for r in run(
                self.c,
                f"SELECT site,name,address,latest FROM devices WHERE tenant=:t AND address IN ({marks})",
                t=self.tenant,
                **{f"a{i}": a for i, a in enumerate(part)},
            ):
                if r.site not in self.sites and asked[r.address] in (
                    netsearch._host(r.name),
                    netsearch._host(netsearch._latest(r).get("hostname")),
                ):
                    found.add(r.site)
        return sorted(found)

    def _names(self):
        self.by_name: dict[tuple, str | None] = {}
        self.by_address = {d.address: d for d in self.nodes.values() if d.address}
        for d in self.nodes.values():
            for name in {
                netsearch._host(d.name),
                netsearch._host(d.latest.get("hostname")),
            }:
                if name:
                    key = (d.site, name)
                    # A name two devices share says nothing.
                    held = self.by_name.get(key, d.id)
                    self.by_name[key] = d.id if held == d.id else None

    def peer(self, d, n):
        """The device in Stratum a neighbor report of ``d`` names, or None."""
        name = netsearch._host(n.get("remote_name"))
        found = self.by_address.get(n.get("remote_address"))
        if (
            found
            and found.site != d.site
            and self.by_name.get((found.site, name)) != (found.id)
        ):
            found = None
        found = found or self.nodes.get(self.by_name.get((d.site, name)) or "")
        return found if found and found.id != d.id else None

    def _link(self):
        pairs: dict[tuple, dict] = {}
        for d in self.nodes.values():
            for n in d.neighbors:
                p = self.peer(d, n)
                if p:
                    key = (min(d.id, p.id), max(d.id, p.id))
                    pairs.setdefault(key, defaultdict(list))[d.id].append(
                        (n["port"], n.get("remote_port"))
                    )
        hidden, added = self._corrections()
        for (a, b), reports in pairs.items():
            one, two = self.nodes[a], self.nodes[b]
            for pa, pb in _match(one, two, reports[a], reports[b]):
                if not any(
                    _loose(ha, pa) and _loose(hb, pb) for ha, hb in hidden[a, b]
                ):
                    self.cables.append(Cable(a, pa, b, pb))
        for (a, b), cables in added.items():
            for pa, pb in cables:
                if not any(
                    (x.a, x.b) == (a, b)
                    and _loose(x.pa, pa)
                    and _loose(x.pb, pb)
                    and not (x.manual and (pa or pb))
                    for x in self.cables
                ):
                    self.cables.append(Cable(a, pa, b, pb, manual=True))

    def _corrections(self):
        """(hidden, added): {(a, b): [(port on a, port on b)]} from the saved diagrams."""
        out = defaultdict(list), defaultdict(list)
        for site in self.sites:
            text = run(
                self.c,
                "SELECT layout FROM site_diagrams WHERE tenant=:t AND site=:s",
                t=self.tenant,
                s=site,
            ).scalar()
            layout = json.loads(text) if text else {}
            for held, kind in zip(out, ("hidden", "added"), strict=True):
                for link in layout.get(kind) or []:
                    ends = sorted(
                        (link[k]["device"], link[k].get("port")) for k in ("a", "b")
                    )
                    if all(e[0] in self.nodes for e in ends):
                        held[ends[0][0], ends[1][0]].append((ends[0][1], ends[1][1]))
        return out

    def place(self, seen):
        """A cable for each device no neighbor report mentions, from where its management
        address was seen as a client: a firewall or UPS that sends no LLDP."""
        joined = {x for cable in self.cables for x in (cable.a, cable.b)}
        for r in seen:
            d = self.by_address.get(r["ip"])
            if not d or d.id in joined or r["device"] == d.id or r["kind"] != "wired":
                continue
            if r["device"] in self.nodes and _direct(r):
                joined.add(d.id)
                self.cables.append(Cable(r["device"], r["port"] or None, d.id, None))
        self.joined = joined

    def usable(self, cable):
        """Whether the cable carries traffic now. A port known to be down does not."""
        return (
            self.nodes[cable.a].up(cable.pa) is not False
            and self.nodes[cable.b].up(cable.pb) is not False
        )


def _direct(place):
    """Whether a client's place is the port it is plugged into. "transit" is a trunk
    without a neighbor, as a firewall often is; a port-channel can have a second end."""
    return place["how"] in ("advertised", "learned", "transit") and not (
        netsearch._AGGREGATE.match(place["port"] or "")
    )


def _match(one, two, left, right):
    """The cables two devices report, each as (port on one, port on two)."""
    left, right = _reports(left, two), _reports(right, one)
    out, used = [], set()

    def fits(i, j, exact):
        (p, rp), (q, rq) = left[i], right[j]
        if exact and not (rp and rq):
            return False
        return (not rp or same(rp, q)) and (not rq or same(rq, p))

    for exact in (True, False):
        for i in range(len(left)):
            free = [
                j
                for j in range(len(right))
                if ("r", j) not in used and ("l", i) not in used and fits(i, j, exact)
            ]
            # An end that sent a description instead of its port name still belongs to the
            # other end's report, as long as only one pairing is possible.
            if exact and free or len(free) == 1 and _only(i, free[0], left, used, fits):
                used |= {("l", i), ("r", free[0])}
                out.append((left[i][0], right[free[0]][0]))
    out += [left[i] for i in range(len(left)) if ("l", i) not in used]
    out += [(q, p) for j, (p, q) in enumerate(right) if ("r", j) not in used]
    return out


def _only(i, j, left, used, fits):
    return [
        k for k in range(len(left)) if ("l", k) not in used and fits(k, j, False)
    ] == [i]


def _reports(rows, peer):
    """One device's reports about a peer: [(port, port on the peer or None)]. LLDP and CDP
    can name the far port differently, so one the peer really has wins."""
    held: dict[str, list] = {}
    for port, remote in rows:
        real = peer.port(remote)
        far = real["port"] if real else None if peer.ports else remote or None
        item = (bool(real), port, far)
        rows_ = held.setdefault(port_key(port), [])
        if not any(same(x[2], far) for x in rows_):
            rows_.append(item)
    out = []
    for rows_ in held.values():
        best = [x for x in rows_ if x[0]] or [
            next((x for x in rows_ if x[2]), rows_[0])
        ]
        out += [(port, far) for _, port, far in best]
    return out


# ------------------------------------------------------------------ the cut


def _reach(starts, near):
    found, waiting = set(starts), list(starts)
    while waiting:
        for other in near[waiting.pop()]:
            if other not in found:
                found.add(other)
                waiting.append(other)
    return found


def _near(net, nodes, cables):
    near: dict[str, set] = {i: set() for i in nodes}
    for x in cables:
        if x.a in near and x.b in near and net.usable(x):
            near[x.a].add(x.b)
            near[x.b].add(x.a)
    return near


class Cut:
    """What the change takes away, and what that cuts off."""

    def __init__(self, net, down, ports, exits):
        self.net, self.down, self.exits = net, down, exits
        self.ports = {(i, port_key(p)) for i, p in ports}
        self.cables = [
            x
            for x in net.cables
            if x.a in down
            or x.b in down
            or any((end, port_key(p)) in self.ports for end, p, _ in x.ends() if p)
        ]
        self.lost: set[str] = set()
        self.internet: set[str] = set()  # still running, but without an internet link
        self.guessed = False
        everything = set(net.nodes)
        # A device that does not answer may still forward. It counts as part of the way
        # to what is behind it, but never as somebody's second path.
        self.dark: set[str] = set()  # devices without a known way out even now
        self._play(everything)
        self._play({i for i in everything if not net.nodes[i].offline} | set(down))
        self.lost -= down
        self.internet -= down | self.lost

    def touched(self):
        return (
            self.down
            | {i for i, _ in self.ports}
            | {e for x in self.cables for e in (x.a, x.b)}
        )

    def _play(self, nodes):
        cut = set(map(id, self.cables))
        before = _near(self.net, nodes, self.net.cables)
        after = _near(
            self.net,
            nodes - self.down,
            [x for x in self.net.cables if id(x) not in cut],
        )
        done: set[str] = set()
        for start in sorted(self.touched() & nodes):
            if start in done:
                continue
            group = _reach({start}, before)
            done |= group
            rest = group - self.down
            exits = {i for i in self.exits if i in group}
            if not exits:
                exits = {i for i in group if self.net.nodes[i].gateway}
            if nodes == set(self.net.nodes):
                self.dark |= set() if exits else group
            elif not exits and not group <= self.dark:
                continue  # its only way out leads through a device that does not answer
            left = exits - self.down
            if left:
                self.lost |= rest - _reach(left, after)
                continue
            if exits:
                self.internet |= rest
            self._pieces(rest, after, known=bool(exits))

    def _pieces(self, rest, after, known):
        """Nothing says where the way out is: the larger part stays the network."""
        pieces, waiting = [], set(rest)
        while waiting:
            piece = _reach({min(waiting)}, after) & rest
            pieces.append(piece)
            waiting -= piece
        if len(pieces) < 2:
            return
        self.guessed = self.guessed or not known
        pieces.sort(key=lambda p: (len(p), self._weight(p)), reverse=True)
        first, second = pieces[0], pieces[1]
        kept = len(first) * 2 >= len(rest) and (
            len(first) > len(second)
            or (not self.down and self._weight(first) > self._weight(second))
        )
        for piece in pieces:
            if not (kept and piece is first):
                self.lost |= piece

    def _weight(self, piece):
        """Between two equal parts, the one with a router Stratum does not manage, and then
        the one with more cables, is more likely the way out."""
        outside = sum(
            "router" in (n.get("capabilities") or [])
            for i in piece
            for n in self.net.nodes[i].neighbors
            if not self.net.peer(self.net.nodes[i], n)
        )
        return bool(outside), sum(x.a in piece or x.b in piece for x in self.net.cables)

    def gone(self, device, port=None):
        """Whether something plugged into this port loses its connection."""
        return (
            device in self.down
            or device in self.lost
            or bool(port and (device, port_key(port)) in self.ports)
        )


def _exits(c, net):
    """Devices with a working internet link."""
    found = {
        r[0]
        for r in run(
            c,
            """SELECT DISTINCT w.device FROM wan_links w JOIN devices d ON d.id=w.device
            WHERE d.tenant=:t AND w.status='up'""",
            t=net.tenant,
        )
    }
    return found & set(net.nodes)


# ------------------------------------------------------------------ what hangs on it


def _seen(c, net):
    """Where every client of these sites is now, newest stay first."""
    rows, held = [], set()
    for site in net.sites:
        for r in run(
            c,
            """SELECT p.site,p.mac,p.device,p.kind,p.port,p.how,p.ip,p.name,p.vlan,
            a.name AS nickname FROM client_places p LEFT JOIN client_aliases a
            ON a.tenant=p.tenant AND a.site=p.site AND a.mac=p.mac
            WHERE p.tenant=:t AND p.site=:s AND p.last_seen>=:cut
            ORDER BY p.since DESC""",
            t=net.tenant,
            s=site,
            cut=net.t - netsearch.LIVE,
        ).mappings():
            if (site, r["mac"]) not in held:
                held.add((site, r["mac"]))
                rows.append(r)
    return rows


class Hanging:
    """Access points, phones, virtual machines and clients that go with the cut."""

    def __init__(self, net, cut, seen, only=None):
        self.net, self.cut = net, cut
        self.points: list[dict] = []
        self.phones: list[dict] = []
        self.machines: list[dict] = []
        self.clients: list[dict] = []
        self.maybe = 0  # on a port-channel, which can have members elsewhere
        self.orphans = 0  # access points that keep power but lose their controller
        self.others: list[dict] = []  # neighbors that are not in Stratum
        self.hit: set[tuple] = set()  # (site, mac) of every client and machine above
        self.ends = defaultdict(set)
        for x in net.cables:
            for end, port, far in x.ends():
                if port:
                    self.ends[end, port_key(port)].add(far)
        self.known: set[tuple] = set()  # port-channels whose member ports are known
        self.unsure = 0  # clients whose VLAN is not known, when only some VLANs stop
        self._access_points()
        self._neighbors()
        if only is not None:
            self.unsure = len(self.phones) + len(self.points)
            self.points, self.phones, self.orphans, self.others = [], [], 0, []
        self._clients(seen, only)

    def _where(self, device, port):
        name = self.net.nodes[device].name
        return f"{name} · {port}" if port else name

    def _access_points(self):
        wired: dict[tuple, tuple | None] = {}
        for d in self.net.nodes.values():
            for n in d.neighbors if d.role != "controller" else ():
                for key in (
                    (None, n.get("remote_address")),
                    (d.site, netsearch._host(n.get("remote_name"))),
                ):
                    if not key[1]:
                        continue
                    if key not in wired:
                        wired[key] = (d.id, n["port"])
                    elif wired[key] and wired[key][0] != d.id:
                        wired[key] = None  # heard by two switches
        self.lost_points: set[tuple] = set()
        self.point_names: set[tuple] = set()
        for ctl in self.net.nodes.values():
            for ap in ctl.latest.get("access_points") or []:
                name = ap.get("name") or ap.get("address") or "Access point"
                key = (ctl.site, netsearch._host(ap.get("name")))
                self.point_names |= {
                    k for k in (key, (None, ap.get("address"))) if k[1]
                }
                at = wired.get((None, ap.get("address"))) or wired.get(key)
                if ap.get("joined") is False:
                    continue
                if at and self.cut.gone(*at):
                    self.lost_points.add((ctl.id, ap.get("name")))
                    self.points.append(
                        {"name": name, "where": self._where(*at), "site": ctl.site}
                    )
                elif self.cut.gone(ctl.id) and ctl.platform not in CLOUD:
                    self.orphans += 1

    def _neighbors(self):
        """What else the ports that go down say is plugged in."""
        self.named: dict[tuple, str] = {}
        held = set()
        for d in self.net.nodes.values():
            for n in d.neighbors:
                if not self.cut.gone(d.id, n["port"]) or self.net.peer(d, n):
                    continue
                roles = set(n.get("capabilities") or [])
                name = n.get("remote_name") or n.get("remote_address") or ""
                key = (d.id, port_key(n["port"]), netsearch._host(name))
                if key in held or not name:
                    continue
                held.add(key)
                item = {
                    "name": str(name)[:80],
                    "where": self._where(d.id, n["port"]),
                    "site": d.site,
                }
                known = {
                    (d.site, netsearch._host(name)),
                    (None, n.get("remote_address")),
                }
                if known & self.point_names:
                    self.named[key] = "point"
                elif "telephone" in roles:
                    self.named[key] = "phone"
                    self.phones.append(item)
                elif "access-point" in roles:
                    self.named[key] = "point"
                    self.points.append(item)
                elif not roles or roles & {"bridge", "router", "repeater", "docsis"}:
                    self.named[key] = "other"
                    if d.id not in self.cut.lost:
                        self.others.append(item)

    def _clients(self, seen, only=None):
        cut, nodes = self.cut, self.net.nodes
        for r in seen:
            if r["device"] not in nodes or r["ip"] in self.net.by_address:
                continue
            if only is not None and r["vlan"] not in only:
                continue
            item = {
                "name": r["nickname"] or r["name"] or r["ip"] or r["mac"],
                "ip": r["ip"],
                "where": self._where(r["device"], r["port"]),
                "site": r["site"],
            }
            if r["kind"] == "virtual":
                if cut.gone(r["device"]):
                    self._lose(self.machines, item, r)
                continue
            if r["kind"] == "wireless":
                on = (r["device"], r["port"]) in self.lost_points
                if on or (
                    cut.gone(r["device"]) and nodes[r["device"]].platform not in CLOUD
                ):
                    self._lose(self.clients, item, r)
                continue
            key = port_key(r["port"])
            far = self.ends.get((r["device"], key))
            if far:
                # Learned over a cable to another device: it is somewhere behind that one.
                if all(cut.gone(i) for i in far):
                    self._lose(self.clients, item, r)
                continue
            if not cut.gone(r["device"], r["port"]):
                continue
            if self.named.get((r["device"], key, netsearch._host(r["name"]))):
                continue  # the phone, access point or switch itself
            if (
                netsearch._AGGREGATE.match(r["port"] or "")
                and (r["device"], key) not in cut.ports
            ):
                self.maybe += 1
                continue
            self._lose(self.clients, item, r)

    def _lose(self, group, item, r):
        group.append(item)
        self.hit.add((r["site"], r["mac"]))


def _connectors(c, net, seen):
    """(name, site, device, port) of each site connector whose place is known."""
    spots = {(r["site"], r["ip"]): r for r in seen if r["ip"]}
    out = []
    for r in run(
        c,
        """SELECT name,site,lan_address FROM site_connectors WHERE tenant=:t
        AND lan_address IS NOT NULL AND revoked IS NULL AND session_id IS NOT NULL""",
        t=net.tenant,
    ):
        host = net.by_address.get(r.lan_address)
        spot = spots.get((r.site, r.lan_address))
        if host and host.site == r.site:
            out.append((r.name, r.site, host.id, None))
        elif spot and spot["device"] in net.nodes and spot["kind"] != "wireless":
            port = spot["port"] if spot["kind"] == "wired" else None
            out.append((r.name, r.site, spot["device"], port))
    return out


def _tunnels(c, net, dead):
    """Other sites whose VPN tunnel ends on a firewall that loses its connection."""
    if not dead:
        return set(), 0
    owner = {}
    for r in run(
        c,
        """SELECT d.site,d.address,w.ip,w.public_ip FROM devices d
        LEFT JOIN wan_links w ON w.device=d.id WHERE d.tenant=:t""",
        t=net.tenant,
    ):
        for address in (r.address, r.ip, r.public_ip):
            if address:
                owner[address] = r.site
    ours, sites, unknown = {net.nodes[i].site for i in dead}, set(), 0
    for r in run(
        c,
        """SELECT f.device,f.peer,d.site FROM firewall_tunnels f
        JOIN devices d ON d.id=f.device WHERE d.tenant=:t AND f.status='up'""",
        t=net.tenant,
    ):
        far = owner.get(r.peer)
        if r.device in dead:
            if far is None:
                unknown += 1
            elif far not in ours:
                sites.add(far)
        elif far in ours and r.site not in ours:
            sites.add(r.site)
    return sites, unknown


# ------------------------------------------------------------------ the answer


def _item(change):
    """The change with both sides checked, so a stored or sent one can be trusted."""
    model = ITEMS.get(change.topic)
    try:
        for side in (change.before, change.after) if model else ():
            if side:
                model.model_validate(side)
    except ValidationError:
        raise HTTPException(422, "This change cannot be read") from None
    if not change.before and change.topic in ("port", "stp"):
        raise HTTPException(422, "This change cannot be read")
    if not (change.before or change.after):
        raise HTTPException(422, "This change cannot be read")
    return change


def _cuts(change, port):
    """What one change takes down: (ports, effect, VLANs or None). VLANs are given when
    only those stop on a trunk and everything else on it goes on."""
    old, new = change.before, change.after
    if change.topic == "lags":
        before, after = old.get("members", []), new.get("members", [])
        return sorted(set(before) ^ set(after)), "change" if new else "shut", None
    if change.topic == "interfaces" and (old or new)["kind"] == "port":
        # A port that becomes routed, or a switch port again. Its address is in the scope.
        return ([] if old and new else [(old or new)["name"]]), "change", None
    if change.topic != "port":
        return [], "change", None
    if not new.get("enabled", True):
        return ([port] if old.get("enabled") is not False else []), "shut", None
    if old.get("enabled") is False:
        return [], "change", None
    changed = {k for k in old if old[k] != new.get(k)}
    if changed & {"mode", "access_vlan", "native_vlan", "speed", "duplex"} or (
        "poe" in changed and new.get("poe") == "off"
    ):
        return [port], "change", None
    if "allowed_vlans" in changed:
        before = impact_scope.vlans(old["allowed_vlans"])
        after = impact_scope.vlans(new.get("allowed_vlans"))
        if before is None or after is None:
            return [port], "change", None
        if before - after:
            return [port], "change", before - after
    return [], "change", None


def assess(c, user, targets, effect="restart", change=None):
    """What a change disconnects and affects. ``targets`` is [(device id, port or None)],
    ``change`` one item of the first of them."""
    asked = []
    for uid, port in targets:
        row = (
            run(
                c,
                """SELECT id,site FROM devices WHERE id=:i AND tenant=:tenant
                AND (:scope='' OR site=:scope)""",
                i=uid,
                **scope(user),
            )
            .mappings()
            .first()
        )
        if not row or not _may_see(user, row["site"]):
            raise HTTPException(404, "Device not found")
        asked.append((uid, port, row["site"]))
    only = None
    subject = {uid for uid, _, _ in asked}
    if change:
        uid, port, site = asked[0]
        if len(asked) > 1 or (change.topic == "port") != bool(port):
            raise HTTPException(422, "Ask about one change at a time")
        found, effect, only = _cuts(_item(change), port)
        asked = [(uid, p, site) for p in found]
    net = Network(c, user["tenant"], {row[2] for row in asked} or {site})
    seen = _seen(c, net)
    net.place(seen)
    down = {uid for uid, port, _ in asked if not port}
    ports = [(uid, port) for uid, port, _ in asked if port and uid not in down]
    known = set()  # port-channels whose member ports are known
    for uid, port in list(ports):
        if netsearch._AGGREGATE.match(port):
            found = impact_scope.members(c, uid, port)
            ports += [(uid, p) for p in found if (uid, p) not in ports]
            known |= {(uid, port)} if found else set()
    cut = Cut(net, down, ports, _exits(c, net))
    hang = Hanging(net, cut, seen, only)
    hang.known = known
    if only is not None:
        # Devices behind a trunk only notice a VLAN when their own address is in it.
        held = {r["ip"]: r["vlan"] for r in seen if r["ip"]}
        cut.lost = {i for i in cut.lost if held.get(net.nodes[i].address) in only}
        cut.internet = set()
    connectors = _connectors(c, net, seen)
    more = impact_scope.Scope(c, user, net, cut, hang, seen, subject, effect, change)
    return _answer(c, user, net, cut, hang, ports, effect, connectors, more)


def _may_see(user, site):
    if user["scope"] and site != user["scope"]:
        return False
    return user.get("sites") is None or site in user["sites"]


def _list(user, items):
    """{"total", "items"}: every one counted, names only from sites the person may see."""
    shown = [i for i in items if _may_see(user, i["site"])]
    shown.sort(key=lambda i: (i["site"], i.get("where") or "", i["name"].lower()))
    return {"total": len(items), "items": shown[:SHOWN]}


def _answer(c, user, net, cut, hang, ports, effect, connectors, more):
    nodes = net.nodes
    state = "may" if effect in ("change", "depends") else "lost"
    dropped = [nodes[i] for i in cut.lost if not nodes[i].offline]
    devices = _list(
        user,
        [
            {
                "id": d.id,
                "name": d.name,
                "site": d.site,
                "role": ROLES.get(d.role, ("switch",))[0],
            }
            for d in dropped
        ],
    )
    groups = {
        "devices": devices,
        "access_points": _list(user, hang.points),
        "phones": _list(user, hang.phones),
        "machines": _list(user, hang.machines),
        "clients": _list(user, hang.clients),
    }
    alerts = (
        []
        if effect == "depends"
        else _alerts(c, user, net, cut, ports, effect, connectors)
    )
    alerts += [text for site, text in more.alerts if _may_see(user, site)]
    phrase = _phrase(dropped, groups)
    any_ = any(g["total"] for g in groups.values())
    lost = any(x["state"] == "lost" for x in (*more.networks, *more.services))
    touched = bool(more.networks or more.services or more.devices or more.clients)
    reach = [
        count(len(items), one)
        for items, one in (
            (more.networks, "network"),
            (more.services, "service"),
            (more.devices, "device"),
            (more.clients, "client"),
        )
        if items
    ]
    if more.summary:
        summary = more.summary
    elif effect == "depends":
        summary = _relies(phrase, any_, reach, [nodes[i].name for i in cut.down])
    elif any_ or not reach:
        summary = _summary(phrase, any_, effect, len(cut.down), len(ports))
    else:
        summary = f"{listed(reach, 9)} can be affected."
    # Named with what the cut takes, after it: affected, though still connected.
    for key, items in (("devices", more.devices), ("clients", more.clients)):
        for item in groups[key]["items"]:
            item["state"] = state
        extra = _list(user, items)
        groups[key]["total"] += extra["total"]
        groups[key]["items"] = (groups[key]["items"] + extra["items"])[:SHOWN]
    for key in ("access_points", "phones", "machines"):
        for item in groups[key]["items"]:
            item["state"] = state
    high = bool(alerts or dropped or lost) and effect != "depends"
    return {
        "effect": effect,
        "level": "high" if high else "some" if any_ or touched else "none",
        "summary": summary,
        "alerts": alerts,
        "networks": _list(user, more.networks),
        "services": _list(user, more.services),
        "ports": _list(user, more.ports),
        **groups,
        "kept": sorted(_kept(user, net, cut)),
        "notes": _notes(user, net, cut, hang, ports) + list(dict.fromkeys(more.notes)),
    }


def _relies(phrase, any_, reach, names):
    """For command lines: what relies on the device, without saying what they break."""
    who = listed(names)
    parts = phrase[0] if any_ else listed(reach[:2], 9)
    if not parts:
        return f"Stratum sees nothing else that relies on {who}."
    one = phrase[1] == 1 if any_ else reach[:2] == [parts] and parts.startswith("1 ")
    return (
        f"{parts} {'relies' if one else 'rely'} on {who}. Stratum cannot tell from command "
        "lines which of them this changes."
    )


def _phrase(dropped, groups):
    kinds: dict[tuple, int] = {}
    for d in dropped:
        words = ROLES.get(d.role, ("switch", "switches"))
        kinds[words] = kinds.get(words, 0) + 1
    parts = [
        count(n, *words) for words, n in sorted(kinds.items(), key=lambda x: -x[1])
    ]
    for key, one, many in (
        ("access_points", "access point", None),
        ("phones", "phone", None),
        ("machines", "virtual machine", None),
        ("clients", "client", None),
    ):
        if groups[key]["total"]:
            parts.append(count(groups[key]["total"], one, many))
    total = len(dropped) + sum(g["total"] for k, g in groups.items() if k != "devices")
    return listed(parts, 9), total


def _summary(phrase, any_, effect, down, ports):
    words, total = phrase
    lose = "loses its" if total == 1 else "lose their"
    if not any_:
        what = {
            "restart": "while it restarts" if down < 2 else "while these restart",
            "shut": "when this is off",
            "bounce": "",
            "change": "from this",
            "depends": "",
        }[effect]
        return (
            f"Stratum sees nothing else that loses its connection {what}".strip() + "."
        )
    if effect == "restart":
        until = "while it restarts" if down < 2 else "while these restart"
        return f"{words} {lose} connection {until}."
    if effect == "shut":
        it = "the port is" if ports < 2 else "the ports are"
        return f"{words} {lose} connection until {it} turned on again."
    if effect == "bounce":
        return f"{words} {lose} connection for about 10 seconds."
    where = "this port" if ports < 2 else "these ports"
    return f"{words} {'is' if total == 1 else 'are'} behind {where} and can lose the network."


def _alerts(c, user, net, cut, ports, effect, connectors):
    """The sentences that matter most: whole sites, and Stratum's own way in."""
    nodes, out = net.nodes, []
    gone = cut.down | cut.lost
    by_site = defaultdict(set)
    for i, d in nodes.items():
        if not d.offline or i in cut.down:
            by_site[d.site].add(i)
    offline = {s for s, ids in by_site.items() if ids and ids <= gone}
    internet = {nodes[i].site for i in cut.internet} - offline
    # A firewall that is itself the way out takes the site's internet with it.
    internet |= {
        nodes[i].site
        for i in cut.down
        if i in cut.exits
        and nodes[i].site not in offline
        and not any(nodes[x].site == nodes[i].site and x not in gone for x in cut.exits)
    }

    def named(sites):
        seen = sorted(s for s in sites if _may_see(user, s))
        hidden = len(sites) - len(seen)
        return listed(seen + ([count(hidden, "other site")] if hidden else []))

    if offline:
        out.append(
            f"{named(offline)} {'goes' if len(offline) == 1 else 'go'} offline completely."
        )
    for site in sorted(by_site):
        left = by_site[site] - gone
        if (
            left
            and _may_see(user, site)
            and by_site[site] & cut.lost
            and all(nodes[i].gateway or i in cut.exits for i in left)
        ):
            names = sorted(nodes[i].name for i in left)
            out.append(
                f"Only {listed(names)} {'stays' if len(names) == 1 else 'stay'} "
                f"connected at {site}."
            )
    if internet:
        out.append(
            f"{named(internet)} {'loses its' if len(internet) == 1 else 'lose their'} "
            "internet connection."
        )
    sites, unknown = _tunnels(
        c,
        net,
        {i for i in gone | cut.internet if nodes[i].gateway or i in cut.exits},
    )
    sites -= offline
    if sites:
        out.append(
            f"The VPN {'tunnel' if len(sites) == 1 else 'tunnels'} to {named(sites)} "
            f"{'goes' if len(sites) == 1 else 'go'} down."
        )
    if unknown:
        out.append(
            f"{count(unknown, 'VPN tunnel')} to places outside Stratum "
            f"{'goes' if unknown == 1 else 'go'} down."
        )
    severed = []
    for name, site, device, port in connectors:
        if cut.gone(device, port):
            severed.append((name, site))
    if severed:
        out.append(
            f"The Stratum Sensor {listed([n for n, s in severed if _may_see(user, s)]) or 'of another site'} "
            "loses its connection, so Stratum sees nothing at the site meanwhile"
            + (" and cannot undo the change." if effect != "restart" else ".")
        )
    elif ports:
        blind = _blind(net, cut, ports, connectors)
        if blind:
            names = listed(sorted({nodes[i].name for i in blind}))
            out.append(
                f"Stratum reaches {names} through {'this port' if len(ports) == 1 else 'one of these ports'}"
                + (
                    ". It may not be able to turn it back on."
                    if effect in ("shut", "bounce")
                    else ". A mistake here can lock Stratum out."
                )
            )
    return out


def _blind(net, cut, ports, connectors):
    """The switches being changed that Stratum itself can no longer reach."""
    targets = {i for i, _ in ports}
    found = targets & cut.lost
    cables = {id(x) for x in cut.cables}
    after = _near(net, set(net.nodes), [x for x in net.cables if id(x) not in cables])
    before = _near(net, set(net.nodes), net.cables)
    placed = defaultdict(set)
    for _, site, device, _ in connectors:
        placed[site].add(device)
    for i in targets:
        homes = placed.get(net.nodes[i].site)
        if homes and i in _reach(homes, before):
            # The connector's place is known: only the way from there counts.
            (found.discard if i in _reach(homes, after) else found.add)(i)
    return found


def _kept(user, net, cut):
    """Devices whose way out led through the cut and that have a second one."""
    near = _near(net, set(net.nodes), net.cables)
    out = cut.exits or {i for i, d in net.nodes.items() if d.gateway}
    far, at = dict.fromkeys(out, 0), list(out)
    for i in at:
        for other in near[i]:
            if other not in far:
                far[other] = far[i] + 1
                at.append(other)
    names = set()
    for x in cut.cables:
        if not net.usable(x) or x.a not in far or x.b not in far:
            continue
        # The end further from the way out is the one that used this cable to get there.
        behind, before = (x.a, x.b) if far[x.a] > far[x.b] else (x.b, x.a)
        d = net.nodes[behind]
        if (
            far[behind] > far[before]
            and behind not in cut.down | cut.lost | cut.internet
            and not d.offline
            and _may_see(user, d.site)
        ):
            names.add(d.name)
    return names


def _notes(user, net, cut, hang, ports):
    """What Stratum does not know, so nobody trusts the list more than they should."""
    nodes, out = net.nodes, []
    targets = [nodes[i] for i in sorted(cut.down | {i for i, _ in cut.ports})]
    if hang.others:
        names = listed(
            sorted(
                {
                    f"{o['name']} ({o['where']})"
                    for o in hang.others
                    if _may_see(user, o["site"])
                }
            )
        )
        if names:
            out.append(
                f"Also connected here, but not in Stratum: {names}. Stratum cannot tell what is behind "
                f"{'it' if len({o['name'] for o in hang.others}) == 1 else 'them'}."
            )
    blind = [d.name for d in targets if not d.reads]
    if blind:
        out.append(
            f"{listed(blind)} {'does' if len(blind) == 1 else 'do'} not report neighbors (LLDP or CDP), so "
            "switches behind it can be missing from this list."
        )
    old = [d for d in targets if d.offline or d.stamp < net.t - OLD]
    if old:
        out.append(
            f"{listed([d.name for d in old])} {'has' if len(old) == 1 else 'have'} not answered "
            "recently. This is based on the last report."
        )
    channels = [
        p
        for i, p in ports
        if netsearch._AGGREGATE.match(p)
        and not hang.ends.get((i, port_key(p)))
        and (i, p) not in hang.known
    ]
    if channels:
        out.append(
            f"Stratum does not know which cables {listed(channels)} uses, so switches behind it can be "
            "missing from this list."
        )
    unsure = {
        nodes[far].name
        for x in net.cables
        for end, port, far in x.ends()
        if not port
        and any(end == i for i, _ in cut.ports)
        and _may_see(user, nodes[far].site)
    }
    if unsure:
        out.append(
            f"Stratum does not know which port leads to {listed(sorted(unsure))}. If it is this one, "
            "that loses its connection too."
        )
    if hang.unsure:
        out.append(
            f"{count(hang.unsure, 'phone or access point', 'phones and access points')} behind this port "
            f"{'is' if hang.unsure == 1 else 'are'} not listed, because Stratum does not know which VLANs "
            "they use."
        )
    if hang.maybe:
        out.append(
            f"{count(hang.maybe, 'more client')} {'is' if hang.maybe == 1 else 'are'} on a port-channel and "
            "can have a second path."
        )
    if hang.orphans:
        out.append(
            f"{count(hang.orphans, 'access point')} {'loses its' if hang.orphans == 1 else 'lose their'} "
            "wireless controller."
        )
    if cut.guessed:
        out.append(
            "Stratum does not know where the internet comes in here, so it counts the smaller part of the "
            "network as cut off."
        )
    here = {d.site for d in targets}
    loose = sorted(
        d.name
        for d in nodes.values()
        if d.site in here
        and d.id not in net.joined
        and d not in targets
        and d.role != "controller"
        and not d.offline
    )
    if loose:
        out.append(
            f"No cable is known for {listed(loose)}, so {'it is' if len(loose) == 1 else 'they are'} not "
            "counted. Add the link in the network diagram."
        )
    return out


def check(user, data: Question):
    """The answer for a dialog, before anything is sent."""
    require_admin(user)
    with db.engine.connect() as c:
        targets = [(t.device, t.port) for t in data.targets]
        return assess(c, user, targets, data.effect, data.change)
