"""The VXLAN fabric: Nexus switches that carry networks between each other over EVPN.

A leaf switch reports its tunnel endpoint, its peers, its VNIs and its BGP EVPN neighbors
about every five minutes beside a poll, and what it has configured about once an hour and
after every change (drivers.FabricMonitor). This module puts the switches that belong
together into fabrics, compares them, and serves Network › VXLAN fabric.

Most faults of a fabric are not visible on one switch: a gateway that differs on one leaf,
a VNI that one of two paired switches lacks, a route target nobody else imports. So each
switch is compared with the others, and the one that stands apart gets the finding.

- What a switch reports about itself is a problem at once (a tunnel, a neighbor).
- What only follows from comparing switches has to last HOLD seconds, because a change
  reaches one switch after the other.
- Findings become issues of the switch they are about, so alerts, incidents and the
  timeline work as for any other.

Networks and tenants are added and removed as topics of switch_config.py, one job for each
switch, with its review, the undo held by the switch, the read-back and the approval by a
second administrator. The tunnel endpoint itself is never changed.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import re
from collections import Counter
from typing import Annotated, Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

import db
import drivers
import issues
import port_config
import switch_config
from db import now, run
from tenancy import require_admin, scope

LOG = logging.getLogger(__name__)
HOLD = 900  # seconds a difference between switches lasts before it is an issue
STALE = 1800  # seconds after which the state of a switch says nothing about now
RECENT = 900  # seconds: a configuration this new needs no reading before a change
KINDS = {True: "fabric_down", False: "fabric_mismatch"}
RELEASE = (9, 3)  # The oldest NX-OS whose guides the changes were checked against.
SHOWN = 6


def _json(text, blank=None):
    try:
        return json.loads(text) if text else blank
    except ValueError:
        return blank


def _short(names):
    names = list(names)
    more = f" and {len(names) - SHOWN} more" if len(names) > SHOWN else ""
    return ", ".join(map(str, names[:SHOWN])) + more


# ------------------------------------------------------------------ from the poller


def poll(c, device, stamp, report):
    """From poll.record. The fabric must never cost the poll result."""
    if not isinstance(report, dict):
        return
    try:
        with c.begin_nested():
            store(c, device, stamp, report)
    except Exception:
        LOG.warning("Fabric readings skipped", exc_info=True)


def settings(found):
    """The configuration a poller reported, checked field by field. A connector is not
    trusted. None when it is not one."""
    if not isinstance(found, dict) or not found.get("fabric"):
        return None
    try:
        for rows, model in (
            ([found["fabric"]], switch_config.FabricItem),
            (found["networks"][:4094], switch_config.NetworkItem),
            (found["tenants"][:4094], switch_config.TenantItem),
        ):
            for x in rows:
                model.model_validate(x, strict=True)
    except (ValueError, KeyError, TypeError):
        return None
    return {k: found[k] for k in ("fabric", "networks", "tenants")}


def store(c, device, t, report):
    report = dict(report)
    config = settings(report.pop("config", None))
    if not report.get("vtep") and not report.get("sessions"):
        run(c, "DELETE FROM fabric_state WHERE device=:d", d=device)
        return _close(c, device, {}, t)
    _keep(c, device, t, state=report, config=config)
    _raise(c, device, t)


def learn(c, device, settings, t=None):
    """What a read or a change of the Configure page found (port_config.record)."""
    t = t or now()
    if not settings.get("fabric"):
        return
    keep = {k: settings[k] for k in ("fabric", "networks", "tenants")}
    try:
        with c.begin_nested():
            _keep(c, device, t, config=keep)
            _raise(c, device, t)
    except Exception:
        LOG.warning("Fabric settings skipped", exc_info=True)


def _keep(c, device, t, state=None, config=None):
    pack = lambda x: json.dumps(x, separators=(",", ":")) if x is not None else None
    run(
        c,
        """INSERT INTO fabric_state(device,stamp,state,config,config_at,found)
        VALUES(:d,:t,COALESCE(CAST(:s AS TEXT),'{}'),CAST(:conf AS TEXT),CAST(:a AS BIGINT),'{}') ON CONFLICT(device) DO UPDATE SET
        stamp=CASE WHEN CAST(:s AS TEXT) IS NULL THEN fabric_state.stamp ELSE excluded.stamp END,
        state=COALESCE(CAST(:s AS TEXT),fabric_state.state),
        config=COALESCE(CAST(:conf AS TEXT),fabric_state.config),
        config_at=COALESCE(CAST(:a AS BIGINT),fabric_state.config_at)""",
        d=device,
        # Without a state there is nothing yet that could be out of date.
        t=t if state is not None else 0,
        s=pack(state),
        conf=pack(config),
        a=t if config is not None else None,
    )


def _raise(c, device, t):
    """Open and close the issues of one switch. Every switch does this for itself with
    its own poll, so two pollers never write the same issue."""
    where = run(c, "SELECT tenant,site FROM devices WHERE id=:d", d=device).first()
    switches = _load(c, where.tenant)
    group = next((g for g in _groups(switches) if device in {s.id for s in g}), [])
    held = _json(
        run(c, "SELECT found FROM fabric_state WHERE device=:d", d=device).scalar(),
        {},
    )
    found, wanted = {}, {}
    # Syslog and the routing table may already have said that a neighbor is gone.
    gone = {
        word
        for r in run(
            c,
            """SELECT subject FROM issues WHERE device=:d AND closed IS NULL
            AND kind='neighbor_down'""",
            d=device,
        )
        for word in re.split(r"[ ()]", r.subject)
    }
    for x in findings(group, t):
        if x["device"] != device:
            continue
        key = f"{x['code']} {x['subject']}"
        since = found[key] = held.get(key, t)
        if x["hold"] and t - since < HOLD:
            continue
        if x["code"] == "session" and x["peer"] in gone:
            continue
        wanted[KINDS[x["down"]], issues.clean(x["subject"])] = x
    run(
        c,
        "UPDATE fabric_state SET found=:f WHERE device=:d",
        f=json.dumps(found, separators=(",", ":")),
        d=device,
    )
    _close(c, device, wanted, t)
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


def _close(c, device, wanted, t):
    for r in run(
        c,
        """SELECT kind,subject FROM issues WHERE device=:d AND closed IS NULL
        AND kind IN ('fabric_down','fabric_mismatch')""",
        d=device,
    ).all():
        if (r.kind, r.subject) not in wanted:
            issues.close_issue(c, device, r.kind, r.subject, t)


# ------------------------------------------------------------------ the switches


class Leaf:
    """One switch of a fabric: what it reported and what it has configured."""

    def __init__(self, row):
        self.id, self.name, self.site = row.id, row.name, row.site
        self.address, self.stamp = row.address, row.stamp
        self.config_at = row.config_at
        state = _json(row.state, {})
        config = _json(row.config, {})
        latest = _json(row.latest, {})
        self.model, self.release = latest.get("model"), latest.get("release")
        self.reached = latest.get("status") in ("online", "partial")
        self.vtep = state.get("vtep")
        self.peers = state.get("peers")
        self.vnis = {x["vni"]: x for x in state.get("vnis") or []}
        self.sessions = state.get("sessions") or []
        self.settings = config.get("fabric") or {}
        self.networks = {x["vni"]: x for x in config.get("networks") or []}
        self.tenants = {x["name"]: x for x in config.get("tenants") or []}
        self.asn = self.settings.get("asn") or state.get("asn") or ""
        self.router = state.get("router_id") or ""
        self.vpc = self.settings.get("vpc")
        own = self.vtep or {}
        self.own = own.get("address") or self.settings.get("address") or ""
        self.shared = own.get("shared") or self.settings.get("shared") or ""
        self.leaf = bool(self.vtep or self.settings.get("nve"))

    @property
    def addresses(self):
        return {self.own, self.shared, self.router} - {""}

    @property
    def vtep_at(self):
        """The address the others see its networks behind."""
        return self.shared or self.own

    def flood(self, network):
        return network["flood"] or self.settings.get("flood") or ""

    def arp(self, network):
        if network["arp"]:
            return True
        off = "suppress-arp disable" in network["other"]
        return bool(self.settings.get("arp") and not off)

    def fresh(self, t):
        return t - self.stamp < STALE


def _load(c, tenant, only=""):
    return [
        Leaf(r)
        for r in run(
            c,
            """SELECT d.id,d.name,d.site,d.address,d.latest,s.stamp,s.state,s.config,
            s.config_at FROM fabric_state s JOIN devices d ON d.id=s.device
            WHERE d.tenant=:t AND (:scope='' OR d.site=:scope)
            AND d.offline_at IS NULL ORDER BY d.name,d.id""",
            t=tenant,
            scope=only,
        )
    ]


def _names(leaf, other):
    """Whether one switch names the other as a peer or a neighbor."""
    seen = {x["address"] for x in leaf.peers or []}
    seen |= {x["address"] for x in leaf.sessions}
    return bool(seen & other.addresses)


def _belong(a, b):
    """Whether two switches are part of one fabric. Private addresses repeat between
    sites, so across sites both have to name each other."""
    one, two = _names(a, b), _names(b, a)
    if a.site != b.site:
        return one and two
    if one or two:
        return True
    alike = a.asn and a.asn == b.asn
    mac = a.settings.get("gateway_mac")
    alike = alike or mac and mac == b.settings.get("gateway_mac")
    held = lambda x: x.networks.keys() | x.vnis.keys()
    return bool(alike and held(a) & held(b))


def _groups(switches):
    """The switches as fabrics."""
    home = {s.id: s.id for s in switches}

    def root(x):
        while home[x] != x:
            home[x] = home[home[x]]
            x = home[x]
        return x

    # Only pairs that share an address or a site can belong together.
    for n, a in enumerate(switches):
        for b in switches[n + 1 :]:
            if root(a.id) != root(b.id) and _belong(a, b):
                home[root(b.id)] = root(a.id)
    groups: dict[str, list[Leaf]] = {}
    for s in switches:
        groups.setdefault(root(s.id), []).append(s)
    return list(groups.values())


def _pairs(group):
    """The vPC pairs: two switches of one site with the same vPC domain."""
    by: dict[tuple, list[Leaf]] = {}
    for s in group:
        if s.vpc is not None and s.leaf:
            by.setdefault((s.site, s.vpc), []).append(s)
    out = []
    for found in by.values():
        if len(found) > 2:
            # A domain number can repeat. The shared address says who belongs together.
            inner: dict[str, list[Leaf]] = {}
            for s in found:
                inner.setdefault(s.shared, []).append(s)
            out += [x for k, x in inner.items() if k and len(x) == 2]
        elif len(found) == 2:
            out.append(found)
    return out


# ------------------------------------------------------------------ what is wrong


def _find(leaf, code, subject, text, action, *, down=False, severity="", hold=None, **more):  # fmt: skip
    return {
        "device": leaf.id,
        "code": code,
        "subject": subject,
        "text": text,
        "action": action,
        "down": down,
        "severity": severity or ("critical" if down else "warning"),
        "hold": (not down) if hold is None else hold,
        **more,
    }


def findings(group, t):
    """The problems of one fabric, each about one switch."""
    out: list[dict] = []
    named = {a: s.name for s in group for a in s.addresses}
    # A pair answers at its shared address, which belongs to both.
    for a, b in _pairs(group):
        if a.shared and a.shared == b.shared:
            named[a.shared] = f"{a.name} and {b.name}"
    for s in group:
        if s.fresh(t) and s.reached:
            out += _running(s, named)
        if s.settings:
            out += _configured(s, group)
    out += _compared(group)
    out += _paired(group)
    out += _reaching(group, t)
    return out


def _running(s, named):
    """What the switch itself says does not work."""
    who = lambda x: f"{x} ({named[x]})" if x in named else x
    if s.vtep and not s.vtep["up"]:
        # Its peers and VNIs are down with it.
        yield _find(
            s,
            "nve",
            "nve1",
            "The tunnel interface nve1 is down, so no network reaches the other switches",
            f"Check that nve1 is not shut down and that {s.vtep['source'] or 'its loopback'} "
            "is up and has an address.",
            down=True,
        )
        return
    for x in s.sessions:
        if not x["up"]:
            yield _find(
                s,
                "session",
                f"EVPN {x['address']}",
                f"EVPN neighbor {who(x['address'])} is {x['state'] or 'down'}",
                "Check that both loopbacks can reach each other and that the AS numbers "
                "match on both sides.",
                down=True,
                peer=x["address"],
            )
    for x in s.peers or []:
        if not x["up"]:
            yield _find(
                s,
                "peer",
                f"VTEP {x['address']}",
                f"The tunnel to {who(x['address'])} is down",
                "Check the route to that address in the underlay, and nve1 on the other "
                "switch.",
                down=True,
            )
    for vni, x in s.vnis.items():
        if not x["up"]:
            what = f"tenant {x['vrf']}" if x["l3"] else f"VLAN {x['vlan']}"
            yield _find(
                s,
                "vni",
                f"VNI {vni}",
                f"VNI {vni} ({what}) is down",
                "Check that the VRF has this VNI and that its VLAN and VLAN interface "
                "are up."
                if x["l3"]
                else "Check that the VLAN exists, is active and has a port that is up.",
                down=True,
                severity="critical" if x["l3"] else "warning",
                hold=True,
            )


def _configured(s, group):
    """What one configuration lacks."""
    tenants = {name for x in group for name in x.tenants}
    for vni, x in s.networks.items():
        vlan = x["vlan"]
        if not x["member"]:
            yield _find(
                s,
                "member",
                f"VNI {vni}",
                f"VLAN {vlan} has VNI {vni}, but nve1 does not carry it",
                f"Add “member vni {vni}” under interface nve1, or remove the VNI from the "
                "VLAN.",
            )
            continue
        if vlan is None:
            yield _find(
                s,
                "vlan",
                f"VNI {vni}",
                f"nve1 carries VNI {vni}, but no VLAN has it",
                f"Give a VLAN “vn-segment {vni}”, or remove the VNI from nve1.",
            )
            continue
        if not s.flood(x) and "ingress-replication" not in " ".join(x["other"]):
            yield _find(
                s,
                "flood",
                f"VNI {vni}",
                f"VNI {vni} has no way for broadcasts, so ARP and DHCP stay on this switch",
                "Add ingress replication over BGP or a multicast group, the same as on "
                "the other switches.",
            )
        if not x["gateway"]:
            continue
        if not x["enabled"]:
            yield _find(
                s,
                "gateway",
                f"VNI {vni}",
                f"The gateway of VNI {vni} (Vlan{vlan}) is shut down",
                "Turn the VLAN interface on, or remove it.",
            )
        elif not x["anycast"]:
            yield _find(
                s,
                "anycast",
                f"VNI {vni}",
                f"Vlan{vlan} is not a fabric gateway, so devices lose it when they move to "
                "another switch",
                "Add “fabric forwarding mode anycast-gateway” to the VLAN interface.",
            )
        elif not s.settings["gateway_mac"]:
            yield _find(
                s,
                "mac",
                "Gateway MAC",
                "The switch has fabric gateways but no gateway MAC address",
                "Set “fabric forwarding anycast-gateway-mac” to the address the other "
                "switches use.",
            )
        if x["vrf"] in tenants and x["vrf"] not in s.tenants:
            yield _find(
                s,
                "tenant",
                f"Tenant {x['vrf']}",
                f"Tenant {x['vrf']} has no VNI here, so VNI {vni} reaches no other network "
                "across the fabric",
                "Add the tenant to this switch with the VNI the other switches use.",
            )
    for name, x in s.tenants.items():
        lacks = []
        if not x["member"]:
            lacks.append(f"“member vni {x['vni']} associate-vrf” under nve1")
        if x["vlan"] and not (x["svi"] and x["forward"] and x["enabled"]):
            lacks.append(f"a VLAN interface that is on, in the VRF, with “ip forward” (Vlan{x['vlan']})")  # fmt: skip
        if lacks:
            yield _find(
                s,
                "tenant",
                f"Tenant {name}",
                f"Tenant {name} cannot route between switches here",
                f"It lacks {' and '.join(lacks)}.",
            )


def _apart(rows):
    """[(switch, its value, the value of the others)] of those that differ from most.
    rows: (switch, value)."""
    counted = Counter(v for _, v in rows)
    if len(counted) < 2:
        return []
    most = max(counted.values())
    # The first of the values that are equally common, in the order of the names.
    usual = next(v for _, v in rows if counted[v] == most)
    return [(s, v, usual) for s, v in rows if v != usual]


def _compared(group):
    """What has to be the same on every switch and is not."""
    leafs = [s for s in group if s.settings]
    vnis: dict[int, list] = {}
    for s in leafs:
        for vni, x in s.networks.items():
            if x["member"] and x["vlan"]:
                vnis.setdefault(vni, []).append((s, x))
    for vni, rows in vnis.items():
        routed = [(s, x) for s, x in rows if x["gateway"]]
        same = "It has to be the same on every switch that has this network."
        for code, what, some in (
            (
                "vrf",
                "is in tenant {} here and in {} on the other switches",
                [(s, x["vrf"] or "default") for s, x in routed],
            ),
            (
                "address",
                "has gateway {} here and {} on the other switches",
                [(s, x["gateway"]) for s, x in routed],
            ),
            (
                "arp",
                "has ARP suppression {} here and {} on the other switches",
                [(s, "on" if s.arp(x) else "off") for s, x in rows],
            ),
            (
                "way",
                "sends broadcasts {} here and {} on the other switches",
                [(s, _way(s.flood(x))) for s, x in rows if s.flood(x)],
            ),
            (
                "target",
                "has route target {} here and {} on the other switches",
                [(s, _rt(x["rt"])) for s, x in rows if x["rt"] != "other"],
            ),
        ):
            for s, mine, usual in _apart(some):
                yield _find(
                    s, code, f"VNI {vni}", f"VNI {vni} {what.format(mine, usual)}", same
                )
    macs = [
        (s, s.settings["gateway_mac"])
        for s in leafs
        if s.settings["gateway_mac"] and any(x["anycast"] for x in s.networks.values())
    ]
    for s, mine, usual in _apart(macs):
        yield _find(
            s,
            "mac",
            "Gateway MAC",
            f"The gateway MAC address is {mine} here and {usual} on the other switches",
            "Devices that move between switches lose their gateway until this is the same "
            "everywhere.",
        )
    names: dict[str, list] = {}
    for s in leafs:
        for name, x in s.tenants.items():
            names.setdefault(name, []).append((s, x))
    for name, rows in names.items():
        for s, mine, usual in _apart([(s, x["vni"]) for s, x in rows]):
            yield _find(
                s,
                "routing",
                f"Tenant {name}",
                f"Tenant {name} has VNI {mine} here and {usual} on the other switches",
                "Both sides need the same VNI to route between them.",
            )
    yield from _targets(leafs, vnis)
    held: dict[str, list] = {}
    for s in group:
        if s.own:
            held.setdefault(s.own, []).append(s)
    for address, rows in held.items():
        for s in rows[1:]:
            yield _find(
                s,
                "twice",
                f"VTEP {address}",
                f"{rows[0].name} uses the tunnel address {address} too",
                "Give the loopback of nve1 an address that no other switch has. The two "
                "switches of a vPC pair share only the secondary address.",
                severity="critical",
            )


def _way(flood):
    return "to every switch" if flood == "bgp" else f"to group {flood}"


def _rt(text):
    return "automatic" if text in ("", "auto") else text


def _targets(leafs, vnis):
    """Automatic route targets hold the AS number, so they differ between two AS numbers
    unless a switch rewrites them."""
    if any(s.settings["rewrite"] for s in leafs):
        return
    seen = set()
    for vni, rows in vnis.items():
        auto = [(s, s.asn) for s, x in rows if x["rt"] in ("", "auto") and s.asn]
        for s, mine, usual in _apart(auto):
            if s.id in seen:
                continue
            seen.add(s.id)
            yield _find(
                s,
                "asn",
                "Route targets",
                f"Automatic route targets hold the AS number: {mine} here and {usual} on "
                f"{next(x.name for x, v in auto if v == usual)}, which both have VNI {vni}",
                "Use rewrite-evpn-rt-asn on the EVPN neighbors, or give each VNI the same "
                "route target everywhere.",
            )


def _paired(group):
    """The two switches of a vPC pair answer for each other."""
    for a, b in _pairs(group):
        if a.shared != b.shared:
            yield _find(
                b,
                "pair",
                "vPC pair",
                f"{b.name} and {a.name} are a vPC pair, but their shared tunnel address "
                f"differs ({b.shared or 'none'} and {a.shared or 'none'})",
                "Give the loopback of nve1 the same secondary address on both.",
                severity="critical",
            )
        for one, two in ((a, b), (b, a)):
            for vni, x in two.networks.items():
                mine = one.networks.get(vni)
                if not mine:
                    yield _find(
                        one,
                        "pair",
                        f"VNI {vni}",
                        f"{two.name} has VNI {vni} (VLAN {x['vlan']}) and this switch, its "
                        "vPC partner, does not",
                        "Add the network here too. Traffic arrives at either of the two.",
                    )
            for name, x in two.tenants.items():
                if name not in one.tenants:
                    yield _find(
                        one,
                        "pair",
                        f"Tenant {name}",
                        f"{two.name} has tenant {name} and this switch, its vPC partner, "
                        "does not",
                        "Add the tenant here too. Traffic arrives at either of the two.",
                    )
        for vni, x in b.networks.items():
            mine = a.networks.get(vni)
            if mine and mine["vlan"] and x["vlan"] and mine["vlan"] != x["vlan"]:
                yield _find(
                    b,
                    "pair",
                    f"VNI {vni}",
                    f"VNI {vni} is VLAN {x['vlan']} here and VLAN {mine['vlan']} on "
                    f"{a.name}, its vPC partner",
                    "Use the same VLAN on both switches of a pair.",
                )


def _reaching(group, t):
    """Two switches with the same network that do not see each other. Only where every
    switch announces its networks (replication over BGP): with multicast a peer appears
    with its first device."""
    leafs = [
        s
        for s in group
        if s.fresh(t)
        and s.reached
        and s.vtep
        and s.vtep["up"]
        and s.vtep_at
        and s.settings
        and s.peers is not None
        # Without a neighbor it sees nobody, which has a finding of its own.
        and any(x["up"] for x in s.sessions)
    ]
    mine = {
        s.id: {
            vni
            for vni, x in s.networks.items()
            if x["member"] and x["vlan"] and s.flood(x) == "bgp"
        }
        for s in leafs
    }
    for s in leafs:
        seen = {x["address"] for x in s.peers}
        for other in leafs:
            both = mine[s.id] & mine[other.id]
            if (
                not both
                or other.vtep_at == s.vtep_at
                or seen & {other.own, other.shared} - {""}
            ):
                continue
            yield _find(
                s,
                "reach",
                f"VTEP {other.vtep_at}",
                f"No tunnel to {other.name} ({other.vtep_at}), though both have "
                f"{'VNI' if len(both) == 1 else 'VNIs'} {_short(sorted(both))}",
                "Check that the EVPN routes arrive: the same route targets, and spine "
                "switches that send extended communities and reflect the routes.",
            )


# ------------------------------------------------------------------ the review


def others(c, row, chosen=()):
    """The rest of the fabric of a switch, for judge(). chosen: the switches that get
    the same change."""
    switches = _load(c, row["tenant"])
    group = next((g for g in _groups(switches) if row["id"] in {s.id for s in g}), [])
    if not group:
        # Not polled as a part of it yet: the switches of its site stand in.
        group = [s for s in switches if s.site == row["site"]]
    partner = next(
        (
            x
            for pair in _pairs(group)
            for x in pair
            if row["id"] in {s.id for s in pair} and x.id != row["id"]
        ),
        None,
    )
    return {
        "rest": [s for s in group if s.id != row["id"]],
        "partner": partner,
        "chosen": set(chosen),
    }


def _release(text):
    found = re.match(r"(\d+)\.(\d+)", str(text or ""))
    return (int(found[1]), int(found[2])) if found else None


def judge(topic, state, latest, managed, before, after):
    """(sentences for the review, whether to ask once more). HTTPException for a change
    that would not work, or that would take something else down."""
    release = _release(latest.get("release"))
    if release and release < RELEASE:
        raise HTTPException(
            409,
            f"This switch runs NX-OS {latest['release']}. Stratum changes networks of a "
            "fabric from NX-OS 9.3.",
        )
    seen = latest["others"]
    partner = seen["partner"]
    has = lambda s: (
        (after or before)["vni"] in s.networks
        if topic == "networks"
        else (after or before)["name"] in s.tenants
    )
    if partner and partner.id not in seen["chosen"] and has(partner) != bool(after):
        raise HTTPException(
            409,
            f"This switch and {partner.name} are a vPC pair and need the same networks. "
            f"Choose {partner.name} too.",
        )
    if not after:
        return _judge_removal(topic, state, latest, managed, before)
    rest = [s for s in seen["rest"] if s.settings]
    if topic == "networks":
        return _judge_network(state, latest, rest, partner, after)
    return _judge_tenant(state, rest, after)


def _differs(s, what, mine, there):
    raise HTTPException(
        409, f"{s.name} has {what} {there} for this, not {mine}. Both need the same."
    )


def _judge_network(state, latest, rest, partner, after):
    warn, serious = [], False
    vni, vlan = after["vni"], after["vlan"]
    known = state["fabric"]
    arp = after["arp"] or known["arp"]
    flood = after["flood"] or known["flood"]
    net = ipaddress.IPv4Interface(after["gateway"]).network if after["gateway"] else None  # fmt: skip
    for s in rest:
        for x in s.tenants.values():
            if x["vni"] == vni:
                raise HTTPException(
                    409, f"VNI {vni} belongs to tenant {x['name']} on {s.name}."
                )
        x = s.networks.get(vni)
        if x and x["member"]:
            if after["gateway"] and x["gateway"]:
                if after["gateway"] != x["gateway"]:
                    _differs(s, "the gateway", after["gateway"], x["gateway"])
                if after["vrf"] != x["vrf"]:
                    _differs(
                        s,
                        "the tenant",
                        after["vrf"] or "default",
                        x["vrf"] or "default",
                    )
            if arp != s.arp(x):
                word = {True: "on", False: "off"}
                _differs(s, "ARP suppression", word[arp], word[s.arp(x)])
            if s.flood(x) and flood != s.flood(x):
                _differs(s, "broadcasts", _way(flood), _way(s.flood(x)))
            if x["rt"] != "other" and _rt(after["rt"]) != _rt(x["rt"]):
                _differs(s, "the route target", _rt(after["rt"]), _rt(x["rt"]))
            if s is partner and x["vlan"] and x["vlan"] != vlan:
                raise HTTPException(
                    409,
                    f"{s.name} is the vPC partner and has this network in VLAN "
                    f"{x['vlan']}. Use the same VLAN here.",
                )
            if x["vlan"] and x["vlan"] != vlan:
                warn.append(f"{s.name} has this network in VLAN {x['vlan']}.")
            if (
                not after["rt"]
                and s.asn
                and s.asn != known["asn"]
                and not (known["rewrite"] or any(o.settings["rewrite"] for o in rest))
            ):
                serious = True
                warn.append(
                    f"{s.name} is in AS {s.asn} and this switch in AS {known['asn']}. "
                    "Automatic route targets then differ and the two do not reach each "
                    "other. Give the network a route target."
                )
        if net:
            for y in s.networks.values():
                if (
                    y["vni"] != vni
                    and y["gateway"]
                    and y["vrf"] == after["vrf"]
                    and ipaddress.IPv4Interface(y["gateway"]).network.overlaps(net)
                ):
                    raise HTTPException(
                        409,
                        f"VNI {y['vni']} on {s.name} already uses {y['gateway']} in this "
                        "tenant.",
                    )
    if rest and after["gateway"]:
        mac = known["gateway_mac"]
        for s in rest:
            theirs = s.settings["gateway_mac"]
            if theirs and theirs != mac:
                serious = True
                warn.append(
                    f"The gateway MAC address is {mac} here and {theirs} on {s.name}. "
                    "Devices that move between the two lose their gateway."
                )
                break
    if after["gateway"] and not after["vrf"]:
        warn.append(
            "Without a tenant the gateway is in the default VRF, next to the underlay, "
            "and other networks are not reached across the fabric."
        )
    if any(x["id"] == vlan for x in state["vlans"]):
        used = switch_config._users(state, latest, "nxos", vlan)
        warn.append(
            f"VLAN {vlan} is already here"
            + (f" with {_short(used)}" if used else "")
            + ". Its devices join the fabric at once."
        )
        serious = True
    if after["arp"]:
        warn.append(
            "Older Nexus models refuse ARP suppression until memory is set aside for it "
            "(hardware access-list tcam region arp-ether 256 double-wide), which needs a "
            "restart. The change is taken back if so."
        )
    return list(dict.fromkeys(warn)), serious


def _judge_tenant(state, rest, after):
    name, vni = after["name"], after["vni"]
    known, warn, serious = state["fabric"], [], False
    for s in rest:
        if vni in s.networks:
            raise HTTPException(
                409, f"VNI {vni} belongs to VLAN {s.networks[vni]['vlan']} on {s.name}."
            )
        for x in s.tenants.values():
            if x["name"] == name and x["vni"] != vni:
                _differs(s, "VNI", vni, x["vni"])
            if x["vni"] == vni and x["name"] != name:
                raise HTTPException(
                    409, f"VNI {vni} belongs to tenant {x['name']} on {s.name}."
                )
        x = s.tenants.get(name)
        if x and x["rt"] != "other" and _rt(x["rt"]) != _rt(after["rt"]):
            _differs(s, "the route target", _rt(after["rt"]), _rt(x["rt"]))
        if (
            x
            and not after["rt"]
            and s.asn != known["asn"]
            and not (known["rewrite"] or any(o.settings["rewrite"] for o in rest))
        ):
            serious = True
            warn.append(
                f"{s.name} is in AS {s.asn} and this switch in AS {known['asn']}. "
                "Automatic route targets then differ. Give the tenant a route target."
            )
    return list(dict.fromkeys(warn))[:SHOWN], serious


def _judge_removal(topic, state, latest, managed, before):
    vlan = before["vlan"]
    if vlan and managed == f"Vlan{vlan}":
        raise HTTPException(409, switch_config.MANAGED)
    extra = f" Its other settings go too: {_short(before['other'])}." * bool(
        before["other"]
    )
    if topic == "networks":
        used = switch_config._users(state, latest, "nxos", vlan) if vlan else []
        warn = [
            f"Devices in VLAN {vlan} on this switch lose "
            + ("their gateway and " if before["gateway"] else "")
            + f"the other switches of the fabric.{extra}"
            if vlan
            else f"nve1 stops carrying VNI {before['vni']}.{extra}"
        ]
        if used:
            warn.append(f"The VLAN is in use on {_short(used)}.")
        if vlan:
            warn.append(f"VLAN {vlan} itself stays, without its VNI.")
        return warn, True
    name = before["name"]
    if held := [x for x in state["networks"] if x["vrf"] == name]:
        raise HTTPException(
            409,
            f"Tenant {name} still has {_short(f'VNI {x['vni']}' for x in held)} on this "
            "switch. Remove those first.",
        )
    used = [
        x["name"]
        for x in state["interfaces"]
        if x["vrf"] == name and x["name"] != f"Vlan{vlan}"
    ]
    if used:
        raise HTTPException(
            409, f"Tenant {name} is still used by {_short(used)}. Move those first."
        )
    if "BGP neighbors" in before["other"]:
        raise HTTPException(
            409,
            f"Tenant {name} has BGP neighbors on this switch, which connect it to other "
            "networks. Remove it in the console.",
        )
    return [f"The VRF and VLAN {vlan} are removed from this switch.{extra}"], True


# ------------------------------------------------------------------ the console


class Target(BaseModel):
    model_config = ConfigDict(extra="forbid")
    device: Annotated[str, Field(min_length=1, max_length=80)]
    approve: str | None = Field(None, max_length=64)
    # A VLAN of its own, where a switch uses another number.
    vlan: Annotated[int, Field(ge=1, le=4094)] | None = None


class Read(BaseModel):
    model_config = ConfigDict(extra="forbid")
    devices: list[Annotated[str, Field(max_length=80)]] = Field(
        min_length=1, max_length=64
    )
    # Read again also what is recent.
    fresh: bool = False


class Change(BaseModel):
    model_config = ConfigDict(extra="forbid")
    topic: Literal["networks", "tenants"]
    remove: bool = False
    # The VNI of the network or the name of the tenant to remove.
    key: str = Field("", max_length=64)
    values: dict = Field(default_factory=dict)
    targets: list[Target] = Field(min_length=1, max_length=64)
    save: bool = False
    confirm: bool = False
    without_undo: bool = False
    reason: str = Field("", max_length=300)


def _switch_view(s, group, t):
    up = sum(x["up"] for x in s.peers or [])
    return {
        "id": s.id,
        "name": s.name,
        "site": s.site,
        "model": s.model,
        "release": s.release,
        "role": "leaf" if s.leaf else "spine",
        "asn": s.asn,
        "router_id": s.router,
        "vtep": s.own,
        "shared": s.shared,
        "vpc": s.vpc,
        "up": s.vtep["up"] if s.vtep else None,
        "read": s.stamp or None,
        "config_read": s.config_at,
        "fresh": s.fresh(t) and s.reached,
        "configured": bool(s.settings),
        "peers": None if s.peers is None else {"up": up, "all": len(s.peers)},
        "sessions": s.sessions,
        "peer_list": s.peers or [],
        "vnis": len(s.networks) or sum(not x["l3"] for x in s.vnis.values()),
    }


def _network_views(group):
    rows: dict[int, dict] = {}
    for s in group:
        if not s.leaf:
            continue
        plain = {v: x for v, x in s.vnis.items() if not x["l3"]}
        for vni in s.networks.keys() | plain.keys():
            x, live = s.networks.get(vni), plain.get(vni)
            row = rows.setdefault(
                vni,
                {
                    "vni": vni,
                    "name": "",
                    "vrf": "",
                    "gateway": "",
                    "mtu": 1500,
                    "arp": False,
                    "flood": "",
                    "rt": "",
                    "leafs": {},
                },
            )
            row["leafs"][s.id] = {
                "vlan": x["vlan"] if x else live["vlan"],
                "gateway": x["gateway"] if x else None,
                "up": live["up"] if live else None,
            }
            if not x:
                continue
            row["name"] = row["name"] or x["name"]
            row["arp"] = row["arp"] or s.arp(x)
            row["flood"] = row["flood"] or s.flood(x)
            row["rt"] = row["rt"] or (x["rt"] if x["rt"] not in ("auto", "other") else "")  # fmt: skip
            if x["gateway"] and not row["gateway"]:
                row.update(gateway=x["gateway"], vrf=x["vrf"], mtu=x["mtu"])
    return [rows[v] for v in sorted(rows)]


def _tenant_views(group):
    rows: dict[str, dict] = {}
    for s in group:
        if not s.leaf:
            continue
        live = {x["vrf"]: x for x in s.vnis.values() if x["l3"]}
        for name in s.tenants.keys() | live.keys():
            x, now_ = s.tenants.get(name), live.get(name)
            row = rows.setdefault(
                name,
                {
                    "name": name,
                    "vni": x["vni"] if x else now_["vni"],
                    "mtu": x["mtu"] if x else drivers.FABRIC_MTU,
                    "rt": "",
                    "leafs": {},
                },
            )
            row["leafs"][s.id] = {
                "vlan": x["vlan"] if x else None,
                "up": now_["up"] if now_ else None,
            }
            if x and x["rt"] not in ("", "other"):
                row["rt"] = row["rt"] or x["rt"]
    return sorted(rows.values(), key=lambda r: r["name"].lower())


def _title(group):
    asns = Counter(s.asn for s in group if s.asn)
    sites = sorted({s.site for s in group})
    return _short(sites) + (f" · AS {asns.most_common(1)[0][0]}" if len(asns) == 1 else "")  # fmt: skip


def overview(user, site=""):
    """Every fabric of this view: its switches, networks, tenants and problems."""
    t = now()
    with db.engine.connect() as c:
        seen = scope(user)
        switches = _load(c, seen["tenant"], seen["scope"])
        nexus = run(
            c,
            """SELECT count(*) FROM devices d WHERE d.platform='nxos'
            AND d.offline_at IS NULL AND d.tenant=:tenant
            AND (:scope='' OR d.site=:scope) AND (:site='' OR d.site=:site)""",
            site=site,
            **seen,
        ).scalar()
        first = {
            r.device: _json(r.found, {})
            for r in run(
                c,
                """SELECT s.device,s.found FROM fabric_state s JOIN devices d
                ON d.id=s.device WHERE d.tenant=:tenant""",
                tenant=seen["tenant"],
            )
        }
        blocked = ""
        if user["role"] != "admin":
            blocked = "Administrator access is required to change a fabric."
        elif not port_config.enabled(c):
            blocked = (
                "Port changes are turned off. A platform administrator can turn them on "
                "in Settings › Device writes."
            )
    fabrics = []
    for group in _groups(switches):
        if site and all(s.site != site for s in group):
            continue
        problems = [
            {
                **{
                    k: x[k] for k in ("device", "subject", "text", "action", "severity")
                },
                "name": next(s.name for s in group if s.id == x["device"]),
                "since": first.get(x["device"], {}).get(f"{x['code']} {x['subject']}"),
            }
            for x in findings(group, t)
        ]
        problems.sort(key=lambda x: (x["severity"] != "critical", x["name"], x["subject"]))  # fmt: skip
        fabrics.append(
            {
                "id": min(s.id for s in group),
                "title": _title(group),
                "switches": [_switch_view(s, group, t) for s in group],
                "networks": _network_views(group),
                "tenants": _tenant_views(group),
                "pairs": [[s.id for s in p] for p in _pairs(group)],
                "problem_count": len(problems),
                "problems": problems[:300],
            }
        )
    fabrics.sort(key=lambda f: (-len(f["switches"]), f["title"]))
    return {"fabrics": fabrics, "nexus": nexus, "blocked": blocked}


def _status(c, user, uid):
    row = switch_config._switch(c, user, uid)
    view = switch_config._view(c, user, row)
    return {
        "device": uid,
        "name": row["name"],
        "read": view["read"],
        "fabric": bool((view["state"] or {}).get("fabric")),
        "vrfs": [x["name"] for x in (view["state"] or {}).get("tenants") or []],
        "blocked": view["blocked"],
        "job": view["job"],
        "can_save": view["can_save"],
        "approval": view["approval"],
    }


def _each(c, user, ids, act):
    """act(uid) for every switch. One that cannot does not hold the others back. One the
    user does not see ends the request, as everywhere else."""
    out = []
    for uid in dict.fromkeys(ids):
        try:
            with c.begin_nested():
                out.append(act(uid))
        except HTTPException as err:
            if err.status_code == 404:
                raise
            out.append({"device": uid, "error": str(err.detail)})
    return out


def status(user, ids):
    """How the reads and changes of these switches stand."""
    require_admin(user)
    ids = [x for x in ids.split(",") if x][:64]
    with db.engine.begin() as c:
        return {"switches": _each(c, user, ids, lambda x: _status(c, user, x))}


def read(user, data):
    """Read the configuration of these switches, where the last read is not recent."""
    require_admin(user)

    def one(uid):
        row = switch_config._switch(c, user, uid)
        view = switch_config._view(c, user, row)
        if view["blocked"]:
            raise HTTPException(409, view["blocked"])
        recent = view["read"] and now() - view["read"] < RECENT
        busy = view["job"] and view["job"]["state"] in ("queued", "sending")
        if (data.fresh or not recent) and not busy:
            switch_config._read(c, user, row)
        return _status(c, user, uid)

    with db.engine.begin() as c:
        return {"switches": _each(c, user, data.devices, one)}


def change(user, data):
    """The plan for every switch, or, once each is approved by its digest, one job for
    each. Switches that refuse are named and do not hold the others back."""
    require_admin(user)
    import secrets

    ids = [x.device for x in data.targets]
    if len(set(ids)) != len(ids):
        raise HTTPException(422, "A switch is listed twice.")
    batch = secrets.token_hex(12) if len(ids) > 1 else None
    results = []
    with db.engine.begin() as c:
        for n, target in enumerate(data.targets):
            values = dict(data.values)
            if target.vlan and not data.remove:
                values["vlan"] = target.vlan
            one = switch_config.Change(
                topic=data.topic,
                key=data.key if data.remove else "",
                remove=data.remove,
                values=values,
                save=data.save,
                confirm=data.confirm,
                approve=target.approve,
                without_undo=data.without_undo,
                reason=data.reason,
            )
            try:
                with c.begin_nested():
                    row = switch_config._switch(c, user, target.device)
                    answer = switch_config.change_in(
                        c, user, target.device, one, ids, batch, n
                    )
            except HTTPException as err:
                if err.status_code == 404:
                    raise  # Nothing is queued for the others either.
                results.append({"device": target.device, "error": str(err.detail)})
                continue
            found = {"device": target.device, "name": row["name"]}
            if "plan" in answer:
                keep = (
                    "title",
                    "changes",
                    "lines",
                    "warnings",
                    "needs_confirm",
                    "undo",
                )
                plan = answer["plan"]
                found["plan"] = {k: plan[k] for k in (*keep, "undo_note", "digest")}
            else:
                found.update(asked=bool(answer.get("asked")), job=answer["job"])
            results.append(found)
    return {"switches": results}
