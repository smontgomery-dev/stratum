"""Configure one switch from the console, for administrators who do not use its CLI.

An administrator opens a switch, and Stratum reads what it has: VLANs, IP interfaces,
static routes, port-channels, spanning tree and access lists. A form changes one of
them. Requests ride on the same jobs as port changes (port_config.py): whoever polls the
switch sends them, centrally or at the site, with the login stored for it. The device
calls live in drivers.switch_job, which reports an outcome code and plain items only.

Safety:
- A change names one item. Its form is turned into a whole item here and checked against
  what the switch has, and the driver checks every value again before it sends a line.
- The exact lines are shown first. The request names that plan by its digest, which
  includes the item as it was read. The driver reads it again and stops when it differs.
- Whatever can cut the switch off is only sent when the switch itself holds the undo
  (drivers "Safe undo"). The interface that Stratum uses to reach the switch keeps its
  address, its VRF and its state, and cannot be removed.
- Settings Stratum does not know are named and left alone. An item with settings that a
  change would lose is not changed.
- It follows Settings > Device writes > Port changes and the organization's approvals.
"""

import hashlib
import ipaddress
import json
import re
import secrets
from typing import Annotated, Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, ValidationError

import approvals
import config_save
import db
import drivers
import intake
import platforms
import port_config
import routing
from db import run
from port_config import SWITCH, Vlan
from tenancy import log, require_admin

TOPICS = drivers.SWITCH_TOPICS
Topic = Literal[
    "vlans",
    "interfaces",
    "routes",
    "lags",
    "stp",
    "acls",
    "routing",
    "mirrors",
    "networks",
    "tenants",
]
# Settings that belong to an address: they go when the interface moves to another VRF.
ON_ADDRESS = ("ip ", "ipv6", "standby", "vrrp", "hsrp", "glbp", "active-gateway")
NO_NAMES = {"routes": ("name",)}  # AOS-CX has none for static routes.
MANAGED = (
    "Stratum reaches this switch at the address of this interface, so its address, VRF "
    "and state stay as they are. Change them in the console of the switch."
)

NO_UNDO = (
    "This switch cannot undo a change by itself. If this cuts Stratum off, somebody has "
    "to put the settings back at the switch."
)

Text = Annotated[str, Field(max_length=255)]
Name = Annotated[str, Field(max_length=128)]


class Item(BaseModel):
    model_config = ConfigDict(extra="forbid")


# ---- what a poller reports. A connector is not trusted, so every field is bounded.


class VlanItem(Item):
    id: Vlan
    name: Name


class InterfaceItem(Item):
    name: Name
    kind: Literal["vlan", "port", "loopback", "management"]
    enabled: bool
    description: Text
    vrf: Name
    address: Name
    secondary: list[Name] = Field(max_length=256)
    relays: list[Name] = Field(max_length=64)
    acl_in: Name
    acl_out: Name
    other: list[Name] = Field(max_length=20)


class RouteItem(Item):
    vrf: Name
    prefix: Name
    next_hop: Name
    name: Name
    distance: Annotated[int, Field(ge=0, le=255)] | None
    locked: bool


class LagItem(Item):
    id: Annotated[int, Field(ge=0, le=99999)]
    description: Text
    lacp: Name
    members: list[Name] = Field(max_length=128)
    mode: Name
    access_vlan: Vlan | None
    native_vlan: Vlan | None
    allowed_vlans: str | None = Field(max_length=20000)


class StpVlans(Item):
    vlans: str = Field(max_length=20000)
    priority: Annotated[int, Field(ge=0, le=65535)]


class StpItem(Item):
    mode: Name
    priority: Annotated[int, Field(ge=0, le=65535)]
    vlans: list[StpVlans] = Field(max_length=16)


class RuleItem(Item):
    seq: Annotated[int, Field(ge=0, le=4294967295)]
    action: Name
    protocol: Name
    source: Name
    destination: Name
    port: Name
    established: bool
    log: bool


class AclItem(Item):
    name: Name
    rules: list[RuleItem] | None = Field(max_length=drivers.ACL_RULES)
    count: Annotated[int, Field(ge=0)]


class PortItem(Item):
    name: Name
    mode: Name
    channel: int | None
    enabled: bool


class MirrorItem(Item):
    name: Name
    sources: list[Name] = Field(max_length=256)
    way: Literal["both", "rx", "tx"]
    target: Name
    locked: bool


Vni = Annotated[int, Field(ge=1, le=drivers.FABRIC_VNIS)]
Mtu = Annotated[int, Field(ge=0, le=99999)]


class NetworkItem(Item):
    vlan: Vlan | None
    vni: Vni
    name: Name
    member: bool
    flood: Name
    arp: bool
    rt: Name
    svi: bool
    enabled: bool
    anycast: bool
    vrf: Name
    gateway: Name
    mtu: Mtu
    other: list[Name] = Field(max_length=20)


class TenantItem(Item):
    name: Name
    vni: Vni
    vlan: Vlan | None
    rt: Name
    member: bool
    svi: bool
    enabled: bool
    forward: bool
    mtu: Mtu
    asn: Name
    map: Name
    other: list[Name] = Field(max_length=20)


class FabricItem(Item):
    """What a Nexus needs for any network of a fabric."""

    features: list[Name] = Field(max_length=16)
    asn: Name
    gateway_mac: Name
    nve: bool
    enabled: bool
    bgp: bool
    source: Name
    address: Name
    shared: Name
    flood: Name
    arp: bool
    vpc: Annotated[int, Field(ge=0, le=99999)] | None
    rewrite: bool


class State(Item):
    vlans: list[VlanItem] = Field(max_length=4094)
    interfaces: list[InterfaceItem] = Field(max_length=5000)
    routes: list[RouteItem] = Field(max_length=20000)
    lags: list[LagItem] = Field(max_length=4096)
    ports: list[PortItem] = Field(max_length=2000)
    stp: StpItem | None
    acls: list[AclItem] = Field(max_length=2000)
    vrfs: list[Name] = Field(max_length=4096)
    routing: bool | None
    gateway: bool
    mirrors: list[MirrorItem] = Field(default_factory=list, max_length=200)
    # Nexus switches in a VXLAN fabric. Older connectors send none.
    fabric: FabricItem | None = None
    networks: list[NetworkItem] = Field(default_factory=list, max_length=4094)
    tenants: list[TenantItem] = Field(default_factory=list, max_length=4094)
    # Junos: how many aeN the switch has room for (chassis device-count).
    lag_count: Annotated[int, Field(ge=0, le=4096)] | None = None


def clean(outcome):
    """What is stored of a result: {"settings"}, {"offer"} or None."""
    if outcome.settings is not None:
        # Strict: True is no VLAN and "10" is no number.
        found = State.model_validate(outcome.settings, strict=True)
        settings = found.model_dump()
        if settings["lag_count"] is None:
            del settings["lag_count"]  # Only Junos has one.
        if settings["fabric"] is None:
            for key in ("fabric", "networks", "tenants"):
                del settings[key]
        return {"settings": settings}
    offer = drivers.ssh_key_line(outcome.offer) if outcome.code == "ssh_key" else None
    return {"offer": offer} if offer else None


# ---- what the forms send


class Form(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class VlanForm(Form):
    id: Vlan
    name: str = Field("", max_length=32)


class InterfaceForm(Form):
    kind: Literal["vlan", "loopback", "port"]
    # The VLAN or the number of the loopback. A port is named.
    number: Annotated[int, Field(ge=0, le=4094)] | None = None
    port: str = Field("", max_length=64)
    description: str = Field("", max_length=64)
    enabled: bool = True
    vrf: str = Field("", max_length=32)
    address: str = Field("", max_length=40)
    relays: list[Name] = Field(default_factory=list, max_length=drivers.RELAYS)
    acl_in: str = Field("", max_length=64)
    acl_out: str = Field("", max_length=64)


class RouteForm(Form):
    vrf: str = Field("", max_length=32)
    prefix: str = Field(min_length=1, max_length=40)
    next_hop: str = Field(min_length=1, max_length=40)
    name: str = Field("", max_length=50)
    distance: Annotated[int, Field(ge=1, le=255)] | None = None


class LagForm(Form):
    id: Annotated[int, Field(ge=0, le=4096)]
    description: str = Field("", max_length=64)
    lacp: Literal["active", "passive", "on"] = "active"
    members: list[Name] = Field(max_length=drivers.LAG_MEMBERS)
    mode: Literal["access", "trunk"] = "trunk"
    access_vlan: Vlan = 1
    native_vlan: Vlan = 1
    allowed_vlans: str = Field("all", max_length=2000)


class StpForm(Form):
    mode: str = Field(max_length=20)
    priority: Annotated[int, Field(ge=0, le=61440)] = drivers.STP_DEFAULT
    vlans: list[StpVlans] = Field(default_factory=list, max_length=16)


class RuleForm(Form):
    action: Literal["permit", "deny"]
    protocol: Literal["ip", "tcp", "udp", "icmp"] = "ip"
    source: str = Field("any", max_length=40)
    destination: str = Field("any", max_length=40)
    port: str = Field("", max_length=11)
    established: bool = False
    log: bool = False


class AclForm(Form):
    name: str = Field(max_length=63)
    rules: list[RuleForm] = Field(min_length=1, max_length=drivers.ACL_RULES)


class RoutingForm(Form):
    enabled: bool


class MirrorForm(Form):
    sources: list[Name] = Field(min_length=1, max_length=drivers.MIRROR_SOURCES)
    target: Name


class NetworkForm(Form):
    vlan: Vlan
    vni: Vni
    name: str = Field("", max_length=32)
    # The VRF and the gateway. Without a gateway the network is only a wire.
    vrf: str = Field("", max_length=32)
    gateway: str = Field("", max_length=40)
    mtu: Annotated[int, Field(ge=1500, le=drivers.FABRIC_MTU)] = 1500
    arp: bool = False
    # Broadcasts: "" as this switch does for its other networks, bgp or a group.
    flood: str = Field("", max_length=15)
    rt: str = Field("", max_length=21)


class TenantForm(Form):
    name: str = Field(min_length=1, max_length=32)
    vni: Vni
    vlan: Vlan
    mtu: Annotated[int, Field(ge=1500, le=drivers.FABRIC_MTU)] = drivers.FABRIC_MTU
    rt: str = Field("", max_length=21)


FORMS: dict[str, type[Form]] = {
    "vlans": VlanForm,
    "interfaces": InterfaceForm,
    "routes": RouteForm,
    "lags": LagForm,
    "stp": StpForm,
    "acls": AclForm,
    "routing": RoutingForm,
    "mirrors": MirrorForm,
    "networks": NetworkForm,
    "tenants": TenantForm,
}


class Change(BaseModel):
    model_config = ConfigDict(extra="forbid")
    topic: Topic
    # The item to change or remove, as the switch has it. Empty adds one.
    key: str = Field("", max_length=300)
    remove: bool = False
    values: dict = Field(default_factory=dict)
    save: bool = False
    confirm: bool = False
    # The digest of the reviewed plan. Without it the plan is returned, nothing is sent.
    approve: str | None = Field(None, max_length=64)
    # Send it even when the switch cannot hold an automatic undo.
    without_undo: bool = False
    # For the second administrator, when the organization requires approvals.
    reason: str = Field("", max_length=300)


class Trust(BaseModel):
    model_config = ConfigDict(extra="forbid")
    fingerprint: str = Field(max_length=120)


def bad(why):
    return HTTPException(422, why)


# ---------------------------------------------------------------- what the page shows


def _known(c, uid):
    """The newest configuration a poller reported: (items, when), or (None, None)."""
    row = run(
        c,
        """SELECT result,finished FROM port_jobs WHERE device=:i AND port=:p
        AND result IS NOT NULL AND code<>'ssh_key' ORDER BY seq DESC LIMIT 1""",
        i=uid,
        p=SWITCH,
    ).first()
    return (json.loads(row[0])["settings"], row[1]) if row else (None, None)


def _managed(c, uid, state):
    """The interface that has the address Stratum polls, or ""."""
    address = run(c, "SELECT address FROM devices WHERE id=:i", i=uid).scalar()
    for row in state["interfaces"] if state else ():
        if any(x.split("/")[0] == address for x in (row["address"], *row["secondary"])):
            return row["name"]
    return ""


def _offer(c, uid, latest):
    """The SSH key an administrator has to confirm, or None."""
    if not latest or latest["code"] != "ssh_key" or not latest["result"]:
        return None
    line = json.loads(latest["result"])["offer"]
    held = routing.host_key(c, uid)
    if held == line:
        return None  # Trusted in the meantime.
    return {
        "fingerprint": drivers.ssh_fingerprint(line),
        "algorithm": line.split()[0],
        "changed": bool(held),
    }


def _here(row):
    """Whether Stratum configures this switch. One behind a FortiGate or a UniFi console
    is reached through that."""
    return row["platform"] in TOPICS and (
        not row["parent"] or row["platform"] in port_config.THROUGH_PARENT
    )


def _view(c, user, row):
    platform = row["platform"]
    supported = _here(row)
    port_config._expire(c, row["id"])
    state = read_at = None
    if supported and user["role"] == "admin":
        # Access lists and addresses are for those who may change them.
        state, read_at = _known(c, row["id"])
    latest = port_config._latest(c, row["id"], SWITCH)
    job = port_config._job(platform, latest)
    if job:
        job.pop("config")
    blocked = (
        port_config._blocked(c, user, row, True)
        if supported
        else "Stratum cannot configure this device from here."
    )
    if supported and user["role"] != "admin":
        blocked = "Administrator access is required to configure a switch."
    known = drivers._syntax(platform)
    return {
        "supported": supported,
        "platform": platforms.REGISTRY[platform].label or platform,
        "topics": list(TOPICS.get(platform, ())) if supported else [],
        "state": state,
        "read": read_at,
        "managed": _managed(c, row["id"], state),
        "stp_modes": list(drivers.STP_MODES.get(known, ())),
        # What the forms leave out here, by topic, and the kinds of IP interface.
        "gaps": {
            t: list(f) for t, f in drivers.SWITCH_GAPS.get(platform, NO_NAMES).items()
        }
        if platform in drivers.SWITCH_GAPS or platform == "aoscx"
        else {},
        "kinds": list(drivers.SWITCH_KINDS.get(platform, ("vlan", "port", "loopback"))),
        "blocked": blocked,
        "can_enable": bool(
            supported and not port_config.enabled(c) and user.get("platform_admin")
        ),
        "can_save": bool(
            supported
            and (
                config_save.support(platform)[0] == "send"
                or platform in drivers.SWITCH_SAVES
            )
            and config_save.enabled(c)
        ),
        "approval": approvals.required(c, row["tenant"]),
        "offer": _offer(c, row["id"], latest),
        "job": job,
    }


def _switch(c, user, uid):
    row = port_config._device(c, user, uid)
    if not _here(row):
        raise HTTPException(409, "Stratum cannot configure this device from here.")
    return row


def view(user, uid):
    with db.engine.begin() as c:
        return _view(c, user, port_config._device(c, user, uid))


def _read(c, user, row):
    port_config._queue(c, user, row, SWITCH, "read", {"kind": "switch", "op": "read"})


def read(user, uid):
    """Queue a read of the switch's configuration."""
    require_admin(user)
    with db.engine.begin() as c:
        row = _switch(c, user, uid)
        _read(c, user, row)
        return _view(c, user, row)


def trust(user, uid, data):
    """Trust the SSH key the switch presented to the last request, and read it."""
    require_admin(user)
    with db.engine.begin() as c:
        row = _switch(c, user, uid)
        latest = port_config._latest(c, uid, SWITCH)
        offer = _offer(c, uid, latest)
        if not offer or offer["fingerprint"] != data.fingerprint:
            raise HTTPException(
                409, "The switch now presents a different SSH key. Read it again."
            )
        run(
            c,
            "UPDATE devices SET ssh_key=:k WHERE id=:i",
            k=json.loads(latest["result"])["offer"],
            i=uid,
        )
        log(c, user["name"], "trust SSH key", uid, row["tenant"], row["site"])
        _read(c, user, row)
        return _view(c, user, row)


# ---------------------------------------------------------------- from a form to an item


def _about(text, before):
    """A description. One the switch already has may hold characters Stratum would not
    send."""
    if text == before.get("description", "") or drivers._text_ok(text):
        return text
    raise bad(
        "The description can use letters, numbers, spaces and "
        ". _ - : / ( ) [ ] , # & + @ = *."
    )


def _address(text):
    if not text:
        return ""
    try:
        found = str(ipaddress.IPv4Interface("/".join(text.replace("/", " ").split())))
    except ValueError:
        found = ""
    if not found or not ("/" in text or " " in text):
        raise bad("Write the address with its mask, such as 10.0.20.1/24.")
    if not drivers._address_ok(found):
        raise bad(f"{text} is not an address a switch can have in that network.")
    return found


def _host(text, what):
    if not drivers._host_ok(text):
        raise bad(f"{what} is an IPv4 address, such as 10.0.0.5.")
    return text


def _network(text, what):
    if text.lower() in ("default", "any", "0.0.0.0"):
        return "0.0.0.0/0"
    if not ("/" in text or " " in text):
        raise bad(f"Write the {what} with its mask, such as 10.20.0.0/16.")
    text = "/".join(text.replace("/", " ").split())
    try:
        wide = str(ipaddress.IPv4Network(text, strict=False))
        return str(ipaddress.IPv4Network(text))
    except ipaddress.AddressValueError:
        pass
    except ValueError:
        if "wide" in locals():
            raise bad(f"{text} is one address in a network. Use {wide}.") from None
    raise bad(f"Write the {what} with its mask, such as 10.20.0.0/16.")


def _vrf(state, name):
    if name and name not in state["vrfs"]:
        raise bad(f"The switch has no VRF {name}.")
    return name


def _vlan_item(platform, state, form, before):
    if form.id == 1 or 1002 <= form.id <= 1005:
        raise bad(f"VLAN {form.id} belongs to the switch and stays as it is.")
    if platform == "sonic" and form.name:
        raise bad("SONiC has no names for VLANs.")
    if platform == "junos":
        if before and form.name != before["name"]:
            raise bad(
                "On Junos other settings use this name, so it stays. Remove the VLAN "
                "and add it again to give it another one."
            )
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,31}", form.name):
            raise bad(
                "Junos wants a name for every VLAN: letters, numbers, _ and -, starting "
                "with a letter."
            )
    if form.name and form.name != before.get("name"):
        if not drivers.VLAN_LABEL.fullmatch(form.name):
            raise bad(
                "The name can use letters, numbers and . _ -, without spaces, and "
                "starts with a letter or number."
            )
        for row in state["vlans"]:
            if row["id"] != form.id and row["name"].lower() == form.name.lower():
                raise bad(f"VLAN {row['id']} already has this name.")
    return {"id": form.id, "name": form.name}


def _interface_item(platform, state, form, before):
    if before:
        name, kind = before["name"], before["kind"]
    elif form.kind == "port":
        name, kind = form.port, "port"
        port = next((p for p in state["ports"] if p["name"] == name), None)
        lag = next(
            (
                x
                for x in state["lags"]
                if drivers.switch_name(drivers._syntax(platform), "lag", x["id"])
                == name
            ),
            None,
        )
        if not port and not lag:
            raise bad("Choose a port of this switch.")
        if port and port["channel"] is not None:
            raise bad(
                f"{name} belongs to port-channel {port['channel']}. Choose that instead."
            )
    else:
        kind = form.kind
        if form.number is None or kind == "vlan" and form.number == 0:
            raise bad(
                "Choose the VLAN."
                if kind == "vlan"
                else "Give the loopback a number, such as 0."
            )
        if kind not in drivers.SWITCH_KINDS.get(platform, (kind,)):
            raise bad("Stratum adds IP interfaces only for VLANs on this switch.")
        name = drivers.switch_name(drivers._syntax(platform), kind, form.number)
    linked: list[str] = []
    if platform in drivers.SWITCH_GAPS and kind == "vlan" and not before:
        # Most of these would add the VLAN along with its interface.
        vlan = next((x for x in state["vlans"] if x["id"] == form.number), None)
        if not vlan:
            raise bad(f"The switch has no VLAN {form.number}. Add it first.")
        if platform == "junos":
            linked = [f"VLAN {vlan['name']}"]
        if any(f"VLAN {vlan['name']}" in x["other"] for x in state["interfaces"]):
            raise HTTPException(409, f"VLAN {form.number} already has an IP interface.")
    item = {
        **(before or {"secondary": [], "other": linked}),
        "name": name,
        "kind": kind,
        "enabled": form.enabled,
        "description": _about(form.description, before),
        "vrf": _vrf(state, form.vrf) if form.vrf != before.get("vrf") else form.vrf,
        "address": _address(form.address),
        "relays": list(
            dict.fromkeys(_host(x.strip(), "A DHCP server") for x in form.relays if x)
        ),
        "acl_in": form.acl_in,
        "acl_out": form.acl_out,
    }
    if not item["address"] and not before:
        raise bad("Give the interface an address, such as 10.0.20.1/24.")
    if item["secondary"] and not item["address"]:
        raise bad(
            f"{name} also has {', '.join(item['secondary'])}. The switch does not let "
            "the first address go before those."
        )
    lists = {x["name"] for x in state["acls"]}
    for way in ("acl_in", "acl_out"):
        if item[way] and item[way] != before.get(way) and item[way] not in lists:
            raise bad(f"The switch has no access list {item[way]}.")
    if item["address"] and (item["address"], item["vrf"]) != (
        before.get("address"),
        before.get("vrf"),
    ):
        net = ipaddress.IPv4Interface(item["address"]).network
        for row in state["interfaces"]:
            if row["name"] == name or row["vrf"] != item["vrf"]:
                continue
            for text in filter(None, (row["address"], *row["secondary"])):
                if net.overlaps(ipaddress.ip_interface(text).network):
                    raise bad(f"{row['name']} already uses {text} in this network.")
    return item


def _route_item(platform, state, form, before):
    if form.name and form.name != before.get("name"):
        if platform == "aoscx":
            raise bad("AOS-CX has no names for static routes.")
        if not drivers.ROUTE_NAME.fullmatch(form.name):
            raise bad("The name can use letters, numbers and . _ -, without spaces.")
    usual = drivers.ROUTE_DEFAULT.get(platform, 1)
    if platform == "sonic" and form.distance not in (None, usual):
        raise bad("Stratum cannot set a distance on SONiC.")
    if platform in drivers.SWITCH_GAPS:
        # A second next hop would share the traffic, or replace the first.
        prefix = _network(form.prefix, "network")
        for r in state["routes"]:
            if (r["vrf"], r["prefix"]) == (form.vrf, prefix) and r != before:
                raise HTTPException(
                    409,
                    "The switch already has a route to this network. Change that one.",
                )
    return {
        "vrf": _vrf(state, form.vrf),
        "prefix": _network(form.prefix, "network"),
        "next_hop": _host(form.next_hop, "The next hop"),
        "name": form.name,
        "distance": None if form.distance == usual else form.distance,
        "locked": False,
    }


def _lag_item(platform, state, form, before):
    top = drivers.LAG_MAX[drivers._syntax(platform)]
    first = drivers.LAG_FIRST.get(platform, 1)
    if not first <= form.id <= top:
        raise bad(f"The number of a port-channel is {first} to {top} on this switch.")
    members = sorted(set(form.members), key=drivers._natural)
    ports = {p["name"]: p for p in state["ports"]}
    for name in members:
        port = ports.get(name)
        if not port:
            raise bad(f"{name} is not a port of this switch.")
        if name in before.get("members", []):
            continue
        if port["channel"] is not None:
            raise bad(f"{name} already belongs to port-channel {port['channel']}.")
        if port["mode"] == "routed":
            raise bad(f"{name} is a routed port. Remove its IP interface first.")
    if not members:
        raise bad("Choose at least one port. To take the last one out, remove it all.")
    item = {
        "id": form.id,
        "description": _about(form.description, before),
        "lacp": before.get("lacp") or form.lacp,
        "members": members,
    }
    if before:
        return {**item, **{k: before[k] for k in drivers.LAG_VLANS}}
    # What the switch reports for the settings the other mode uses.
    item.update(mode=form.mode, access_vlan=1, native_vlan=1, allowed_vlans="all")
    if form.mode == "access":
        item["access_vlan"] = form.access_vlan
        return drivers.other_settled(item) if platform in drivers.PORT_OTHERS else item
    try:
        allowed = drivers.vlan_text(drivers.vlan_members(form.allowed_vlans))
    except ValueError:
        raise bad("Allowed VLANs are a list such as 10,20,30-40, or all.") from None
    if allowed == "none":
        raise bad("Allow at least one VLAN.")
    if platform in drivers.PORT_OTHERS:
        # These keep the tagged VLANs as a list, apart from the untagged one.
        if allowed == "all" and platform != "junos":
            raise bad("List the VLANs this port-channel carries, such as 10,20,30-40.")
        item = drivers.other_settled(
            {**item, "native_vlan": form.native_vlan, "allowed_vlans": allowed}
        )
        if item["allowed_vlans"] == "none":
            raise bad("Allow at least one VLAN besides the native VLAN.")
        return item
    if (
        platform == "aoscx"
        and allowed != "all"
        and form.native_vlan not in drivers.vlan_members(allowed)
    ):
        raise bad("On AOS-CX the native VLAN must be one of the allowed VLANs.")
    return {**item, "native_vlan": form.native_vlan, "allowed_vlans": allowed}


def _stp_item(platform, state, form, before):
    modes = drivers.STP_MODES[drivers._syntax(platform)]
    if before["mode"] not in modes:
        raise HTTPException(
            409,
            f"The switch uses spanning tree mode {before['mode']}, which Stratum leaves "
            "alone.",
        )
    if form.mode not in modes:
        raise bad("Choose one of the listed modes.")
    if platform == "junos" and form.mode != before["mode"]:
        raise bad(
            "Junos lists its ports below the protocol it runs. Change the protocol in "
            "the console; the priority can be set here."
        )
    if form.priority % 4096 or any(x.priority % 4096 for x in form.vlans):
        raise bad("A priority is a multiple of 4096, from 0 to 61440.")
    each: dict[int, int] = {}
    for line in form.vlans:
        try:
            wanted = drivers.vlan_members(line.vlans)
        except ValueError:
            raise bad("Write the VLANs as a list, such as 10,20,30-40.") from None
        if twice := wanted & each.keys():
            raise bad(f"VLAN {min(twice)} is listed twice.")
        each.update(dict.fromkeys(wanted, line.priority))
    priority = form.priority
    if platform == "os10" and form.mode not in drivers.STP_WHOLE:
        # OS10 reports the priority of the mode it runs, and this mode has one for
        # each VLAN.
        priority = drivers.STP_DEFAULT
    return {
        "mode": form.mode,
        "priority": priority,
        "vlans": drivers.stp_rows(each),
    }


def _acl_item(platform, state, form, before):
    if not drivers.ACL_NAME.fullmatch(form.name):
        raise bad(
            "The name can use letters, numbers and . _ -, without spaces, and starts "
            "with a letter."
        )

    def place(text):
        if text.lower() in ("", "any"):
            return "any"
        if drivers._host_ok(text):
            return text + "/32"
        found = _network(text, "address")
        return "any" if found == "0.0.0.0/0" else found

    rules = []
    for n, r in enumerate(form.rules, 1):
        port = "-".join(x.strip() for x in r.port.split("-"))
        if port and r.protocol not in ("tcp", "udp"):
            raise bad(f"Rule {n}: only TCP and UDP have ports.")
        if port and not drivers._port_ok(port):
            raise bad(f"Rule {n}: a port is a number, or a range such as 5000-5010.")
        if r.established and r.protocol != "tcp":
            raise bad(f"Rule {n}: only TCP has replies to match.")
        rules.append(
            {
                **r.model_dump(),
                "seq": n * 10,
                "port": port,
                "source": place(r.source),
                "destination": place(r.destination),
            }
        )
    alike = [{k: v for k, v in r.items() if k != "seq"} for r in rules]
    for n, r in enumerate(alike):
        if r in alike[:n]:
            raise bad(f"Rules {alike.index(r) + 1} and {n + 1} are the same.")
    return {"name": form.name, "rules": rules, "count": len(rules)}


def _routing_item(platform, state, form, before):
    if form.enabled and state["gateway"] and not _default(state):
        raise HTTPException(
            409,
            "The switch uses a default gateway, which stops working when routing is "
            "on. Add a static route for 0.0.0.0/0 with the same next hop first.",
        )
    return {"enabled": form.enabled}


def _mirror_item(platform, state, form, before):
    names = [drivers.port_name(drivers._syntax(platform), p) for p in form.sources]
    target = drivers.port_name(drivers._syntax(platform), form.target)
    if not target or not all(names):
        raise bad("Choose ports of this switch.")
    if target in names:
        raise bad("A port cannot get a copy of itself. Choose two different ports.")
    if platform == "unifi-device" and len(names) > 1:
        raise bad("A UniFi switch copies one port. Choose one.")
    name = before.get("name") or drivers.mirror_name(platform, state, target)
    if not name:
        raise HTTPException(
            409, "The switch has no room for another port mirror. Remove one first."
        )
    return {
        "name": name,
        "sources": sorted(set(names), key=drivers._natural),
        "way": "both",
        "target": target,
        "locked": False,
    }


FABRIC_NEEDS = {
    "evpn": "nv overlay evpn",
    "overlay": "feature nv overlay",
    "vn-segment": "feature vn-segment-vlan-based",
    "gateway": "feature fabric forwarding",
    "interface-vlan": "feature interface-vlan",
    "bgp": "feature bgp",
}


def _fabric(state, routed):
    """What a network needs of this switch. HTTPException when it is not there: the
    tunnel endpoint is built once, in the console (the guide under Tasks writes it)."""
    fabric = state.get("fabric")
    if not fabric or not fabric["nve"]:
        raise HTTPException(
            409,
            "This switch has no VXLAN tunnel endpoint (interface nve1). Set it up first: "
            "Operations › Wizards has the lines for a leaf.",
        )
    need = ["evpn", "overlay", "vn-segment", "bgp"]
    if routed:
        need += ["gateway", "interface-vlan"]
    missing = [FABRIC_NEEDS[x] for x in need if x not in fabric["features"]]
    if missing:
        raise HTTPException(
            409, f"The switch is missing {', '.join(missing)}. Add that in its console."
        )
    if not fabric["bgp"] or not fabric["source"] or not fabric["asn"]:
        raise HTTPException(
            409,
            "The tunnel endpoint of this switch does not learn over BGP EVPN, and "
            "Stratum adds networks only to fabrics that do.",
        )
    if routed and not fabric["gateway_mac"]:
        raise HTTPException(
            409,
            "The switch has no gateway MAC address for the fabric (fabric forwarding "
            "anycast-gateway-mac). Give it the one the other leaf switches have first.",
        )
    return fabric


def _segment(state, vlan, vni):
    """The VLAN a network or a tenant takes, as the switch has it now, or None."""
    if not drivers._segment_ok(vlan):
        raise bad(
            f"Choose a VLAN from 2 to {drivers.FABRIC_VLANS}. A Nexus keeps the others "
            "for itself."
        )
    for row in (*state["networks"], *state["tenants"]):
        if row["vni"] == vni:
            what = f"tenant {row['name']}" if "asn" in row else f"VLAN {row['vlan']}"
            raise HTTPException(409, f"VNI {vni} already belongs to {what} here.")
        if row["vlan"] == vlan:
            raise HTTPException(409, f"VLAN {vlan} already has VNI {row['vni']} here.")
    name = f"Vlan{vlan}"
    if any(x["name"] == name for x in state["interfaces"]):
        raise HTTPException(
            409,
            f"{name} already is an IP interface of this switch. Remove that one first, "
            "or choose another VLAN.",
        )
    return next((x for x in state["vlans"] if x["id"] == vlan), None)


def _target(text):
    if text and not drivers.ROUTE_TARGET.fullmatch(text):
        raise bad("A route target looks like 65000:10030.")
    return text


def _flood(state, fabric, wanted):
    """How broadcasts reach the other switches: as the other networks here do it."""
    if fabric["flood"] and wanted in ("", fabric["flood"]):
        return ""  # Already set for every network.
    if wanted:
        if wanted != "bgp" and not drivers._group_ok(wanted):
            raise bad("The multicast group is an address such as 239.1.1.30.")
        return wanted
    if any(x["flood"] not in ("", "bgp") for x in state["networks"]):
        raise bad(
            "The networks of this switch send broadcasts to a multicast group. Give "
            "this one a group too, such as 239.1.1.30."
        )
    return "bgp"


def _network_item(platform, state, form, before):
    if before:
        raise bad("Remove this network and add it again to change it.")
    gateway = _address(form.gateway)
    fabric = _fabric(state, bool(gateway))
    vlan = _segment(state, form.vlan, form.vni)
    name = form.name
    if vlan and vlan["name"]:
        name = vlan["name"]  # The name it has stays.
        if not drivers.VLAN_LABEL.fullmatch(name):
            raise bad(
                f"VLAN {form.vlan} is called {name} here, which Stratum cannot write. "
                "Rename it first."
            )
    elif name:
        _vlan_item(platform, state, VlanForm(id=form.vlan, name=name), {})
    if form.vrf and not gateway:
        raise bad("Give the network a gateway address, or leave out the tenant.")
    if form.vrf and all(x["name"] != form.vrf for x in state["tenants"]):
        raise HTTPException(
            409, f"This switch does not have the tenant {form.vrf} yet. Add that first."
        )
    if form.arp and not gateway:
        raise bad("Answering ARP on the switch needs a gateway address.")
    if gateway:
        net = ipaddress.IPv4Interface(gateway).network
        for row in state["interfaces"]:
            if row["vrf"] != form.vrf:
                continue
            for text in filter(None, (row["address"], *row["secondary"])):
                if net.overlaps(ipaddress.ip_interface(text).network):
                    raise bad(f"{row['name']} already uses {text} in this network.")
    routed = bool(gateway)
    return {
        "vlan": form.vlan,
        "vni": form.vni,
        "name": name,
        "member": True,
        "flood": _flood(state, fabric, form.flood),
        "arp": form.arp and not fabric["arp"],
        "rt": _target(form.rt),
        "svi": routed,
        "enabled": routed,
        "anycast": routed,
        "vrf": form.vrf,
        "gateway": gateway,
        "mtu": form.mtu if routed else 1500,
        "other": [],
    }


def _tenant_item(platform, state, form, before):
    if before:
        raise bad("Remove this tenant and add it again to change it.")
    fabric = _fabric(state, True)
    if not drivers.VRF_NAME.fullmatch(form.name) or form.name.lower() in (
        "default",
        "management",
    ):
        raise bad(
            "The name can use letters, numbers and . _ -, without spaces, and is not "
            "default or management."
        )
    if any(x.lower() == form.name.lower() for x in state["vrfs"]):
        raise HTTPException(
            409,
            f"The switch already has a VRF {form.name}. Give the tenant another name.",
        )
    if _segment(state, form.vlan, form.vni):
        raise HTTPException(
            409,
            f"The switch already has VLAN {form.vlan}. A tenant needs a VLAN that "
            "nothing else uses.",
        )
    return {
        "name": form.name,
        "vni": form.vni,
        "vlan": form.vlan,
        "rt": _target(form.rt),
        "member": True,
        "svi": True,
        "enabled": True,
        "forward": True,
        "mtu": form.mtu,
        "asn": fabric["asn"],
        "map": drivers.FABRIC_MAP,
        "other": [],
    }


ITEMS = {
    "vlans": _vlan_item,
    "interfaces": _interface_item,
    "routes": _route_item,
    "lags": _lag_item,
    "stp": _stp_item,
    "acls": _acl_item,
    "routing": _routing_item,
    "mirrors": _mirror_item,
    "networks": _network_item,
    "tenants": _tenant_item,
}


def _default(state):
    return any(r["prefix"] == "0.0.0.0/0" and not r["vrf"] for r in state["routes"])


def _wanted(platform, state, data):
    """(before, after) of a change. HTTPException with a plain sentence otherwise."""
    topic = data.topic
    before = {}
    if data.key or topic in ("stp", "routing"):
        before = drivers.switch_item(state, topic, data.key)
        if not before or "twice" in before:
            raise HTTPException(
                409, "The switch no longer has this. Read its configuration again."
            )
    if data.remove:
        if not before or topic in ("stp", "routing"):
            raise bad("Choose what to remove.")
        return before, {}
    try:
        form = FORMS[topic].model_validate(data.values)
    except ValidationError as exc:
        where = str(exc.errors()[0]["loc"][0]) if exc.errors()[0]["loc"] else "form"
        raise bad(f"Check this field: {where.replace('_', ' ')}.") from None
    after = ITEMS[topic](platform, state, form, before)
    key = drivers.switch_key(topic, after)
    if topic != "routes" and before and key != drivers.switch_key(topic, before):
        raise bad("Its number or name cannot be changed. Remove it and add a new one.")
    if key != drivers.switch_key(topic, before) and drivers.switch_item(
        state, topic, key
    ):
        raise HTTPException(409, f"The switch already has {_title(topic, after)}.")
    if before == after:
        raise bad("Nothing has changed.")
    return before, after


# ---------------------------------------------------------------- the review


def _title(topic, item):
    if topic == "vlans":
        return f"VLAN {item['id']}" + (f" {item['name']}" if item["name"] else "")
    if topic == "interfaces":
        return item["name"]
    if topic == "routes":
        return f"the route to {_where(item)}"
    if topic == "lags":
        return f"port-channel {item['id']}"
    if topic == "acls":
        return f"access list {item['name']}"
    if topic == "mirrors":
        return f"port mirror to {item['target']}"
    if topic == "networks":
        return f"network {item['name'] or item['vni']}"
    if topic == "tenants":
        return f"tenant {item['name']}"
    return "spanning tree" if topic == "stp" else "routing"


def _where(route):
    where = "everywhere else" if route["prefix"] == "0.0.0.0/0" else route["prefix"]
    return where + (f" in VRF {route['vrf']}" if route["vrf"] else "")


def rule_text(r):
    """An access list rule in words."""
    side = lambda x: "anyone" if x == "any" else x.removesuffix("/32")
    what = {"ip": "all traffic", "icmp": "ping (ICMP)"}.get(
        r["protocol"],
        r["protocol"].upper() + (f" port {r['port']}" if r["port"] else ""),
    )
    if r["established"]:
        what += " replies"
    return (
        f"{'Allow' if r['action'] == 'permit' else 'Block'} {what} from "
        f"{side(r['source'])} to {side(r['destination']).replace('anyone', 'anywhere')}"
        + (", logged" if r["log"] else "")
    )


def _rows(topic, item):
    """An item as (label, value) pairs, for the review."""
    if not item:
        return []
    if topic == "vlans":
        return [("Name", item["name"] or f"VLAN{item['id']:04d}")]
    if topic == "interfaces":
        return [
            ("Address", ", ".join(filter(None, (item["address"], *item["secondary"])))),
            ("VRF", item["vrf"]),
            ("Description", item["description"]),
            ("State", "On" if item["enabled"] else "Shut down"),
            ("DHCP servers", ", ".join(item["relays"])),
            ("Access list, traffic in", item["acl_in"]),
            ("Access list, traffic out", item["acl_out"]),
        ]
    if topic == "routes":
        return [
            ("To", _where(item)),
            ("Next hop", item["next_hop"]),
            ("Distance", str(item["distance"] or "Default")),
            ("Name", item["name"]),
        ]
    if topic == "lags":
        how = {"active": "LACP", "passive": "LACP (passive)", "on": "Without LACP"}
        vlans = (
            f"VLAN {item['access_vlan']}"
            if item["mode"] == "access"
            else f"Trunk, VLANs {item['allowed_vlans']}, native {item['native_vlan']}"
        )
        return [
            ("Ports", ", ".join(item["members"])),
            ("Mode", how.get(item["lacp"], item["lacp"])),
            ("VLANs", vlans),
            ("Description", item["description"]),
        ]
    if topic == "stp":
        out = [("Mode", item["mode"])]
        if item["mode"] in drivers.STP_WHOLE:
            return [*out, ("Priority", str(item["priority"]))]
        text = "; ".join(f"{x['priority']} for {x['vlans']}" for x in item["vlans"])
        return [*out, ("Priority", text or "Default for every VLAN")]
    if topic == "acls":
        return [
            (f"Rule {n}", rule_text(r)) for n, r in enumerate(item["rules"] or [], 1)
        ]
    if topic == "mirrors":
        return [
            ("Copy", ", ".join(item["sources"])),
            ("To", item["target"]),
            ("Direction", {"rx": "In only", "tx": "Out only"}.get(item["way"], "Both")),
        ]
    if topic == "networks":
        flood = {"bgp": "To every switch with this network", "": "As set for nve1"}
        return [
            ("VNI", str(item["vni"])),
            ("VLAN", str(item["vlan"] or "")),
            ("Name", item["name"]),
            ("Tenant", item["vrf"]),
            ("Gateway on every switch", item["gateway"]),
            ("Largest packet", f"{item['mtu']} bytes" if item["gateway"] else ""),
            ("Broadcasts", flood.get(item["flood"], f"Group {item['flood']}")),
            ("ARP answered by the switch", "Yes" if item["arp"] else ""),
            ("Route target", item["rt"].replace("auto", "Automatic")),
        ]
    if topic == "tenants":
        return [
            ("Tenant", item["name"]),
            ("VNI", str(item["vni"])),
            ("VLAN", str(item["vlan"] or "")),
            ("Route target", item["rt"] or "Automatic"),
            ("Networks shared through", f"BGP {item['asn']}" if item["asn"] else ""),
        ]
    return [("Routing between VLANs", "On" if item["enabled"] else "Off")]


def _changes(topic, before, after):
    old, new = dict(_rows(topic, before)), dict(_rows(topic, after))
    if not old:
        head = {"vlans": "VLAN", "lags": "Port-channel", "acls": "Access list"}
        first = (
            [(head[topic], str(drivers.switch_key(topic, after)))]
            if topic in head
            else [("Interface", after["name"])]
            if topic == "interfaces"
            else []
        )
        rows = [*first, *new.items()]
        return [{"label": k, "before": "", "after": v} for k, v in rows if v]
    if not new:
        rows = [(k, v) for k, v in old.items() if v]
        return [{"label": k, "before": v, "after": "Removed"} for k, v in rows]
    return [
        {"label": k, "before": old.get(k, ""), "after": new.get(k, "") or "None"}
        for k in {**old, **new}
        if old.get(k, "") != new.get(k, "")
    ]


def _users(state, latest, platform, vlan):
    """What uses a VLAN: ports at the last poll, and port-channels."""
    ports = [
        p["port"]
        for p in latest.get("ports") or []
        if isinstance(p, dict) and p.get("port") and str(p.get("vlan")) == str(vlan)
    ]
    return ports + [
        f"port-channel {x['id']}"
        for x in state["lags"]
        if x["mode"] == "access" and x["access_vlan"] == vlan
    ]


def _applied(state, name):
    return [
        x["name"] for x in state["interfaces"] if name in (x["acl_in"], x["acl_out"])
    ]


def _short(names):
    more = f" and {len(names) - 6} more" if len(names) > 6 else ""
    return ", ".join(names[:6]) + more


def _vni_of(state, vlan):
    """The VNI a VLAN has in the fabric, or None."""
    rows = (*state.get("networks", ()), *state.get("tenants", ()))
    return next((x["vni"] for x in rows if x["vlan"] == vlan), None)


def _judge_vlans(platform, state, latest, managed, before, after):
    if after:
        return [], False
    vlan = before["id"]
    if vlan == 1:
        raise HTTPException(409, "VLAN 1 belongs to the switch and stays.")
    if vni := _vni_of(state, vlan):
        raise HTTPException(
            409,
            f"VLAN {vlan} carries VNI {vni} of the VXLAN fabric. Remove that first under "
            "Network › VXLAN fabric.",
        )
    for row in state["interfaces"]:
        if (
            row["name"].lower().replace(" ", "") == f"vlan{vlan}"
            or f"VLAN {before['name']}" in row["other"]
        ):
            raise HTTPException(
                409, f"VLAN {vlan} has an IP interface. Remove that one first."
            )
    used = _users(state, latest, platform, vlan)
    if used:
        return [
            (
                f"{_short(used)} {'uses' if len(used) == 1 else 'use'} this VLAN and "
                "will lose the network."
            )
        ], True
    return ["Trunks stop carrying this VLAN."], True


def _judge_interfaces(platform, state, latest, managed, before, after):
    warn, serious = [], False
    now_, then = before or {}, after or {}
    name = (before or after)["name"]
    if now_ and now_["kind"] == "management":
        raise HTTPException(
            409, "The management port is set up in the console of the switch."
        )
    if (now_ or then)["kind"] not in drivers.SWITCH_KINDS.get(
        platform, ("vlan", "port", "loopback")
    ):
        raise HTTPException(
            409, "Stratum shows this interface and changes it only in the console."
        )
    moved = bool(now_ and then) and now_["vrf"] != then["vrf"]
    if name.startswith("Vlan") and now_:
        vlan = int(name[4:]) if name[4:].isdecimal() else 0
        for x in state.get("tenants", ()):
            if x["vlan"] == vlan:
                raise HTTPException(
                    409,
                    f"{name} connects tenant {x['name']} to the VXLAN fabric. Manage that "
                    "under Network › VXLAN fabric.",
                )
        fabric = _vni_of(state, vlan)
        if fabric and any(now_[k] != then.get(k) for k in ("address", "vrf")):
            warn.append(
                f"This is the gateway of VNI {fabric} in the VXLAN fabric, and the other "
                "switches keep the old settings. They have to be the same everywhere."
            )
            serious = True
    if name == managed and (
        not then or moved or any(now_[k] != then[k] for k in ("address", "enabled"))
    ):
        raise HTTPException(409, MANAGED)
    kept = [x for x in now_.get("other", []) if x.startswith(ON_ADDRESS)]
    if kept and moved:
        raise HTTPException(
            409,
            f"{name} also has settings Stratum does not show ({_short(kept)}), and "
            "moving it to another VRF would drop them. Move it in the console.",
        )
    if not then:
        extra = f" Its other settings go too: {_short(now_['other'])}." * bool(
            now_["other"]
        )
        warn.append(
            f"{name} becomes a switch port again. It stays shut down until you give it "
            f"a VLAN in Change ports and turn it on.{extra}"
            if now_["kind"] == "port"
            else f"Devices that use {now_['address'] or name} as their gateway lose "
            f"it.{extra}"
        )
        return warn, True
    if not now_:
        if then["kind"] == "port":
            port = next((p for p in state["ports"] if p["name"] == name), {})
            warn.append(
                f"{name} stops being a switch port. Whatever is plugged in loses its "
                "VLANs"
                + (", and this port is in use now." if _up(latest, name) else ".")
            )
            serious = port.get("enabled", True)
        elif then["kind"] == "vlan":
            vlan = int(re.findall(r"\d+", name)[-1])
            if all(x["id"] != vlan for x in state["vlans"]):
                warn.append(
                    f"The switch has no VLAN {vlan} yet, so this interface stays down "
                    "until you add it."
                )
        if state["routing"] is False and not then["vrf"]:
            warn.append(
                "Routing is not turned on, so the switch does not pass traffic between "
                "its VLANs yet. Turn it on under Static routes."
            )
    elif moved:
        warn.append(
            "Traffic through this interface stops until the other VRF has a way."
        )
        serious = True
    if now_ and now_["address"] != then["address"]:
        serious = True
        warn.append(
            f"Devices that use {now_['address'] or 'this interface'} as their gateway "
            "lose it."
        )
    if now_ and now_["enabled"] and not then["enabled"]:
        serious = True
        warn.append("Shutting it down stops all traffic through it.")
    for way in ("acl_in", "acl_out"):
        if then[way] and then[way] != now_.get(way, ""):
            serious = True
            warn.append(
                f"Access list {then[way]} takes effect at once. What it does not allow "
                "is blocked."
            )
    if name == managed and serious:
        warn.append("Stratum reaches this switch through this interface.")
    return warn, serious


def _up(latest, name):
    wanted = drivers.xe_port(name)
    return any(
        isinstance(p, dict)
        and drivers.xe_port(str(p.get("port"))) == wanted
        and p.get("state") in ("connected", "up")
        for p in latest.get("ports") or []
    )


def _judge_routes(platform, state, latest, managed, before, after):
    warn, serious = [], False
    if before and before["locked"]:
        raise HTTPException(
            409,
            "This route has settings Stratum does not show. Change it in the console.",
        )
    if before:
        serious = True
        if before["prefix"] == "0.0.0.0/0":
            warn.append(
                "This is the default route, the way out to every other network. A wrong "
                "one can cut off everything behind this switch."
            )
        elif not after:
            warn.append(f"The switch forgets this way to {before['prefix']}.")
    if after:
        hop = ipaddress.ip_address(after["next_hop"])
        near = [
            ipaddress.ip_interface(x)
            for row in state["interfaces"]
            if row["vrf"] == after["vrf"]
            for x in filter(None, (row["address"], *row["secondary"]))
        ]
        if any(hop == x.ip for x in near):
            raise bad(
                f"{hop} is an address of this switch. The next hop is a neighbor."
            )
        if not any(hop in x.network for x in near):
            warn.append(
                f"{hop} is not in a network of this switch, so the route may stay "
                "unused."
            )
    if after and state["routing"] is False and not after["vrf"]:
        warn.append("Routing is not turned on, so the switch does not use this yet.")
    return warn, serious


def _judge_lags(platform, state, latest, managed, before, after):
    if before and before["mode"] not in ("access", "trunk"):
        raise HTTPException(
            409,
            "This port-channel is a routed port or has a mode Stratum does not show. "
            "Look for it under IP interfaces.",
        )
    if after and before and before["lacp"] == "mixed":
        raise HTTPException(
            409,
            "The ports of this port-channel have different LACP modes. Correct that in "
            "the console first.",
        )
    old, new = before.get("members", []), after.get("members", [])
    warn = []
    if not after:
        warn.append(
            f"{_short(old) or 'Its ports'} will be shut down, so two cables without a "
            "port-channel cannot form a loop."
        )
        return warn, True
    if joined := [x for x in new if x not in old]:
        warn.append(
            f"{_short(joined)} {'takes' if len(joined) == 1 else 'take'} the VLANs of "
            "the port-channel and lose the network for a few seconds."
        )
        warn.append("The device at the other end needs the same port-channel.")
    if left := [x for x in old if x not in new]:
        warn.append(f"{_short(left)} will be shut down after leaving.")
    return warn, bool(joined or left)


def _judge_stp(platform, state, latest, managed, before, after):
    warn = ["The network can pause for up to 30 seconds while the switches settle."]
    if before["mode"] != after["mode"]:
        warn.append("All switches in the network should use the same mode.")
    return warn, True


def _judge_acls(platform, state, latest, managed, before, after):
    if before and before["rules"] is None and after:
        raise HTTPException(
            409,
            "This list has rules Stratum does not show. Change it in the console.",
        )
    used = _applied(state, (before or after)["name"])
    if not after:
        if used:
            raise HTTPException(
                409,
                f"{_short(used)} {'uses' if len(used) == 1 else 'use'} this list. Take "
                "it off there first.",
            )
        return [
            "Make sure nothing else uses it, such as SNMP, sign-ins to the switch or NAT."
        ], True
    warn = []
    for n, r in enumerate(after["rules"][:-1], 1):
        if (r["protocol"], r["source"], r["destination"]) == ("ip", "any", "any"):
            warn.append(
                f"Rule {n} is about all traffic, so the rules after it do nothing."
            )
            break
    if all(r["action"] == "deny" for r in after["rules"]):
        warn.append(
            "This list allows nothing: whatever no rule allows is blocked at the end."
        )
    if used:
        warn.append(f"It is in use on {_short(used)}, so this takes effect at once.")
    elif before:
        warn.append("If something else uses this list, this takes effect at once.")
    return warn, bool(before)


def _judge_routing(platform, state, latest, managed, before, after):
    if after["enabled"]:
        return ["The switch starts passing traffic between its VLANs."], True
    return ["Traffic between the VLANs of this switch stops."], True


def _judge_mirrors(platform, state, latest, managed, before, after):
    import port_mirror

    return port_mirror.judge(platform, state, latest, before, after)


def _judge_networks(platform, state, latest, managed, before, after):
    import fabric

    return fabric.judge("networks", state, latest, managed, before, after)


def _judge_tenants(platform, state, latest, managed, before, after):
    import fabric

    return fabric.judge("tenants", state, latest, managed, before, after)


JUDGES = {
    "vlans": _judge_vlans,
    "interfaces": _judge_interfaces,
    "routes": _judge_routes,
    "lags": _judge_lags,
    "stp": _judge_stp,
    "acls": _judge_acls,
    "routing": _judge_routing,
    "mirrors": _judge_mirrors,
    "networks": _judge_networks,
    "tenants": _judge_tenants,
}


def _harmless(topic, before, after):
    """Changes that cannot cut a switch off. They go without an undo on the switch."""
    if topic == "vlans":
        return bool(after)
    if topic == "acls":
        return not before
    if topic in ("interfaces", "lags") and before and after:
        same = ("description", "relays") if topic == "interfaces" else ("description",)
        return all(before[k] == after[k] for k in before if k not in same)
    return False


def _plan(c, row, state, data, chosen=()):
    platform = row["platform"]
    before, after = _wanted(platform, state, data)
    try:
        latest = json.loads(row["latest"] or "{}")
    except ValueError:
        latest = {}
    managed = _managed(c, row["id"], state)
    if data.topic == "mirrors":
        import port_mirror

        # Who is on the ports, which the last poll alone does not say.
        latest = {**latest, "places": port_mirror.places(c, row)}
    if data.topic in ("networks", "tenants"):
        import fabric

        # What the other switches of the fabric have, which this one does not say.
        latest = {**latest, "others": fabric.others(c, row, chosen)}
    warnings, serious = JUDGES[data.topic](
        platform, state, latest, managed, before, after
    )
    if not drivers.switch_valid(platform, data.topic, before, after):
        raise HTTPException(
            409,
            "This has a value Stratum does not send. Change it in the console of the "
            "switch.",
        )
    undo = "skip" if _harmless(data.topic, before, after) else "must"
    if data.topic == "mirrors":
        # It never goes to a port that leads anywhere (port_mirror.judge), so the undo
        # is a help here and not a condition.
        undo = "try"
    if data.topic in ("networks", "tenants") and after:
        # In a new VLAN there is nothing yet that could be cut off.
        new = all(x["id"] != after["vlan"] for x in state["vlans"])
        undo = "skip" if new else "must"
    if undo == "must" and platform not in drivers.SWITCH_UNDOES:
        # Said before anything is sent, instead of a refusal afterwards.
        undo, serious = "skip", True
        warnings = [*warnings, NO_UNDO]
    title = _title(data.topic, after or before)
    ports: list[str] = []
    if data.topic == "lags":
        ports = sorted(
            set(before.get("members", [])) ^ set(after.get("members", [])),
            key=drivers._natural,
        )
    elif data.topic == "interfaces" and (before or after)["kind"] == "port":
        ports = [(before or after)["name"]]
    elif data.topic == "mirrors" and after:
        ports = [after["target"]]
    return {
        "before": before,
        "after": after,
        "title": f"{'Remove' if not after else 'Change' if before else 'Add'} {title}",
        "changes": _changes(data.topic, before, after),
        "lines": drivers.switch_room(platform, state, data.topic, before, after)
        + drivers.switch_lines(platform, data.topic, before, after),
        "warnings": warnings,
        "needs_confirm": serious,
        "undo": undo,
        "undo_note": port_config.undo_note(platform, undo, undo == "must"),
        # Ports that lose their connection, for the what-if check (impact.py).
        "ports": ports,
        "digest": hashlib.sha256(
            json.dumps([row["id"], data.topic, before, after], sort_keys=True).encode()
        ).hexdigest(),
    }


def change(user, uid, data):
    """Return the plan of a change, or queue it once the plan is approved."""
    require_admin(user)
    with db.engine.begin() as c:
        return change_in(c, user, uid, data)


def change_in(c, user, uid, data, chosen=(), batch=None, position=0):
    """The same inside a transaction. chosen: every switch that gets this change with it
    (fabric.py), which a second administrator then decides on as one request."""
    row = _switch(c, user, uid)
    shown = _view(c, user, row)
    if shown["blocked"]:
        raise HTTPException(409, shown["blocked"])
    if data.topic not in shown["topics"]:
        raise HTTPException(409, "Stratum does not configure this on this switch.")
    if not shown["state"]:
        raise HTTPException(409, "Read the switch first.")
    if data.topic == "mirrors" and not data.remove and not intake.on(c, user["tenant"], row["site"]):  # fmt: skip
        # Removing one always works, also after the plugin was turned off.
        raise HTTPException(
            409,
            "Port mirrors are part of Stratum Intake. Add it under Relays › Plugins first.",
        )
    data.save = bool(data.save and shown["can_save"])
    plan = _plan(c, row, shown["state"], data, chosen)
    if data.approve is None:
        return {"plan": plan}
    if not secrets.compare_digest(data.approve, plan["digest"]):
        raise HTTPException(
            409, "The change differs from the one you reviewed. Review it again."
        )
    if plan["needs_confirm"] and not data.confirm:
        raise HTTPException(409, "Confirm that you have read the warnings.")
    skipped = plan["undo"] == "must" and data.without_undo
    warnings = list(plan["warnings"])
    if skipped:
        warnings.append(
            "Without automatic undo: if this cuts Stratum off, somebody has to put "
            "the settings back at the switch."
        )
    payload = {
        "switch": {
            "topic": data.topic,
            "before": plan["before"],
            "after": plan["after"],
            "undo": "skip" if skipped else plan["undo"],
            "save": data.save,
        },
        "title": plan["title"],
    }
    if shown["approval"]:
        key = drivers.switch_key(data.topic, plan["before"] or plan["after"])
        asked = approvals.ask(
            c,
            user,
            "switch",
            target=f"{row['id']} {data.topic} {key}"[:300],
            device=row,
            reason=data.reason,
            payload={
                **payload,
                "ports": plan["ports"],
                "changes": plan["changes"],
                "devices": [{"name": row["name"], "lines": plan["lines"]}],
                "warnings": warnings,
            },
            batch=batch,
            position=position,
        )
        return {**_view(c, user, row), "asked": asked}
    send(c, user, row, payload)
    return _view(c, user, row)


def send(c, user, row, payload):
    """Queue exactly the change that was reviewed, or approved by a second
    administrator."""
    job = payload["switch"]
    ref = port_config._queue(
        c, user, row, SWITCH, "apply", {"kind": "switch", "op": "apply", **job}
    )
    log(
        c,
        user["name"],
        "Switch change requested",
        row["id"],
        row["tenant"],
        row["site"],
        # What was changed and not to what: addresses stay out of the audit trail.
        {
            "topic": job["topic"],
            "action": "remove"
            if not job["after"]
            else "change"
            if job["before"]
            else "add",
            "save": job["save"],
        },
    )
    return ref
