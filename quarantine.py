"""Quarantine a client: contain one device, and put everything back afterwards.

An administrator opens a client's profile, reviews the exact change and sends it. There
are four ways to hold a client:

- shut:  its switch port is shut down. This is what a wired client gets unless a person
  chooses otherwise,
- vlan:  its switch port moves to the site's quarantine VLAN, for a port that has to stay up,
- block: its controller, UniFi console or FortiGate refuses its MAC address,
- firewall: the site's FortiGate bans its IP addresses (firewall_ban.py), wherever it is
  connected. ``work`` checks the ban every HOLD seconds: it follows the client to a new
  address, and is set again when the FortiGate lost it.

The first two are port changes (port_config.py): the port is read first, only the reviewed
fields are sent, and the driver reads the port back and restores it on a mismatch. The
settings from before and during the quarantine are kept in ``undo``, so a release puts
back exactly what was there and stops when somebody changed the port in between. A block
is one entry on the controller (drivers.client_block), and only Stratum's entry is lifted.

A quarantine can end by itself (``hours``). ``work`` sends that release, follows the jobs
whose result nobody waited for, and watches for clients that got out: on another port or
network, on a port somebody changed on the switch, or probably back under another MAC
address. Those are alerts (kind "quarantine").

With change approvals on, a second administrator approves the quarantine together with its
timer, and separately any earlier release (approvals.py, kind "client"). Port quarantines
follow Settings › Device writes › Port changes; blocks have their own switch there, which
is off until a platform administrator turns it on.

What Stratum does not do: check that the quarantine VLAN is isolated, or follow a client to
another port on its own. Which clients it recommends to hold, and when it may do that without
a person, is in auto_quarantine.py.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import logging
import secrets
from typing import Annotated, Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.exc import IntegrityError

import approvals
import client_identity
import config_save
import db
import drivers
import firewall_access
import firewall_ban
import impact
import port_config
from db import now, run
from netsearch import BEYOND, LIVE, RANK, WRITE
from tenancy import log, require_admin, require_clients, scope

LOG = logging.getLogger(__name__)
SETTING = "quarantine"
AUTOMATION = "automation:"  # the actor of what an automation holds, with its id
EVERY = 15
WATCH = 60
OPEN = ("waiting", "applying", "active", "releasing")
OPEN_SQL = "state IN ('waiting','applying','active','releasing')"
HISTORY = 50
RETRY = 600  # a timed release that failed is tried again, less often each time
RETRY_MOST = 6 * 3600
SETTLED = WRITE + 300  # a place is written this often: a later sighting is a new one
METHODS = {
    "shut": "Shut the port",
    "vlan": "Move to the quarantine VLAN",
    "block": "Block on the controller",
    "firewall": "Block at the firewall",
}
HOLD = 600  # how often a ban at a firewall is checked
MISSED = 3  # checks in a row without an answer before somebody is told
SEEN = 86400  # an IP address counts as the client's own this long
# The change may have reached the device although nothing confirmed it.
UNSURE = ("unconfirmed", "lost", "partial", "undoing")
# Host names many devices share say nothing about which device came back.
COMMON = {"iphone", "ipad", "android", "localhost", "unknown", "macbook", "desktop"}

Vlan = Annotated[int, Field(ge=1, le=4094, strict=True)]
Hours = Annotated[int, Field(ge=1, le=720, strict=True)]


class Client(BaseModel):
    model_config = ConfigDict(extra="forbid")
    site: str = Field(min_length=1, max_length=80)
    mac: str = Field(min_length=1, max_length=64)


class Start(Client):
    method: Literal["vlan", "shut", "block", "firewall"]
    # Where the client was when the person looked. A client that moved is looked up again.
    # For method firewall: the firewall.
    device: str = Field(min_length=1, max_length=64)
    port: str = Field("", max_length=200)
    vlan: Vlan | None = None
    # The read of the port the change is made against (port_config).
    revision: str = Field("", max_length=64)
    hours: Hours | None = None
    save: bool = False
    restart_link: bool = False
    reason: str = Field("", max_length=300)
    confirm: bool = False
    # The digest of the reviewed plan. Without it the plan is returned, nothing is sent.
    approve: str | None = Field(None, max_length=64)


class Release(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = Field("", max_length=300)


class Extend(BaseModel):
    model_config = ConfigDict(extra="forbid")
    # From now. None keeps the client in quarantine until somebody releases it.
    hours: Hours | None = None


class Settings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    site: str = Field(min_length=1, max_length=80)
    vlan: Vlan | None = None


# ---------------------------------------------------------------- where the client is


def _site(c, user, site):
    if (
        user["scope"] not in ("", site)
        or not run(
            c,
            "SELECT 1 FROM sites WHERE tenant=:t AND name=:s",
            t=user["tenant"],
            s=site,
        ).first()
    ):
        raise HTTPException(404, "Site not found")


def _mac(value):
    mac = client_identity.mac_text(value)
    if not mac:
        raise HTTPException(422, "Give the client's full MAC address")
    return mac


def _place(c, tenant, mac, site=None):
    """The newest place that is really the client's own, not an uplink on the way."""
    for row in run(
        c,
        """SELECT p.*,d.name AS device_name,d.platform,d.parent,d.member,d.latest
        FROM client_places p JOIN devices d ON d.id=p.device
        WHERE p.tenant=:t AND p.mac=:m AND (:s='' OR p.site=:s)
        ORDER BY p.last_seen DESC,p.since DESC LIMIT 10""",
        t=tenant,
        m=mac,
        s=site or "",
    ).mappings():
        if RANK.get(row["how"], BEYOND) < BEYOND:
            return dict(row)
    return None


def _latest(row):
    try:
        found = json.loads(row["latest"] or "{}")
    except ValueError:
        return {}
    return found if isinstance(found, dict) else {}


def _port_item(latest, port):
    return next(
        (
            p
            for p in latest.get("ports") or []
            if isinstance(p, dict) and p.get("port") == port
        ),
        {},
    )


def _others(c, place):
    """The other clients that are on the same port now."""
    return [
        dict(r)
        for r in run(
            c,
            """SELECT p.mac,p.name,p.ip,p.vlan FROM client_places p
            WHERE p.device=:d AND p.port=:p AND p.mac<>:m AND p.last_seen>=:live
            AND NOT EXISTS (SELECT 1 FROM client_places n WHERE n.tenant=p.tenant
             AND n.site=p.site AND n.mac=p.mac AND n.since>p.since)
            ORDER BY p.name,p.mac LIMIT 200""",
            d=place["device"],
            p=place["port"],
            m=place["mac"],
            live=now() - LIVE,
        ).mappings()
    ]


def _borrowed(c, tenant, site, mac):
    """Addresses of other devices that this client answers for (lan_threats.py): they
    make it an attacker, not the gateway. Only a client that also has an address of its
    own counts, because the new hardware of a replaced gateway has none."""
    return {
        r.ip
        for r in run(
            c,
            """SELECT ip,detail FROM arp_threats WHERE tenant=:t AND site=:s AND mac=:m
            AND kind='claim' AND closed IS NULL AND ignored IS NULL""",
            t=tenant,
            s=site,
            m=mac,
        )
        if json.loads(r.detail).get("own")
    }


def _infrastructure(c, tenant, site, mac, ips):
    """What this client is when it is part of the network itself, or ''."""
    ips = ips - _borrowed(c, tenant, site, mac)
    for d in run(
        c,
        "SELECT name,address,latest FROM devices WHERE tenant=:t AND site=:s",
        t=tenant,
        s=site,
    ).mappings():
        held = {str(d["address"])}
        for p in _latest(d).get("ports") or []:
            if isinstance(p, dict) and p.get("address"):
                held.add(str(p["address"]).split("/")[0])
        if held & ips:
            return f"{d['name']}, a device Stratum manages"
    for r in run(
        c,
        """SELECT name,lan_address FROM site_connectors WHERE tenant=:t AND site=:s
        AND revoked IS NULL AND lan_address IS NOT NULL""",
        t=tenant,
        s=site,
    ).mappings():
        if r["lan_address"] in ips:
            return f"the Stratum Relay {r['name']}"
    return ""


def _about(c, tenant, site, mac, place):
    """(shown name, reported host name, IP address) of a client."""
    known = (
        run(
            c,
            """SELECT hostname,ip FROM client_identities WHERE tenant=:t AND site=:s
            AND mac=:m ORDER BY last_seen DESC LIMIT 1""",
            t=tenant,
            s=site,
            m=mac,
        )
        .mappings()
        .first()
    ) or {}
    nick = run(
        c,
        "SELECT name FROM client_aliases WHERE tenant=:t AND site=:s AND mac=:m",
        t=tenant,
        s=site,
        m=mac,
    ).scalar()
    place = place or {}
    host = known.get("hostname") or place.get("name")
    ip = place.get("ip") or known.get("ip")
    return nick or host or "", host, ip


def _blocker(c, place):
    """The device that can refuse this client's MAC address, or None."""
    uid = place["parent"] or place["device"]
    row = (
        run(
            c,
            """SELECT id,name,site,tenant,platform,parent,latest FROM devices WHERE id=:i""",
            i=uid,
        )
        .mappings()
        .first()
    )
    return row if row and row["platform"] in drivers.BLOCKERS else None


def _port_problem(place, item, latest):
    """Why this port must not be touched for one client, or ''. The same links as
    port_config._bounce_plan: behind them is more than the client."""
    if place["how"] in ("transit", "uplink", "switch") or not place["port"]:
        return "Stratum does not know which switch port this client is on."
    if not item:
        return "The switch no longer reports this port."
    if drivers.port_channel(place["port"]) or item.get("aggregate"):
        return "The client is behind a port-channel, so other devices are too."
    if item.get("uplink"):
        return "The port is the switch's uplink."
    for n in latest.get("neighbors") or []:
        # A neighbor can name the port in its long form, and the MAC table in its short one.
        if not isinstance(n, dict) or not impact.same(n.get("port"), place["port"]):
            continue
        roles = {str(r).lower() for r in n.get("capabilities") or []}
        name = n.get("remote_name") or n.get("remote_address") or "a network device"
        if roles & {"access-point"}:
            return f"The port leads to {name}, an access point."
        if roles & {"router", "bridge"} and not roles & {"telephone", "station"}:
            return f"The port leads to {name}, another switch or router."
    return ""


def _phone(latest, port):
    """The name of the phone on this port, or ''."""
    for n in latest.get("neighbors") or []:
        if not isinstance(n, dict) or not impact.same(n.get("port"), port):
            continue
        if "telephone" in {str(r).lower() for r in n.get("capabilities") or []}:
            return n.get("remote_name") or n.get("remote_address") or "a phone"
    return ""


def _cut_off(c, user, place):
    """What else would lose the network with this port, or ''. A link is not always
    reported by a neighbor: a cable drawn in the network diagram, a firewall that sends
    no LLDP, or the way Stratum itself reaches the site (impact.py)."""
    found = impact.assess(c, user, [(place["device"], place["port"])], "shut")
    if found["alerts"]:
        return " ".join(found["alerts"])
    if found["devices"]["total"] or found["access_points"]["total"]:
        return "More than this client is behind the port. " + found["summary"]
    return ""


def _methods(c, user, place, item, latest):
    """What can be done to this client where it is now: {method: why not, or ''}."""
    why = dict.fromkeys(METHODS, "")
    if place["kind"] == "wired":
        ok, reason = port_config.support(place["platform"])
        problem = (
            _port_problem(place, item, latest)
            or ("" if ok else reason)
            or port_config._blocked(c, user, {**place, "id": place["device"]})
        )
        if not problem and not drivers.port_name(place["platform"], place["port"]):
            problem = "Stratum cannot configure this port."
        problem = problem or _cut_off(c, user, place)
        why["vlan"] = why["shut"] = problem
    elif place["kind"] == "virtual":
        only = (
            f"This is a virtual machine on {place['device_name']}, which Stratum only "
            "reads. Disconnect its network adapter there."
        )
        return dict.fromkeys(METHODS, only)
    else:
        why["vlan"] = why["shut"] = "A wireless client has no switch port of its own."
    at = _blocker(c, place)
    if at:
        why["block"] = _block_refused(c, user, at)
    elif place["kind"] == "wireless":
        why["block"] = (
            f"Stratum cannot block clients on {place['device_name']} yet. Block the "
            "client on the controller itself."
        )
    else:
        why["block"] = (
            "Only a UniFi console or a FortiGate can block a wired client by its MAC "
            "address."
        )
    return why


def _block_refused(c, user, row):
    if user["role"] != "admin":
        return "Administrator access is required."
    if not config_save.enabled(c, SETTING):
        return (
            "Blocking clients on controllers and firewalls is turned off. A platform "
            "administrator can turn it on in Settings › Device writes."
        )
    if run(c, "SELECT 1 FROM reserved_devices WHERE device=:i", i=row["id"]).first():
        return "A guided change is running on this controller. Try again shortly."
    return ""


def _ban_refused(c, user, row):
    """Why this firewall cannot ban clients for Stratum now, or ''."""
    if not _token(c, row["id"]):
        return (
            f"{row['name']} has no API token in Stratum yet. Open it on Devices, choose "
            "Edit and enter the FortiOS REST API token."
        )
    if not firewall_access.of(c, row["id"])["quarantine"]:
        return (
            f"Holding clients at {row['name']} is turned off. An administrator of the "
            "whole organization can turn it on in Configure › Access of the firewall."
        )
    return _block_refused(c, user, row)


def _token(c, uid):
    secret = run(c, "SELECT secret FROM devices WHERE id=:i", i=uid).scalar()
    try:
        return drivers.api_login(*json.loads(db.vault().decrypt(secret.encode())))[0]
    except Exception:  # noqa: BLE001 - an unreadable sign-in has no token
        return None


def _firewalls(c, user, site, ips=()):
    """The firewalls of a site that could ban a client, best first: the ones that can,
    and of those the one with an interface in the client's network."""
    out = []
    for row in run(
        c,
        f"""SELECT id,name,site,tenant,platform,parent,latest FROM devices
        WHERE tenant=:t AND site=:s AND parent IS NULL
        AND platform IN ({",".join(f"'{p}'" for p in firewall_access.HOLDS)})
        ORDER BY name,id""",
        t=user["tenant"],
        s=site,
    ).mappings():
        token = bool(_token(c, row["id"]))
        on = firewall_access.of(c, row["id"])["quarantine"]
        writes = config_save.enabled(c, SETTING)
        out.append(
            {
                "id": row["id"],
                "name": row["name"],
                "why": _ban_refused(c, user, row),
                "near": any(_inside(p, ips) for p in _latest(row).get("ports") or []),
                "on": on,
                "writes": writes,
                "can_enable": bool(
                    token
                    and user["role"] == "admin"
                    and not (on and writes)
                    and (on or not user["scope"])
                    and (writes or user.get("platform_admin"))
                ),
            }
        )
    return sorted(out, key=lambda f: (bool(f["why"]), not f["near"]))


def _inside(port, ips):
    try:
        net = ipaddress.ip_interface(str(port.get("address"))).network
        return net.prefixlen < 32 and any(ipaddress.ip_address(i) in net for i in ips)
    except (ValueError, AttributeError):
        return False


def _addresses(c, tenant, site, mac, place):
    """The IPv4 addresses this client uses, newest first. Left out: what it only claims
    (ARP spoofing), and what another device answers for now."""
    t = now()
    found = [(place["last_seen"], place["ip"])] if place else []
    found += [
        (r.last_seen, r.ip)
        for table in ("ip_sightings", "client_identities")
        for r in run(
            c,
            f"SELECT ip,last_seen FROM {table} WHERE tenant=:t AND site=:s AND mac=:m",
            t=tenant,
            s=site,
            m=mac,
        )
    ]
    not_its_own = _borrowed(c, tenant, site, mac)
    out: list[str] = []
    for seen, value in sorted(found, key=lambda x: x[0], reverse=True):
        ip = firewall_ban.address(value)
        if not ip or ip in out or ip in not_its_own or seen < t - SEEN:
            continue
        if not _taken(c, tenant, site, mac, ip):
            out.append(ip)
    return out[: firewall_ban.MOST]


def _taken(c, tenant, site, mac, ip):
    """Whether another device has this IP address now."""
    return bool(
        run(
            c,
            """SELECT 1 FROM ip_sightings WHERE tenant=:t AND site=:s AND ip=:i
            AND mac<>:m AND last_seen>=:live""",
            t=tenant,
            s=site,
            i=ip,
            m=mac,
            live=now() - LIVE,
        ).first()
    )


def _vlan(c, tenant, site):
    return run(
        c,
        "SELECT vlan FROM quarantine_settings WHERE tenant=:t AND site=:s",
        t=tenant,
        s=site,
    ).scalar()


# ---------------------------------------------------------------- what the browser shows


def _watch_words(watch, user):
    """One sentence on how the client is out of quarantine."""
    if not watch:
        return ""
    kind, at = watch["kind"], watch.get("where") or "the network"
    if user["scope"] and watch.get("site") and watch["site"] != user["scope"]:
        at = "another site"
    return {
        "moved": f"The client is on the network again: {at}.",
        "still": f"The client is still connected: {at}.",
        "vlan": f"The port is in VLAN {watch.get('vlan')} now. Somebody changed it on the switch, "
        "the switch restarted, or RADIUS assigned that VLAN.",
        "up": "The port is up again. Somebody turned it on at the switch, or the switch restarted.",
        "alias": f"A new device with the same host name joined: {watch.get('mac')} on {at}. "
        "It may be this client with another MAC address.",
        "unchecked": f"Stratum cannot check the ban at the firewall. {watch.get('why')}",
        "loose": f"The firewall does not ban this client now. {watch.get('why')}",
    }[kind]


def _who(c, actor):
    """The actor as people read it: an automation by its name."""
    if not actor.startswith(AUTOMATION):
        return actor
    name = run(
        c,
        "SELECT name FROM automations WHERE id=:i",
        i=actor.removeprefix(AUTOMATION),
    ).scalar()
    return f"Automation {name}" if name else "An automation"


def _view(c, user, q):
    link = ""
    if q["link_job"]:
        job = run(c, "SELECT * FROM port_jobs WHERE id=:i", i=q["link_job"]).mappings()
        job = job.first()
        if job and job["state"] == "failed":
            link = port_config._job("", job)["message"]
    request = None
    if q["request"]:
        request = run(
            c, "SELECT state FROM change_requests WHERE id=:i", i=q["request"]
        ).scalar()
    asked = request in ("pending", "approved")
    active = q["state"] == "active"
    held = json.loads(q["undo"]).get("held") if q["method"] == "firewall" else None
    watch = json.loads(q["watch"] or "null") if active else None
    return {
        **{
            k: q[k]
            for k in (
                "id",
                "site",
                "mac",
                "name",
                "ip",
                "device",
                "device_name",
                "port",
                "method",
                "vlan",
                "state",
                "reason",
                "actor",
                "created",
                "hours",
                "started",
                "ends",
                "released",
                "released_by",
                "release_reason",
                "result",
            )
        },
        "actor": _who(c, q["actor"]),
        "label": METHODS[q["method"]],
        "addresses": sorted(held) if held else [q["ip"]] if q["ip"] else [],
        "stuck": bool(q["stuck"]),
        "asked": asked,
        "link_problem": link,
        "watch": _watch_words(watch, user),
        # At the same site on another port: it can be held there too.
        "moved": bool(watch)
        and watch["kind"] == "moved"
        and watch["site"] == q["site"],
        "can_release": active and bool(q["device"]) and not asked,
        "can_extend": active,
        # Nothing is sent, so only where Stratum cannot put it back itself.
        "can_close": active and (not q["device"] or bool(q["stuck"])),
    }


def _rows(c, sql, **values):
    return run(c, "SELECT * FROM quarantines WHERE " + sql, **values).mappings().all()


def options(c, user, site, mac):
    """Where a client is, and what can be done to it there: {method: why not, or ''}."""
    tenant = user["tenant"]
    place = _place(c, tenant, mac, site)
    name, host, ip = _about(c, tenant, site, mac, place)
    out = {
        "place": place,
        "name": name,
        "host": host,
        "ip": ip,
        "latest": {},
        "item": {},
        "current": False,
        "special": "",
        "methods": dict.fromkeys(
            METHODS,
            "Stratum has not seen this client on a managed switch, controller or "
            "virtual host.",
        ),
    }
    # A firewall holds an address, wherever the client is connected.
    ips = _addresses(c, tenant, site, mac, place)
    walls = _firewalls(c, user, site, ips)
    if not walls:
        ban = "This site has no FortiGate in Stratum."
    elif not ips:
        ban = "Stratum does not know the client's current IP address."
    else:
        ban = walls[0]["why"]
    out |= {"firewalls": walls, "addresses": ips}
    out["methods"]["firewall"] = ban
    if not place:
        special = _infrastructure(c, tenant, site, mac, {ip, *ips} - {None})
        if special:
            out["special"] = special
            out["methods"] = dict.fromkeys(
                METHODS, f"This is {special}. It cannot be quarantined."
            )
        return out
    latest = _latest(place)
    item = _port_item(latest, place["port"])
    current = place["last_seen"] >= now() - LIVE
    methods = _methods(c, user, place, item, latest)
    if not current and place["kind"] == "wired":
        # Another device can be on that port by now.
        gone = "The client is not on this port any more. Quarantine it when it is back."
        methods["vlan"] = methods["shut"] = gone
    methods["firewall"] = ban
    special = _infrastructure(c, tenant, site, mac, {ip, *ips} - {None})
    if special:
        methods = dict.fromkeys(
            METHODS, f"This is {special}. It cannot be quarantined."
        )
    return {
        **out,
        "latest": latest,
        "item": item,
        "current": current,
        "special": special,
        "methods": methods,
    }


def client(user, data):
    """Where a client is, how it can be held there, and its quarantines so far."""
    require_admin(user)
    require_clients(user)
    mac = _mac(data.mac)
    with db.engine.begin() as c:
        _site(c, user, data.site)
        tenant = user["tenant"]
        for q in _rows(
            c, f"tenant=:t AND site=:s AND mac=:m AND {OPEN_SQL}",
            t=tenant, s=data.site, m=mac,
        ):  # fmt: skip
            _sync(c, q)
        at = options(c, user, data.site, mac)
        place, name, ip = at["place"], at["name"], at["ip"]
        out = {
            "site": data.site,
            "mac": mac,
            "name": name,
            "ip": ip,
            "place": None,
            "methods": at["methods"],
            "addresses": at["addresses"],
            "firewalls": [] if at["special"] else at["firewalls"],
            "others": [],
            "vlan": _vlan(c, tenant, data.site),
            "vlans": [],
            "voice": [],
            "approval": approvals.required(c, tenant),
            "can_save": False,
            "can_enable_block": False,
            "quarantines": [
                _view(c, user, q)
                for q in _rows(
                    c,
                    f"""tenant=:t AND site=:s AND mac=:m ORDER BY
                    CASE WHEN {OPEN_SQL} THEN 0 ELSE 1 END,created DESC,id LIMIT 20""",
                    t=tenant,
                    s=data.site,
                    m=mac,
                )
            ],
        }
        if not place:
            return out
        latest, current = at["latest"], at["current"]
        platform = place["platform"]
        out.update(
            place={
                **{
                    k: place[k]
                    for k in (
                        "device",
                        "device_name",
                        "kind",
                        "port",
                        "vlan",
                        "detail",
                        "last_seen",
                    )
                },
                "current": current,
            },
            others=_others(c, place) if place["kind"] == "wired" else [],
            vlans=port_config._vlans(latest) if place["kind"] == "wired" else [],
            can_save=bool(
                place["kind"] == "wired"
                and config_save.support(platform)[0] == "send"
                and config_save.enabled(c)
            ),
            can_enable_block=bool(
                not at["special"]
                and _blocker(c, place)
                and not config_save.enabled(c, SETTING)
                and user.get("platform_admin")
            ),
            controller=(_blocker(c, place) or {}).get("name"),
        )
        return out


def listing(user, site=""):
    """Security › Quarantine: who is held where, what ended, and each site's VLAN."""
    require_admin(user)
    require_clients(user)
    with db.engine.begin() as c:
        if site:
            _site(c, user, site)
        who = {**scope(user), "site": site}
        where = (
            "tenant=:tenant AND (:scope='' OR site=:scope) AND (:site='' OR site=:site)"
        )
        for q in _rows(c, f"{where} AND {OPEN_SQL}", **who):
            _sync(c, q)
        held = _rows(c, f"{where} AND {OPEN_SQL} ORDER BY created DESC,id", **who)
        past = _rows(
            c,
            f"""{where} AND NOT {OPEN_SQL} ORDER BY COALESCE(released,created) DESC,id
            LIMIT {HISTORY}""",
            **who,
        )
        vlans = {
            r["site"]: r
            for r in run(
                c,
                "SELECT site,vlan,actor,updated FROM quarantine_settings WHERE tenant=:t",
                t=user["tenant"],
            ).mappings()
        }
        sites = run(
            c,
            """SELECT name FROM sites WHERE tenant=:tenant AND (:scope='' OR name=:scope)
            AND (:site='' OR name=:site) ORDER BY name""",
            **who,
        ).scalars()
        return {
            "now": now(),
            "open": [_view(c, user, q) for q in held],
            "past": [_view(c, user, q) for q in past],
            "sites": [
                {
                    "site": s,
                    "vlan": vlans[s]["vlan"] if s in vlans else None,
                    "actor": vlans[s]["actor"] if s in vlans else None,
                }
                for s in sites
            ],
            "ports": port_config.enabled(c),
            "block": config_save.enabled(c, SETTING),
            "approval": approvals.required(c, user["tenant"]),
        }


def marks(c, tenant, scope_, site):
    """[(site, mac)] of clients in quarantine, for the Clients list."""
    return [
        (r.site, r.mac)
        for r in run(
            c,
            """SELECT DISTINCT site,mac FROM quarantines WHERE tenant=:t
            AND (:scope='' OR site=:scope) AND (:s='' OR site=:s)
            AND state IN ('active','releasing')""",
            t=tenant,
            scope=scope_,
            s=site,
        )
    ]


def story(c, user, site, mac):
    """(open quarantines, history entries) for a client's profile. Viewers see that a
    client is held and how, without who did it or why."""
    rows = _rows(
        c,
        """tenant=:t AND site=:s AND mac=:m AND state<>'cancelled'
        ORDER BY created DESC,id LIMIT 50""",
        t=user["tenant"],
        s=site,
        m=mac,
    )
    admin = user["role"] == "admin"
    held, events = [], []
    for q in rows:
        by = f" by {_who(c, q['actor'])}" if admin else ""
        where = " · ".join(x for x in (q["device_name"], q["port"]) if x)
        if q["state"] in OPEN:
            view = _view(c, user, q)
            if not admin:
                hide = ("actor", "reason", "result", "watch", "link_problem", "mac")
                view |= dict.fromkeys(hide, "")
            held.append(view)
        if q["started"]:
            events.append(
                {
                    "at": q["started"],
                    "kind": "held",
                    "title": f"Quarantined{by}",
                    "detail": f"{METHODS[q['method']]} · {where}",
                }
            )
            if q["released"]:
                who = "its timer" if q["released_by"] == "timer" else q["released_by"]
                events.append(
                    {
                        "at": q["released"],
                        "kind": "released",
                        "title": "Released from quarantine"
                        + (f" by {who}" if admin and who else ""),
                        "detail": where,
                    }
                )
    return held, events


def save_settings(user, data):
    require_admin(user)
    with db.engine.begin() as c:
        _site(c, user, data.site)
        before = _vlan(c, user["tenant"], data.site)
        run(
            c,
            """INSERT INTO quarantine_settings(tenant,site,vlan,actor,updated,auto_method)
            VALUES(:t,:s,:v,:a,:u,'shut') ON CONFLICT(tenant,site)
            DO UPDATE SET vlan=:v,actor=:a,updated=:u""",
            t=user["tenant"],
            s=data.site,
            v=data.vlan,
            a=user["name"],
            u=now(),
        )
        if before != data.vlan:
            log(
                c,
                user["name"],
                "Quarantine VLAN changed",
                data.site,
                user["tenant"],
                data.site,
                {"before": before, "after": data.vlan},
            )
    return {"site": data.site, "vlan": data.vlan}


# ---------------------------------------------------------------- start


def _subject(q):
    # The audit names a client as elsewhere: its name and the end of its MAC address.
    return f"{q['name'] or 'Client'} ({client_identity._mask(q['mac'])})"


def _base(c, uid, port, revision):
    """The live settings the person looked at, if nothing newer is known."""
    newest = port_config._latest(c, uid, port)
    if (
        not newest
        or newest["id"] != revision
        or newest["state"] not in ("done", "failed")
        or not newest["result"]
        or (newest["finished"] or 0) < now() - port_config.FRESH
    ):
        raise HTTPException(
            409, "The port's settings are out of date. Read the port again."
        )
    return json.loads(newest["result"])


def _port_plan(c, user, data, place, item, latest, warnings):
    """(job, changes, lines, needs confirmation) of a port quarantine."""
    platform = place["platform"]
    before = _base(c, place["device"], data.port, data.revision)
    if before.get("channel") is not None:
        raise HTTPException(
            409,
            "The port belongs to a port-channel, so more than this client is behind it.",
        )
    if before["enabled"] is False:
        raise HTTPException(409, "The port is already shut down.")
    risky = False
    if data.method == "vlan":
        if data.vlan is None:
            raise HTTPException(422, "Choose the quarantine VLAN.")
        if before["mode"] != "access":
            raise HTTPException(
                409,
                "Only an access port can move to a quarantine VLAN, and this port is "
                "not one. Shut the port instead.",
            )
        if before["access_vlan"] == data.vlan:
            raise HTTPException(409, f"The port is already in VLAN {data.vlan}.")
        if before["voice_vlan"] == data.vlan:
            raise HTTPException(409, f"VLAN {data.vlan} is this port's voice VLAN.")
        settings = port_config.Settings(access_vlan=data.vlan)
    else:
        settings = port_config.Settings(enabled=False)
        if before["mode"] != "access":
            risky = True
            warnings.append(
                "This is not an access port. Do not continue if Stratum or its site "
                "Stratum Relay is behind it."
            )
    save = bool(
        data.save
        and config_save.support(platform)[0] == "send"
        and config_save.enabled(c)
    )
    plan = port_config.plan(
        platform,
        data.port,
        item,
        before,
        settings,
        vlans=port_config._vlans(latest),
        save=save,
        revision=data.revision,
    )
    after = plan["after"]
    if not drivers.port_valid(platform, after, before):
        raise HTTPException(
            409,
            "Stratum could not put this port's settings back later. Nothing was sent.",
        )
    warnings += [w for w in plan["warnings"] if w.startswith(("VLAN ", "This is "))]
    # A phone on the voice VLAN keeps working when only the access VLAN moves.
    held = [
        o
        for o in _others(c, place)
        if data.method == "shut"
        or o["vlan"] is None
        or o["vlan"] != before["voice_vlan"]
    ]
    if held:
        risky = True
        names = ", ".join(o["name"] or o["ip"] or o["mac"] for o in held[:5])
        more = f" and {len(held) - 5} more" if len(held) > 5 else ""
        one = len(held) == 1
        what = (
            f"{'loses its' if one else 'lose their'} connection"
            if data.method == "shut"
            else f"{'goes' if one else 'go'} into quarantine"
        )
        warnings.append(
            f"{len(held)} other device{'' if one else 's'} on this port {what} too: "
            f"{names}{more}."
        )
    if data.method == "shut" and (phone := _phone(latest, data.port)):
        risky = True
        warnings.append(
            f"The phone on this port ({phone}) stops working too. A quarantine VLAN "
            "holds only the computer behind it."
        )
    if data.method == "vlan":
        if run(
            c,
            """SELECT 1 FROM radius_sessions WHERE tenant=:t AND site=:s AND mac=:m
            AND ended=0 AND updated>=:cut""",
            t=user["tenant"],
            s=data.site,
            m=place["mac"],
            cut=now() - 86400,
        ).first():
            risky = True
            warnings.append(
                "This client signed in through RADIUS. If RADIUS assigns its VLAN, the "
                "switch can ignore the quarantine VLAN. Shutting the port is safer."
            )
        crowd = run(
            c,
            """SELECT COUNT(DISTINCT p.mac) FROM client_places p WHERE p.tenant=:t
            AND p.site=:s AND p.vlan=:v AND p.mac<>:m AND p.last_seen>=:live
            AND NOT EXISTS (SELECT 1 FROM client_places n WHERE n.tenant=p.tenant
             AND n.site=p.site AND n.mac=p.mac AND n.since>p.since)
            AND NOT EXISTS (SELECT 1 FROM quarantines q WHERE q.tenant=p.tenant
             AND q.site=p.site AND q.mac=p.mac AND q.state='active')""",
            t=user["tenant"],
            s=data.site,
            v=data.vlan,
            m=place["mac"],
            live=now() - LIVE,
        ).scalar()
        if crowd:
            risky = True
            warnings.append(
                f"{crowd} other client{'s' * (crowd > 1)} at this site "
                f"{'use' if crowd > 1 else 'uses'} VLAN {data.vlan}. A quarantine VLAN "
                "should hold nobody else."
            )
    job = {"before": before, "after": after, "save": save}
    return job, plan["changes"], plan["lines"], risky or plan["needs_confirm"]


def _slot(device, port, mac, ban=False):
    if ban:  # A FortiGate can also refuse the MAC address: that is another entry.
        return f"{device} ban {mac}"
    return f"{device} {port}" if port else f"{device} {mac}"


def start(user, data):
    """Return the plan for a quarantine, or send it once the plan is approved."""
    with db.engine.begin() as c:
        return begin(c, user, data)


def begin(c, user, data):
    """start() inside the caller's transaction (auto_quarantine.py)."""
    require_admin(user)
    require_clients(user)
    mac = _mac(data.mac)
    _site(c, user, data.site)
    tenant = user["tenant"]
    place = _place(c, tenant, mac, data.site)
    block = data.method == "block"
    ban = data.method == "firewall"
    if ban:
        latest, item = {}, {}
    elif (
        not place
        or place["device"] != data.device
        or (not block and place["port"] != data.port)
        or (not block and place["last_seen"] < now() - LIVE)
    ):
        raise HTTPException(
            409, "The client is somewhere else now. Open the quarantine again."
        )
    else:
        latest = _latest(place)
        item = _port_item(latest, place["port"])
    name, host, ip = _about(c, tenant, data.site, mac, place)
    ips = _addresses(c, tenant, data.site, mac, place) if ban else []
    special = _infrastructure(c, tenant, data.site, mac, {ip, *ips} - {None})
    if special:
        raise HTTPException(409, f"This is {special}. It cannot be quarantined.")
    if ban:
        device = _firewall(c, user, data.site, data.device)
        why = _ban_refused(c, user, device)
        if not (why or ips):
            why = "Stratum does not know the client's current IP address."
    else:
        why = _methods(c, user, place, item, latest)[data.method]
    if why:
        raise HTTPException(409, why)
    if not ban:
        at = _blocker(c, place) if block else None
        device = at or {**place, "id": place["device"], "name": place["device_name"]}
    port = "" if block or ban else place["port"]
    slot = _slot(device["id"], port, mac, ban)
    held = run(
        c, f"SELECT name,mac FROM quarantines WHERE slot=:s AND {OPEN_SQL}", s=slot
    ).first()
    if held:
        raise HTTPException(
            409,
            "This client is already in quarantine there."
            if held.mac == mac
            else f"This port already holds {held.name or held.mac} in quarantine.",
        )
    warnings: list[str] = []
    if ban:
        job = {"kind": "ban", "mac": mac, "blocked": True, "ips": ips, "held": {}}
        changes = [
            {"label": "Traffic through it", "before": "Allowed", "after": "Blocked"},
            {"label": "IP address", "before": "Not banned", "after": ", ".join(ips)},
        ]
        lines, risky = _ban_lines("add_users", ips), False
        warnings += _ban_warnings(c, user, data.site, device)
    elif block:
        job = {
            "kind": "block",
            "mac": mac,
            "blocked": True,
            "member": place["member"],
        }
        changes = [{"label": "Client", "before": "Allowed", "after": "Blocked"}]
        lines, risky = _block_lines(device["platform"], mac), False
        warnings.append(
            "The block follows the MAC address. A phone or laptop that switches to "
            "another private address gets past it."
        )
        if device["platform"] == "c9800":
            warnings.append(
                "The controller refuses the client when it next connects. A client "
                "that is connected now can stay on until then."
            )
        if device["platform"] == "fortigate" and place["kind"] == "wireless":
            warnings.append(
                "The FortiGate only holds Wi-Fi clients on tunnel-mode SSIDs that "
                "have quarantine turned on."
            )
    else:
        job, changes, lines, risky = _port_plan(
            c, user, data, place, item, latest, warnings
        )
    restart = bool(data.restart_link and data.method == "vlan")
    digest = hashlib.sha256(
        json.dumps(
            [slot, mac, data.method, job, data.hours, restart, warnings],
            sort_keys=True,
        ).encode()
    ).hexdigest()
    approval = approvals.required(c, tenant)
    plan = {
        "changes": changes,
        "lines": lines,
        "warnings": warnings,
        "needs_confirm": risky,
        "digest": digest,
        "approval": approval,
        "device_name": device["name"],
    }
    if data.approve is None:
        return {"plan": plan}
    if not secrets.compare_digest(data.approve, digest):
        raise HTTPException(
            409, "The change differs from the one you reviewed. Review it again."
        )
    if risky and not data.confirm:
        raise HTTPException(409, "Confirm that you read the warnings first.")
    q = {
        "id": secrets.token_hex(12),
        "tenant": tenant,
        "site": data.site,
        "mac": mac,
        "name": name[:120],
        "hostname": host,
        "ip": ips[0] if ban else ip,
        "device": device["id"],
        "device_name": device["name"],
        "port": port,
        "member": place["member"] if block else None,
        "method": data.method,
        "vlan": data.vlan if data.method == "vlan" else None,
        "slot": slot,
        "state": "waiting" if approval else "applying",
        "reason": data.reason.strip(),
        "actor": user["name"],
        "created": now(),
        "hours": data.hours,
        "save": int(bool(job.get("save"))),
        "restart_link": int(restart),
        "undo": "{}"
        if block or ban
        else json.dumps({k: job[k] for k in ("before", "after")}),
    }
    try:
        with c.begin_nested():
            run(
                c,
                f"""INSERT INTO quarantines({",".join(q)})
                VALUES({",".join(":" + k for k in q)})""",
                **q,
            )
    except IntegrityError:
        raise HTTPException(409, "A quarantine was just started there.") from None
    if approval:
        _ask(
            c, user, q, device, "start", job, data.reason,
            changes=changes, lines=lines, warnings=warnings,
        )  # fmt: skip
    else:
        _dispatch(c, user, device, q, job)
    log(
        c,
        user["name"],
        "Client quarantine requested",
        _subject(q),
        tenant,
        data.site,
        {"method": data.method, "hours": data.hours, "device": device["name"]},
    )
    return {"quarantine": _view(c, user, _row(c, q["id"]))}


def _firewall(c, user, site, uid):
    row = (
        run(
            c,
            """SELECT id,name,site,tenant,platform,parent,latest FROM devices
            WHERE id=:i AND tenant=:t AND site=:s AND parent IS NULL""",
            i=uid,
            t=user["tenant"],
            s=site,
        )
        .mappings()
        .first()
    )
    if not row or row["platform"] not in firewall_access.HOLDS:
        raise HTTPException(404, "Firewall not found")
    return row


def _ban_lines(what, ips):
    return [
        f"POST /api/v2/{firewall_ban.LIST}/{what}",
        f" ip_addresses: {', '.join(ips)}",
        *([" expiry: 0 (until Stratum lifts it)"] if what == "add_users" else []),
    ]


def _ban_warnings(c, user, site, device):
    out = [
        (
            "Only traffic that passes the firewall is blocked. The client still reaches "
            "devices in its own network. To cut it off completely, also move or shut "
            "its port."
        ),
        (
            "The ban follows the client's IPv4 address. Stratum checks it every "
            f"{HOLD // 60} minutes and moves it along when the client gets another one. "
            "IPv6 traffic is not blocked."
        ),
    ]
    others = [f["name"] for f in _firewalls(c, user, site) if f["id"] != device["id"]]
    if others:
        out.append(
            f"This site also has {', '.join(others[:3])}. Traffic through "
            f"{'them' if len(others) > 1 else 'it'} is not blocked."
        )
    return out


def _block_lines(platform, mac):
    if platform == "c9800":
        dotted = mac.replace(":", "")
        dotted = ".".join((dotted[:4], dotted[4:8], dotted[8:]))
        return [f'wireless exclusionlist {dotted} description "{drivers.BLOCK_NOTE}"']
    if platform == "fortigate":
        return [
            "config user quarantine",
            " config targets",
            f'  edit "stratum-{mac.replace(":", "")}"',
            "   config macs",
            f"    edit {mac}",
            "     set drop enable",
        ]
    return []


def _row(c, qid):
    return run(c, "SELECT * FROM quarantines WHERE id=:i", i=qid).mappings().first()


def _set(c, q, was, **values):
    """One step, once: False when somebody else got there first."""
    return bool(
        run(
            c,
            f"UPDATE quarantines SET {','.join(f'{k}=:{k}' for k in values)} "
            "WHERE id=:qid AND state=:was",
            qid=q["id"],
            was=was,
            **values,
        ).rowcount
    )


def _dispatch(c, user, device, q, job):
    port = q["port"] or port_config.CLIENTS
    if q["port"]:
        # Should the port carry Stratum's own path, the switch undoes this by itself.
        job = {**job, "undo": "try"}
    ref = port_config._queue(c, user, device, port, "apply", job)
    run(c, "UPDATE quarantines SET job=:j WHERE id=:i", j=ref, i=q["id"])
    return ref


# ---------------------------------------------------------------- approvals


def _ask(c, user, q, device, action, job, reason, *, changes, lines, warnings=()):
    until = (
        f" for {q['hours']} hour{'s' * (q['hours'] > 1)}, then put it back"
        if q["hours"] and action == "start"
        else ""
    )
    verb = "Quarantine" if action == "start" else "Release"
    asked = approvals.ask(
        c,
        user,
        "client",
        target=q["slot"],
        device=device,
        reason=reason,
        payload={
            "title": f"{verb} {q['name'] or q['mac']}{until}",
            "quarantine": q["id"],
            "action": action,
            "job": job,
            "changes": changes,
            "devices": [{"name": device["name"], "lines": lines}] if lines else [],
            "warnings": list(warnings),
        },
    )
    run(c, "UPDATE quarantines SET request=:r WHERE id=:i", r=asked["id"], i=q["id"])


def refused(c, user, device, payload):
    """Why an approved request can no longer be sent, or '' (approvals._push)."""
    q = _row(c, payload["quarantine"])
    expected = "waiting" if payload["action"] == "start" else "active"
    if not q or q["state"] != expected:
        return "The quarantine already ended."
    if q["method"] == "block":
        return _block_refused(c, user, device)
    if q["method"] == "firewall":
        if payload["action"] == "start":
            place = _place(c, q["tenant"], q["mac"], q["site"])
            ips = _addresses(c, q["tenant"], q["site"], q["mac"], place)
            if not set(payload["job"]["ips"]) <= set(ips):
                return (
                    "The client has another IP address now, so nothing was sent. Start "
                    "the quarantine again."
                )
        return _ban_refused(c, user, device)
    if payload["action"] == "start":
        # Hours can pass before somebody approves. The change follows the port, so the
        # client has to be on it still: another device can be plugged in there by now.
        place = _place(c, q["tenant"], q["mac"], q["site"])
        if (
            not place
            or (place["device"], place["port"]) != (q["device"], q["port"])
            or place["last_seen"] < now() - LIVE
        ):
            return (
                "The client is not on this port any more, so the port was left alone. "
                "Start the quarantine again where the client is now."
            )
    return port_config._blocked(c, user, device)


def send_approved(c, user, device, payload):
    q = _row(c, payload["quarantine"])
    if payload["action"] == "start":
        _set(c, q, "waiting", state="applying")
    else:
        _set(c, q, "active", state="releasing", released_by=user["name"], tries=0)
    return _dispatch(c, user, device, q, payload["job"])


# ---------------------------------------------------------------- release


def _open_row(c, user, qid):
    row = (
        run(
            c,
            """SELECT * FROM quarantines WHERE id=:i AND tenant=:tenant
            AND (:scope='' OR site=:scope)""",
            i=qid,
            **scope(user),
        )
        .mappings()
        .first()
    )
    if not row:
        raise HTTPException(404, "Quarantine not found")
    _sync(c, row)
    row = _row(c, qid)
    if row["state"] == "waiting":
        raise HTTPException(
            409,
            "This quarantine still waits for approval. Withdraw it in Configuration › Approvals.",
        )
    if row["state"] != "active":
        raise HTTPException(
            409,
            "This quarantine already ended."
            if row["state"] not in OPEN
            else "A change for this quarantine is on its way. Try again shortly.",
        )
    return row


def _device(c, q):
    return (
        run(
            c,
            """SELECT id,name,site,tenant,platform,parent,latest FROM devices
            WHERE id=:i AND tenant=:t""",
            i=q["device"],
            t=q["tenant"],
        )
        .mappings()
        .first()
    )


def _release_job(q, current=None):
    """The job that puts everything back. current is what the port holds now, when
    something else on it changed since."""
    if q["method"] == "block":
        return {
            "kind": "block",
            "mac": q["mac"],
            "blocked": False,
            "member": q["member"],
        }
    if q["method"] == "firewall":
        held = json.loads(q["undo"]).get("held")
        return {
            "kind": "ban",
            "mac": q["mac"],
            "blocked": False,
            # Nobody saw whether the ban arrived: look for the address it was for.
            "ips": [q["ip"]] if held is None else [],
            "held": held or {},
        }
    undo = json.loads(q["undo"])
    before, after = undo["after"], undo["before"]
    if current:
        ours = [k for k in before if before[k] != after[k]]
        before, after = current, {**current, **{k: after[k] for k in ours}}
    return {"before": before, "after": after, "save": bool(q["save"])}


def release(user, qid, data):
    """Put the client back as it was. One click: what goes back was recorded."""
    require_admin(user)
    with db.engine.begin() as c:
        q = _open_row(c, user, qid)
        device = _device(c, q)
        if not device:
            raise HTTPException(
                409,
                f"{q['device_name']} is no longer in Stratum, so nothing can be sent. "
                "Put it back there and mark the quarantine as ended.",
            )
        if user["scope"] not in ("", device["site"]):
            raise HTTPException(
                409,
                f"{device['name']} moved to another site. An administrator of the "
                "whole organization can release this client.",
            )
        why = (
            _block_refused(c, user, device)
            if q["method"] == "block"
            else _ban_refused(c, user, device)
            if q["method"] == "firewall"
            else port_config._blocked(c, user, device)
        )
        if why:
            raise HTTPException(409, why)
        job = _release_job(q)
        if approvals.required(c, q["tenant"]):
            if q["method"] in ("block", "firewall"):
                changes = [{"label": "Client", "before": "Blocked", "after": "Allowed"}]
                lines = []
                if q["method"] == "firewall":
                    lines = _ban_lines("clear_users", sorted(job["held"]) or job["ips"])
            else:
                before, after = job["before"], job["after"]
                changes = [
                    {
                        "label": port_config.LABELS[f],
                        "before": port_config._show(f, before[f]),
                        "after": port_config._show(f, after[f]),
                    }
                    for f in drivers.port_diff(device["platform"], before, after)
                ]
                lines = drivers.port_lines(
                    device["platform"],
                    drivers.port_name(device["platform"], q["port"]) or q["port"],
                    before,
                    after,
                )
            _ask(
                c, user, q, device, "release", job, data.reason,
                changes=changes, lines=lines,
            )  # fmt: skip
        else:
            if not _set(
                c,
                q,
                "active",
                state="releasing",
                released_by=user["name"],
                release_reason=data.reason.strip(),
                tries=0,
            ):
                raise HTTPException(409, "This quarantine already ended.")
            _dispatch(c, user, device, q, job)
        log(
            c,
            user["name"],
            "Client release requested",
            _subject(q),
            q["tenant"],
            q["site"],
        )
        return {"quarantine": _view(c, user, _row(c, qid))}


def close(user, qid):
    """End a quarantine Stratum cannot lift itself. Nothing is sent."""
    require_admin(user)
    with db.engine.begin() as c:
        q = _open_row(c, user, qid)
        if q["device"] and not q["stuck"]:
            raise HTTPException(409, "Release this quarantine instead.")
        _set(
            c,
            q,
            "active",
            state="released",
            released=now(),
            released_by=user["name"],
            stuck=0,
            watch=None,
            result="Marked as ended by hand. Stratum sent nothing.",
        )
        log(
            c,
            user["name"],
            "Client quarantine marked as ended",
            _subject(q),
            q["tenant"],
            q["site"],
        )
        return {"quarantine": _view(c, user, _row(c, qid))}


def extend(user, qid, data):
    """Change when a quarantine ends by itself."""
    require_admin(user)
    with db.engine.begin() as c:
        q = _open_row(c, user, qid)
        ends = now() + data.hours * 3600 if data.hours else None
        sooner = ends is not None and (q["ends"] is None or ends < q["ends"])
        if sooner and approvals.required(c, q["tenant"]):
            raise HTTPException(
                409,
                "This organization requires approvals, so a quarantine cannot be made "
                "shorter here. Release it instead.",
            )
        _set(c, q, "active", ends=ends, hours=data.hours, tries=0)
        log(
            c,
            user["name"],
            "Client quarantine timer changed",
            _subject(q),
            q["tenant"],
            q["site"],
            {"hours": data.hours},
        )
        return {"quarantine": _view(c, user, _row(c, qid))}


# ---------------------------------------------------------------- following the jobs


def job_done(c, jid):
    """A port job finished (port_config.record). Most are not quarantines."""
    for q in _rows(c, "job=:j AND state IN ('applying','releasing')", j=jid):
        _sync(c, q)
    for q in _rows(c, "hold_job=:j", j=jid):
        _held(c, q)


ANSWERS = {
    "rejected": "The request was rejected.",
    "cancelled": "The request was withdrawn.",
    "expired": "Nobody answered the request in time.",
}


def _sync(c, q):
    """Bring a quarantine up to date with its request and its job."""
    if q["request"] and q["state"] in ("waiting", "active"):
        _follow_request(c, q)
    if q["state"] in ("applying", "releasing"):
        port_config._expire(c, q["device"])
        job = run(c, "SELECT * FROM port_jobs WHERE id=:i", i=q["job"]).mappings()
        job = job.first()
        if job is None or job["state"] in ("done", "failed"):
            device = _device(c, q)
            message = (
                port_config._job(device["platform"], job)["message"]
                if job and device
                else "The device was removed before it answered."
            )
            code = job["code"] if job else "lost"
            if q["state"] == "applying":
                _started(c, q, device, job, code, message)
            else:
                _ended(c, q, device, job, code, message)


def _follow_request(c, q):
    request = (
        run(c, "SELECT state,result FROM change_requests WHERE id=:i", i=q["request"])
        .mappings()
        .first()
    )
    state = request["state"] if request else "expired"
    if state in ("pending", "approved", "sent", "done"):
        return
    words = ANSWERS.get(state) or request["result"]
    if q["state"] == "waiting":
        _set(c, q, "waiting", state="cancelled", released=now(), result=words)
    else:
        _set(c, q, "active", request=None, result="Not released. " + words)


def _started(c, q, device, job, code, message):
    if code not in ("applied", "unchanged", *UNSURE):
        _set(c, q, "applying", state="failed", released=now(), result=message)
        return
    t = now()
    values = {
        "state": "active",
        "started": t,
        "ends": t + q["hours"] * 3600 if q["hours"] else None,
        "result": message if code != "applied" else "",
        "request": None,
    }
    if q["method"] == "firewall":
        # Which addresses are banned, and in which VDOM. A release lifts these.
        values["checked"] = t
        if job and job["result"]:
            values["undo"] = json.dumps({"held": json.loads(job["result"])["held"]})
    elif job and job["result"] and code == "applied":
        # What the switch reports now is what a release starts from.
        undo = json.loads(q["undo"])
        values["undo"] = json.dumps({**undo, "after": json.loads(job["result"])})
    if not _set(c, q, "applying", **values):
        return
    log(
        c,
        "stratum",
        "Client quarantined" if code not in UNSURE else "Client quarantine unconfirmed",
        _subject(q),
        q["tenant"],
        q["site"],
        {"method": q["method"], "device": q["device_name"], "actor": q["actor"]},
    )
    _restart_link(c, q, device, code)


def _hold(c, q, t):
    """Check a ban at a firewall: soon when the client's addresses changed, else every
    HOLD seconds. Nothing is asked of a person: the quarantine is what they agreed to."""
    if q["hold_job"]:
        return _held(c, q)
    device, undo = _device(c, q), json.loads(q["undo"])
    if not device or port_config.busy(c, device["id"]):
        return None
    held = undo.get("held") or {}
    place = _place(c, q["tenant"], q["mac"], q["site"])
    ips = [
        ip
        for ip in _addresses(c, q["tenant"], q["site"], q["mac"], place)
        if not _infrastructure(c, q["tenant"], q["site"], q["mac"], {ip})
    ]
    # An earlier address stays banned until another device has it.
    ips += [
        ip
        for ip in held
        if ip not in ips and not _taken(c, q["tenant"], q["site"], q["mac"], ip)
    ]
    ips = ips[: firewall_ban.MOST]
    # A new address is worth one early check. When that did not help, the rest is on time.
    known = set(held) | set(undo.get("asked") or [])
    due = q["checked"] is None or q["checked"] <= t - HOLD
    changed = set(ips) - known or set(held) - set(ips)
    if not due and not (changed and q["checked"] <= t - WATCH):
        return None
    if not ips and not held:
        return _set(c, q, "active", checked=t)
    why = _ban_refused(c, {"role": "admin"}, device)
    if why:
        return _miss(c, q, undo, why, t)
    job = {
        "kind": "ban",
        "mac": q["mac"],
        "blocked": True,
        "ips": ips,
        "held": held,
        "again": True,
        "adopt": "held" not in undo,
    }
    ref = port_config._queue(
        c, {"name": "stratum"}, device, port_config.CLIENTS, "apply", job
    )
    return _set(
        c, q, "active", hold_job=ref, undo=json.dumps({**undo, "asked": ips})
    )  # fmt: skip


def _miss(c, q, undo, why, t):
    missed = undo.get("missed", 0) + 1
    undo = {**undo, "missed": missed, "why": why}
    return _set(c, q, "active", checked=t, hold_job=None, undo=json.dumps(undo))


def _held(c, q):
    """What a check of a ban at a firewall found."""
    if q["device"]:
        port_config._expire(c, q["device"])
    job = run(c, "SELECT * FROM port_jobs WHERE id=:i", i=q["hold_job"]).mappings()
    job = job.first()
    if job and job["state"] not in ("done", "failed"):
        return
    undo, t = json.loads(q["undo"]), now()
    result = json.loads(job["result"]) if job and job["result"] else None
    if result is None:
        why = port_config._job("fortigate", job)["message"] if job else "No answer."
        _miss(c, q, undo, why, t)
        return
    was, held = undo.get("held") or {}, result["held"]
    kept = {"held": held, "asked": undo.get("asked") or []}
    if not held:
        # The FortiGate answered and bans nothing of this client.
        kept["loose"] = port_config._job("fortigate", job)["message"]
    values = {"undo": json.dumps(kept), "checked": t, "hold_job": None}
    if held and q["ip"] not in held:
        values["ip"] = next(iter(held))
    # Released in the meantime: the release already knows what to lift.
    if not _set(c, q, "active", **values):
        return
    if result["again"] or set(was) != set(held):
        log(
            c,
            "stratum",
            "Client ban set again" if result["again"] else "Client ban moved",
            _subject(q),
            q["tenant"],
            q["site"],
            {"device": q["device_name"], "before": sorted(was), "after": sorted(held)},
        )


def _ended(c, q, device, job, code, message):
    if code == "changed" and job["result"]:
        current, undo = json.loads(job["result"]), json.loads(q["undo"])
        held, wanted = undo["after"], undo["before"]
        ours = [k for k in held if held[k] != wanted[k]]
        sent = json.loads(job["job"]).get("before")
        if all(current.get(k) == wanted[k] for k in ours):
            code, message = (
                "unchanged",
                "The port already had its earlier settings back.",
            )
        elif all(current.get(k) == held[k] for k in ours) and sent == held:
            # Something else on the port changed. Put back only what Stratum changed.
            if port_config.busy(c, device["id"]):
                return  # The next round sends it.
            _dispatch(
                c,
                {"name": q["released_by"] or q["actor"]},
                device,
                q,
                _release_job(q, current),
            )
            return
        else:
            message = (
                "The port was changed on the switch during the quarantine, so Stratum "
                "left it alone. Set it with Configure port, then mark this as ended."
            )
    if code in ("applied", "unchanged"):
        if _set(
            c, q, "releasing", state="released", released=now(), stuck=0, watch=None,
            request=None, result=message if code != "applied" else "",
        ):  # fmt: skip
            log(
                c,
                "stratum",
                "Client released",
                _subject(q),
                q["tenant"],
                q["site"],
                {"by": q["released_by"], "device": q["device_name"]},
            )
            _restart_link(c, q, device, code)
        return
    tries = q["tries"] + 1
    values = {
        "state": "active",
        "stuck": 1,
        "result": "Not released. " + message,
        "tries": tries,
        "request": None,
    }
    if q["ends"] and q["ends"] <= now():
        # The timer tries again on its own, less often each time.
        values["ends"] = now() + min(RETRY * 2 ** min(tries - 1, 6), RETRY_MOST)
    _set(c, q, "releasing", **values)


def _restart_link(c, q, device, code):
    """Shut the port for a moment, so the client asks for an address in its new VLAN."""
    if not q["restart_link"] or code != "applied" or not device:
        return
    if port_config.busy(c, device["id"]):
        return
    ref = port_config._send_bounce(c, {"name": q["actor"]}, device, q["port"])
    run(c, "UPDATE quarantines SET link_job=:j WHERE id=:i", j=ref, i=q["id"])


# ---------------------------------------------------------------- timer and watch


def _where(place, site):
    text = " · ".join(x for x in (place["device_name"], place["port"]) if x)
    return text if place["site"] == site else f"{text} at {place['site']}"


def _covered(c, q, place):
    """True when an open quarantine of this client holds the place it is at."""
    at = place["parent"] or place["device"]
    for other in _rows(
        c, "tenant=:t AND mac=:m AND state='active'", t=q["tenant"], m=q["mac"]
    ):
        if other["method"] == "block":
            if (
                other["device"] == at
                and place["last_seen"] < other["started"] + SETTLED
            ):
                return True
        elif (other["device"], other["port"]) == (place["device"], place["port"]):
            return True
    return False


def _look(c, q, t):
    """How this client got out of its quarantine, or None."""
    place = _place(c, q["tenant"], q["mac"])
    if q["method"] == "firewall":
        # It stays connected. What counts is the ban, and whether it left the site.
        undo = json.loads(q["undo"])
        if (
            place
            and place["site"] != q["site"]
            and place["last_seen"] >= t - LIVE
            and place["since"] > q["started"]
            and not _covered(c, q, place)
        ):
            where = _where(place, q["site"])
            return {"kind": "moved", "where": where, "site": place["site"]}
        if undo.get("missed", 0) >= MISSED:
            return {"kind": "unchecked", "why": undo["why"]}
        if undo.get("loose"):
            return {"kind": "loose", "why": undo["loose"]}
    elif place and place["last_seen"] >= t - LIVE:
        same = (
            place["device"] == q["device"] and place["port"] == q["port"]
            if q["port"]
            else (place["parent"] or place["device"]) == q["device"]
        )
        fresh = (
            place["since"] > q["started"] or place["last_seen"] > q["started"] + SETTLED
        )
        if fresh and not _covered(c, q, place):
            return {
                "kind": "still" if same else "moved",
                "where": _where(place, q["site"]),
                "site": place["site"],
            }
    if q["port"] and q["device"]:
        latest = _latest(_device(c, q))
        item = _port_item(latest, q["port"])
        if q["method"] == "vlan" and str(item.get("vlan") or "").isdecimal():
            if int(item["vlan"]) != q["vlan"]:
                return {"kind": "vlan", "vlan": int(item["vlan"])}
        elif q["method"] == "shut" and item.get("state") in ("connected", "up"):
            return {"kind": "up"}
    host = str(q["hostname"] or "").strip().lower()
    if not host or host in COMMON:
        return None
    for r in run(
        c,
        """SELECT p.mac,p.site,p.port,p.how,d.name AS device_name FROM client_places p
        JOIN devices d ON d.id=p.device WHERE p.tenant=:t AND p.site=:s AND p.mac<>:m
        AND LOWER(p.name)=:n AND p.since>:start AND p.last_seen>=:live
        AND NOT EXISTS (SELECT 1 FROM client_places o WHERE o.tenant=p.tenant
         AND o.site=p.site AND o.mac=p.mac AND o.since<=:start)
        ORDER BY p.since DESC LIMIT 5""",
        t=q["tenant"],
        s=q["site"],
        m=q["mac"],
        n=host,
        start=q["started"],
        live=t - LIVE,
    ).mappings():
        if RANK.get(r["how"], BEYOND) < BEYOND:
            return {
                "kind": "alias",
                "mac": r["mac"],
                "where": _where(r, q["site"]),
                "site": r["site"],
            }
    return None


def work(t=None, watch=True):
    """One round: results nobody waited for, timers that ran out, clients that got out."""
    import dbfailover

    if dbfailover.mode() != "primary":
        return
    t = t or now()
    with db.engine.connect() as c:
        open_ = [
            q["id"]
            for q in _rows(
                c,
                """state IN ('waiting','applying','releasing')
                OR (state='active' AND request IS NOT NULL)""",
            )
        ]
    for qid in open_:
        with db.engine.begin() as c:
            _sync(c, _row(c, qid))
    with db.engine.connect() as c:
        due = [
            q["id"]
            for q in _rows(
                c,
                "state='active' AND ends<=:t AND device IS NOT NULL ORDER BY ends LIMIT 50",
                t=t,
            )
        ]
    for qid in due:
        with db.engine.begin() as c:
            _timed(c, qid, t)
    with db.engine.connect() as c:
        bans = [q["id"] for q in _rows(c, "state='active' AND method='firewall'")]
    for qid in bans:
        with db.engine.begin() as c:
            q = _row(c, qid)
            if q["state"] == "active":
                _hold(c, q, t)
    if not watch:
        return
    with db.engine.begin() as c:
        for q in _rows(c, "state='active'"):
            seen = _look(c, q, t)
            text = json.dumps(seen, sort_keys=True) if seen else None
            if text != q["watch"]:
                _set(c, q, "active", watch=text)


def _timed(c, qid, t):
    q = _row(c, qid)
    device = _device(c, q)
    if q["state"] != "active" or not q["ends"] or q["ends"] > t or not device:
        return
    if (
        port_config.busy(c, device["id"])
        or run(
            c, "SELECT 1 FROM reserved_devices WHERE device=:i", i=device["id"]
        ).first()
    ):
        return  # The next round tries again.
    # The timer was part of what the administrator, and the approver, agreed to.
    if _set(c, q, "active", state="releasing", released_by="timer"):
        _dispatch(c, {"name": "stratum"}, device, q, _release_job(q))


async def worker():
    last = 0
    while True:
        try:
            watch = now() - last >= WATCH
            await asyncio.to_thread(work, None, watch)
            last = now() if watch else last
        except Exception:
            LOG.exception("Following client quarantines failed.")
        await asyncio.sleep(EVERY)


def alerts(c, tenant, site):
    """key, label, down, words for each quarantine of a site (alerts.py)."""
    # A rule belongs to a site, so another site is not named.
    anyone = {"scope": site, "role": "admin"}
    for q in _rows(
        c,
        """tenant=:t AND site=:s AND started IS NOT NULL
        AND (state IN ('active','releasing') OR released>=:cut)""",
        t=tenant,
        s=site,
        cut=now() - 7 * 86400,
    ):
        name = f"Quarantined client {q['name'] or q['mac']}"
        held = q["state"] in ("active", "releasing")
        watch = json.loads(q["watch"] or "null") if held else None
        words = _watch_words(watch, anyone)
        yield (
            f"{q['id']}/out",
            name,
            bool(watch),
            (" · " + words, " · contained" if held else " · released"),
        )
        yield (
            f"{q['id']}/release",
            name,
            held and bool(q["stuck"]),
            (" · " + q["result"], " · quarantine ended" if not held else " · in order"),
        )
