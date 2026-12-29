"""Meraki networks matched to Stratum sites: one API key, many customers.

``meraki.py`` reads a whole Meraki organization as one entry. An administrator who
looks after many customers wants the opposite: give Stratum a Dashboard API key
once, see every network of every organization it reaches, and match each network to
the customer's site. That is **Add device › Cisco Meraki › Match networks to
sites** (meraki_networks.js), and this module is its server side.

Each matched network becomes one device of platform ``meraki`` at its Stratum site:

- ``address``: ``<api host>/<organization id>/<network id>``. The host is one of
  ``meraki.HOSTS``; nothing else is ever contacted.
- the stored user name is the organization ID, the password the API key.

Its MS switches and MX appliances become devices under it (``meraki.sync``), its MR
access points and wireless clients appear under Wireless, wired clients under
Clients, and its VLANs on the VLANs page. Several networks can share one Stratum
site: many customers keep switches, Wi-Fi and firewall in separate networks.

**Requests.** Meraki allows 10 requests a second per organization, shared by every
application that reads it, and 100 a second per source address. So:

- What Meraki answers for a whole organization is read once and shared by all of
  its matched networks (``Networks.organization``), filtered to those networks.
- Only the client list is read per network each poll. VLANs, neighbors, and the
  organization's name are kept for ``SLOW`` seconds.
- ``meraki.Pace`` spreads the requests to half of Meraki's limit, and a ``429``
  holds back every reader of that organization for the time Meraki asks.

All requests are GETs, checked against Meraki's published OpenAPI document
(github.com/meraki/openapi, v1.77.0, December 2026). ``/networks/{id}/wireless/ssids``
is left out on purpose: its answer contains Wi-Fi passphrases.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
import os
import re
import secrets
import time

import httpx

import meraki
import wireless
from meraki import MerakiProblem, address_of, explain, release, text

# Tests put a simulated dashboard here (meraki_lab.py).
TRANSPORT = None

ADDRESS = re.compile(r"^([a-z.-]+)/([A-Za-z0-9]{1,30})/([\w-]{1,40})$")
MAX_ORGANIZATIONS = 200
MAX_NETWORKS = 2000
# Networks named in one organization read. Beyond this the whole organization is read.
FILTERED = 100
CLIENT_WINDOW = (
    1800  # Clients seen in the last half hour, of which the online ones count.
)
EVENTS = 300  # Seconds between two reads of a network's security events.
SLOW = 900  # Seconds that VLANs, neighbors and names are kept.
KINDS = {
    "switch": "switches",
    "wireless": "access_points",
    "appliance": "appliances",
}
OTHERS = {
    "cellularGateway": "Cellular gateway",
    "camera": "Camera",
    "sensor": "Sensor",
    "wirelessController": "Wireless controller",
    "campusGateway": "Campus gateway",
}


def network_address(host, organization, network):
    host = str(host or "").strip().lower() or meraki.HOSTS[0]
    address = f"{host}/{organization}/{network}"
    if host not in meraki.HOSTS or not ADDRESS.fullmatch(address):
        raise MerakiProblem("Meraki network not recognized.")
    return address


def split(address):
    """(host, organization ID, network ID), or None for another kind of address."""
    found = ADDRESS.fullmatch(str(address or ""))
    return found.groups() if found and found[1] in meraki.HOSTS else None


def interval():
    return max(30, int(os.getenv("INTERVAL", "120")))


def fingerprint(host, organization, key):
    return hashlib.sha256(f"{host}\n{organization}\n{key}".encode()).hexdigest()


def siblings(host, organization, key):
    """Networks of the organization that Stratum reads with this same key."""
    try:
        from db import engine, run, vault

        with engine.connect() as c:
            rows = run(
                c,
                """SELECT address,secret FROM devices WHERE platform='meraki'
                AND address LIKE :start""",
                start=f"{host}/{organization}/%",
            ).all()
        cipher = vault()
        found = set()
        for row in rows:
            place = split(row.address)
            if place and json.loads(cipher.decrypt(row.secret.encode()))[1] == key:
                found.add(place[2])
        return found
    except Exception:  # noqa: BLE001 - without the list, each network asks for itself
        logging.getLogger(__name__).info("Meraki networks read one at a time")
        return set()


# What was read of an organization, by host, organization and key. In memory only.
SNAPSHOTS: dict[str, dict] = {}
RUNNING: dict[str, dict] = {}
KEPT: dict[tuple, tuple] = {}


def forget():
    """Drop everything read so far (tests, and after a new key)."""
    SNAPSHOTS.clear()
    RUNNING.clear()
    KEPT.clear()


def prune():
    stamp = time.monotonic()
    stores: tuple[dict, ...] = (SNAPSHOTS, KEPT)
    for held in stores:
        if len(held) > 500:
            for key in [k for k, v in held.items() if _until(v) < stamp]:
                del held[key]


def _until(value):
    return value["until"] if isinstance(value, dict) else value[0]


def fields(rows):
    """LLDP or CDP facts, ``[{"name": "System name", "value": "x"}]``, by lower-case name."""
    return {
        str(r["name"]).strip().lower(): str(r["value"]).strip()
        for r in rows or []
        if isinstance(r, dict) and r.get("name") and r.get("value") not in (None, "")
    }


class Networks(meraki.Dashboard):
    """Reads one matched network, sharing the organization's part with the others."""

    SHARED_DEADLINE = 90

    async def kept(self, name, work):
        """A value that changes rarely, kept for SLOW seconds once it was read."""
        held = KEPT.get(name)
        if held and held[0] > time.monotonic():
            return held[1]
        value = await work()
        if value is not None:
            KEPT[name] = (time.monotonic() + SLOW, value)
        return value

    # ------------------------------------------------------------ organization
    async def organization_read(self, host, organization, key, wanted):
        """Everything Meraki answers for a whole organization, for the wanted networks."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.SHARED_DEADLINE
        root = f"/organizations/{organization}"
        mark = fingerprint(host, organization, key)
        missing: list[str] = []

        def pages(path, params=None, **extra):
            return self.pages(
                client, path, params, host=host, deadline=deadline, **extra
            )

        async def extra(label, path, params=None, **more):
            rows = await self.optional(pages(path, params, **more))
            if rows is None and label:
                missing.append(label)
            return rows

        async with self.client(host, key) as client:
            org = await self.kept(
                (mark, "organization"),
                lambda: self.optional(
                    self.get(client, root, host=host, deadline=deadline)
                ),
            )
            networks = await pages(root + "/networks", {"perPage": 1000})
            if networks is None:
                raise MerakiProblem("The network list was not in the documented form.")
            known = {n.get("id") for n in networks}
            chosen = sorted(known & wanted) if wanted is not None else None
            data: dict = {
                "organization": org if isinstance(org, dict) else {},
                "networks": networks,
                "missing": missing,
                "inventory": [],
            }
            if chosen == []:
                return data
            only = {} if chosen is None else {"networkIds[]": chosen}
            inventory = await pages(root + "/devices", only | {"perPage": 1000})
            if inventory is None:
                raise MerakiProblem(
                    "The organization's device list was not in the documented form."
                )
            data["inventory"] = inventory
            has = {d.get("productType") for d in inventory}
            data["availability"] = await extra(
                None, root + "/devices/availabilities", only | {"perPage": 1000}
            )
            # Deprecated by Meraki, but the only source of public addresses.
            data["statuses"] = await extra(
                None, root + "/devices/statuses", only | {"perPage": 1000}
            )
            if data["availability"] is None and data["statuses"] is None:
                missing.append("device status")
            if "appliance" in has:
                data["uplinks"] = await extra(
                    "MX uplinks",
                    root + "/appliance/uplink/statuses",
                    only | {"perPage": 1000},
                )
                if data["uplinks"]:
                    self.attach_quality(
                        data["uplinks"],
                        await extra(
                            None,
                            root + "/devices/uplinksLossAndLatency",
                            {"timespan": 300},
                        ),
                    )
                data["vpn"] = await extra(
                    "VPN tunnels",
                    root + "/appliance/vpn/statuses",
                    only | {"perPage": 300},
                )
            if "switch" in has:
                data["ports"] = await extra(
                    "switch ports",
                    root + "/switch/ports/statuses/bySwitch",
                    only | {"perPage": 20},
                    key="items",
                )
                data["config"] = await extra(
                    "port names and VLANs",
                    root + "/switch/ports/bySwitch",
                    only | {"perPage": 50},
                )
                data["neighbors"] = await self.kept(
                    (mark, "neighbors", tuple(chosen or ())),
                    lambda: extra(
                        None,
                        root + "/switch/ports/topology/discovery/byDevice",
                        only | {"perPage": 20},
                        key="items",
                    ),
                )
            if "wireless" in has:
                data["ssids"] = await extra(
                    "Wi-Fi networks and radios",
                    root + "/wireless/ssids/statuses/byDevice",
                    only | {"perPage": 500},
                    key="items",
                )
                data["airtime"] = await extra(
                    None,
                    root + "/wireless/devices/channelUtilization/byDevice",
                    only | {"perPage": 1000, "timespan": 600, "interval": 300},
                )
            alerts = await extra(
                "dashboard alerts",
                root + "/assurance/alerts",
                {"active": "true", "perPage": 300}
                | ({"networkId": chosen[0]} if chosen and len(chosen) == 1 else {}),
            )
            data["alerts"] = alerts
        return data

    async def _run(self, mark, host, organization, key, wanted):
        """One shared read. Its outcome, good or bad, serves every waiting network."""
        began = time.monotonic()
        try:
            held = {
                "data": await self.organization_read(host, organization, key, wanted)
            }
        except httpx.HTTPStatusError as exc:
            held = {"problem": explain(exc.response.status_code)}
        except MerakiProblem as exc:
            held = {"problem": exc.reason}
        except (TimeoutError, httpx.TimeoutException):
            held = {"problem": "The Meraki Dashboard API did not answer in time."}
        except httpx.HTTPError:
            held = {
                "problem": "The Meraki Dashboard API could not be reached. Allow outbound HTTPS from Stratum Core to the API host."
            }
        done = time.monotonic()
        life = min(45, interval() / 2)
        if done - began > 15:
            life = interval() + 60  # A large organization: let the next poll use it.
        SNAPSHOTS[mark] = held | {
            "until": done + (20 if "problem" in held else life),
            "covers": wanted,
        }

    async def organization_part(self, host, organization, network, key):
        """The organization's snapshot, read now or by another network's poll."""
        mark = fingerprint(host, organization, key)
        loop = asyncio.get_running_loop()

        def ready():
            held = SNAPSHOTS.get(mark)
            if not held or held["until"] <= time.monotonic():
                return None
            covers = held["covers"]
            return held if covers is None or network in covers else None

        for _ in range(4):
            held = ready()
            if held:
                if "problem" in held:
                    raise MerakiProblem(held["problem"])
                return held["data"]
            running = RUNNING.get(mark)
            if not running or running["loop"] is not loop or running["task"].done():
                prune()
                wanted: set | None = await asyncio.to_thread(
                    siblings, host, organization, key
                )
                if ready():  # Another poll read it meanwhile...
                    continue
                running = RUNNING.get(mark)  # ...or has started to.
                if not running or running["loop"] is not loop or running["task"].done():
                    wanted = (wanted or set()) | {network}
                    if len(wanted) > FILTERED:
                        wanted = None
                    running = {
                        "loop": loop,
                        "task": loop.create_task(
                            self._run(mark, host, organization, key, wanted)
                        ),
                    }
                    RUNNING[mark] = running
            # The read goes on when this poll runs out of time: the next one uses it.
            await asyncio.shield(running["task"])
        raise MerakiProblem("The organization is being read. The next poll retries.")

    # ------------------------------------------------------------- one network
    async def security(self, client, network, mark, **args):
        """(events, state) of the network's MX, every EVENTS seconds. Events is None when
        there is nothing new to store. A network without the Advanced Security license
        has no such list, which is no fault of the poll."""
        name = (mark, "security", network)
        held = KEPT.get(name)
        if held and held[0] > time.monotonic():
            return None, held[1]
        rows = await self.optional(
            self.get(
                client,
                f"/networks/{network}/appliance/security/events",
                {
                    # Whole hours, because hits are counted by the hour. A day the
                    # first time, so a restart leaves no gap.
                    "timespan": 7200 if held else 86400,
                    "perPage": 1000,
                    "sortOrder": "descending",
                },
                **args,
            )
        )
        state = "ok" if isinstance(rows, list) else "unavailable"
        KEPT[name] = (time.monotonic() + EVENTS, state)
        if state != "ok":
            return None, state
        return [r for r in rows if isinstance(r, dict)], state

    async def vlans(self, client, network, **args):
        """VLANs of the network's MX. A network without VLANs has a single LAN."""
        root = f"/networks/{network}/appliance"
        try:
            rows = await self.get(client, root + "/vlans", **args)
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code != 400:  # 400: VLANs are not turned on.
                raise
            single = await self.get(client, root + "/singleLan", **args)
            rows = [dict(single, name="Single LAN")] if isinstance(single, dict) else []
        if not isinstance(rows, list):
            return None
        found = []
        for row in rows[:512]:
            if not isinstance(row, dict):
                continue
            vlan = str(row.get("id") or "")
            found.append(
                {
                    "vlan": int(vlan)
                    if vlan.isdigit() and 0 < int(vlan) < 4095
                    else None,
                    "name": text(row.get("name"), 64),
                    "subnet": text(row.get("subnet"), 40),
                    "gateway": address_of(row.get("applianceIp")),
                    "dhcp": {
                        "Run a DHCP server": "MX",
                        "Relay DHCP to another server": "Relayed",
                        "Do not respond to DHCP requests": "Off",
                    }.get(str(row.get("dhcpHandling"))),
                    "source": "mx",
                }
            )
        return found

    async def collect(self, address, username, password):
        place = split(address)
        if not place:
            raise MerakiProblem("Meraki network not recognized.")
        host, organization, network = place
        try:
            async with asyncio.timeout(22):
                data = await self.organization_part(
                    host, organization, network, password
                )
        except TimeoutError as exc:
            raise MerakiProblem(
                "This is a large Meraki organization and is still being read. The next poll shows it."
            ) from exc
        named = next((n for n in data["networks"] if n.get("id") == network), None)
        if named is None:
            raise MerakiProblem(
                "This API key no longer sees this Meraki network. It may have been removed, or the key's access changed."
            )
        inventory = [d for d in data["inventory"] if d.get("networkId") == network]
        kinds = {d.get("productType") for d in inventory}
        missing = list(data["missing"])
        self.bucket = (host, organization)
        loop = asyncio.get_running_loop()
        args = {"host": host, "deadline": loop.time() + 12}
        clients = vlans = None
        security: tuple = (None, None)
        try:
            async with self.client(host, password) as client:
                if kinds & {"switch", "wireless", "appliance"}:
                    clients = await self.optional(
                        self.pages(
                            client,
                            f"/networks/{network}/clients",
                            {"timespan": CLIENT_WINDOW, "perPage": 1000},
                            **args,
                        )
                    )
                    if clients is None:
                        missing.append("client list")
                if "appliance" in kinds:
                    vlans = await self.kept(
                        (fingerprint(host, organization, password), "vlans", network),
                        lambda: self.optional(self.vlans(client, network, **args)),
                    )
                    if vlans is None:
                        missing.append("VLANs")
                    security = await self.security(
                        client,
                        network,
                        fingerprint(host, organization, password),
                        **args,
                    )
        except httpx.HTTPStatusError as exc:
            raise MerakiProblem(explain(exc.response.status_code)) from exc
        return self.shape(data, named, inventory, clients, vlans, missing, security)

    # ----------------------------------------------------------------- shaping
    @staticmethod
    def tunnels(entry):
        """Auto VPN peers and other IPsec peers of an MX, as vpn_tunnels keeps them."""
        found: dict = {}
        for key, kind in (("merakiVpnPeers", "auto"), ("thirdPartyVpnPeers", "ipsec")):
            for p in entry.get(key) or []:
                name = isinstance(p, dict) and text(p.get("networkName") or p.get("name"))  # fmt: skip
                state = str(p.get("reachability")) if name else ""
                if state not in ("reachable", "unreachable"):
                    continue
                found.setdefault(
                    name,
                    {
                        "name": name,
                        "peer": address_of(p.get("publicIp")),
                        "kind": kind,
                        "status": "up" if state == "reachable" else "down",
                    },
                )
        return list(found.values())[:500]

    def shape(self, data, named, inventory, clients, vlans, missing, security=(None, None)):  # fmt: skip
        serials = {d.get("serial") for d in inventory}

        def own(name):
            rows = data.get(name)
            return None if rows is None else [r for r in rows if r.get("serial") in serials]  # fmt: skip

        kinds = {d.get("productType") for d in inventory}
        # Labels of reads this network has no use for say nothing about it.
        needs = {
            "MX uplinks": "appliance",
            "VPN tunnels": "appliance",
            "switch ports": "switch",
            "port names and VLANs": "switch",
            "Wi-Fi networks and radios": "wireless",
        }
        missing = [m for m in missing if needs.get(m) is None or needs[m] in kinds]
        online = (
            None
            if clients is None
            else [c for c in clients if c.get("status") in (None, "Online")]
        )
        wifi = [
            c
            for c in online or []
            if c.get("recentDeviceConnection") == "Wireless"
            or (not c.get("recentDeviceConnection") and c.get("ssid"))
        ]
        apart = {id(c) for c in wifi}
        wired = (
            None
            if online is None
            else {named["id"]: [c for c in online if id(c) not in apart]}
        )
        organization = data["organization"]
        result = self.sample(
            {
                "id": organization.get("id") or named.get("organizationId"),
                "name": organization.get("name"),
            },
            [named],
            inventory,
            own("availability"),
            own("statuses"),
            own("uplinks"),
            own("ports"),
            own("config"),
            wired,
            missing,
        )
        info = result["meraki"]
        label = text(named.get("name")) or named["id"]
        result.update(hostname=label, model="Meraki network", serial=named["id"][:40])
        info.update(scope="network", network=label, network_id=named["id"])
        state = {
            r.get("serial"): meraki.STATES.get(r.get("status"), "dormant")
            for r in (own("availability") or own("statuses") or [])
        }
        self.wireless(result, data, inventory, wifi, online is not None, state, own)
        info["others"] = [
            {
                "name": text(d.get("name")) or text(d.get("model")) or d.get("serial"),
                "kind": OTHERS[d["productType"]],
                "model": text(d.get("model"), 40),
                "state": state.get(d.get("serial"), "unknown"),
                "release": release(d.get("firmware")),
            }
            for d in inventory
            if d.get("productType") in OTHERS
        ][:200]
        info["vlans"] = self.merged_vlans(vlans, info["devices"])
        self.neighbors(own("neighbors"), inventory, info["devices"])
        self.firewalls(result, data.get("vpn"), named["id"], security)
        self.alerts(result, data.get("alerts"), named["id"], inventory)
        everything = [*info["devices"], *info["aps"], *info["others"]]
        for key in ("online", "alerting", "offline"):
            info[key] = sum(d["state"] == key for d in everything)
        return result

    def firewalls(self, result, vpn, network, security):
        """VPN tunnels and security events on the MX in charge of the network."""
        heads = [
            d
            for d in result["meraki"]["devices"]
            if d["role"] == "appliance" and d["warm_spare"] != "spare"
        ]
        if not heads:
            return
        head = heads[0]
        head["security_read"] = security[1]
        # Apart from the sample: poll.py hands them to meraki.sync and stores no copy.
        if security[0] is not None:
            result["_security"] = {head["serial"]: security[0]}
        if vpn is None:
            return
        entry = next((r for r in vpn if r.get("networkId") == network), None)
        head["vpn"] = self.tunnels(entry) if entry else []

    def wireless(self, result, data, inventory, wifi, listed, state, own):
        """Access points, radios, SSIDs and wireless clients, shaped as for any controller."""
        points = [
            d
            for d in inventory
            if d.get("productType") == "wireless" and wireless.ap_id(d.get("mac"))
        ]
        info = result["meraki"]
        info["aps"] = []
        info["wireless_clients"] = len(wifi) if listed and points else None
        if not points:
            return
        services = {r["serial"]: r for r in own("ssids") or []}
        airtime = {
            (r["serial"], str(b.get("band"))): (b.get("total") or {}).get("percentage")
            for r in own("airtime") or []
            for b in r.get("byBand") or []
            if isinstance(b, dict)
        }
        statuses = {r["serial"]: r for r in own("statuses") or []}
        reports: dict = {}
        by_serial: dict = {}
        names: dict[str, None] = {}
        for d in points:
            serial = d["serial"]
            radios: dict = {}
            bands: dict = {}
            on_air = []
            for b in (services.get(serial) or {}).get("basicServiceSets") or []:
                if not isinstance(b, dict):
                    continue
                radio = b["radio"] if isinstance(b.get("radio"), dict) else {}
                service = b["ssid"] if isinstance(b.get("ssid"), dict) else {}
                band = str(radio.get("band") or "")
                if band not in ("2.4", "5", "6"):
                    continue
                slot = radios.setdefault(
                    band,
                    {
                        "slot": len(radios),
                        "band": f"{band} GHz",
                        "channel": wireless.number(radio.get("channel"), 1, 253),
                        "utilization": wireless.whole(
                            airtime.get((serial, band)), 0, 100
                        ),
                        "width_mhz": wireless.number(radio.get("channelWidth"), 5, 320),
                        "power_dbm": wireless.whole(radio.get("power"), -20, 40),
                    },
                )["slot"]
                name = wireless.ssid(service.get("name"))
                if name and service.get("enabled") is not False:
                    names[name] = None
                    if radio.get("isBroadcasting") is not False:
                        on_air.append(name)
                        bands.setdefault(name, set()).add(slot)
            key = wireless.ap_id(d.get("mac"))
            rows = sorted(radios.values(), key=lambda r: r["slot"])
            by_serial[serial] = (key, bands, rows)
            address = address_of(d.get("lanIp")) or address_of(
                (statuses.get(serial) or {}).get("lanIp")
            )
            reports[key] = {
                "clients": [] if listed else None,
                "radios": [
                    {k: r[k] for k in ("slot", "band", "channel", "utilization")}
                    for r in rows
                ]
                if serial in services
                else None,
                "ssids": sorted(set(on_air))[:64] or None,
            }
            info["aps"].append(
                {
                    "id": key,
                    "serial": text(serial, 20),
                    "name": text(d.get("name")) or text(d.get("model")) or serial,
                    "model": text(d.get("model"), 40),
                    "state": state.get(serial, "unknown"),
                    "address": address,
                    "release": release(d.get("firmware")),
                    "radios": rows,
                    "clients": 0 if listed else None,
                }
            )
        shown = {a["id"]: a for a in info["aps"]}
        seen = set()
        for c in wifi:
            found = by_serial.get(c.get("recentDeviceSerial"))
            mac = wireless.mac(c.get("mac"))
            if not found or not mac or mac in seen:
                continue
            seen.add(mac)
            key, bands, rows = found
            name = wireless.ssid(c.get("ssid"))
            # Meraki lists no radio per client. An SSID on one band only gives it away.
            slots = bands.get(name) or ()
            slot = next(iter(slots)) if len(slots) == 1 else None
            reports[key]["clients"].append(
                {
                    "mac": mac,
                    "ssid": name,
                    "slot": slot,
                    "channel": rows[slot]["channel"] if slot is not None else None,
                    "rssi": None,
                    "hostname": text(c.get("description"), 64)
                    or text(c.get("user"), 64),
                    "ip": address_of(c.get("ip")),
                    "mobility": None,
                }
            )
            shown[key]["clients"] += 1
        result.update(
            joined_aps=sum(a["state"] in ("online", "alerting") for a in info["aps"]),
            clients=info["wireless_clients"],
            access_points=[
                {
                    "id": a["id"],
                    "name": a["name"],
                    "address": a["address"],
                    "joined": a["state"] in ("online", "alerting"),
                }
                for a in info["aps"]
            ],
            _ap_reports=reports,
            _wlans=[
                {"ssid": n, "enabled": True, "profile": None, "site": info["network"]}
                for n in names
            ]
            if data.get("ssids") is not None
            else None,
        )

    @staticmethod
    def merged_vlans(vlans, devices):
        """The MX's VLANs, then those only switch ports use (no name or subnet there)."""
        found = list(vlans or [])
        known = {v["vlan"] for v in found}
        ports: set = {
            p["vlan"]
            for d in devices
            for p in d.get("ports") or []
            if p.get("vlan") and p.get("mode") == "access"
        }
        if vlans is None and not any(d["role"] == "switch" for d in devices):
            return None
        found += [
            {
                "vlan": n,
                "name": None,
                "subnet": None,
                "gateway": None,
                "dhcp": None,
                "source": "ports",
            }
            for n in ports - known
        ]
        return sorted(found, key=lambda v: v["vlan"] or 0)

    @staticmethod
    def neighbors(rows, inventory, devices):
        """What each switch hears over LLDP and CDP, for the network diagram."""
        if rows is None:
            return
        names = {}
        for d in inventory:
            name = text(d.get("name")) or text(d.get("model"))
            if wireless.mac(d.get("mac")) and name:
                names[d["mac"].lower()] = name
        heard = {r.get("serial"): r for r in rows}
        for device in devices:
            if device["role"] != "switch" or device["serial"] not in heard:
                continue
            found = []
            for p in heard[device["serial"]].get("ports") or []:
                if not isinstance(p, dict) or not text(p.get("portId"), 40):
                    continue
                lldp, cdp = fields(p.get("lldp")), fields(p.get("cdp"))
                facts = cdp | lldp
                name = (
                    facts.get("system name")
                    or facts.get("device id")
                    or facts.get("port description")
                )
                chassis = wireless.mac(facts.get("chassis id"))
                name = names.get(chassis) or name
                # A Meraki device calls itself "MS120-8 - Reception": use its own name.
                name = next(
                    (n for n in names.values() if name and name.endswith(" - " + n)),
                    name,
                )
                address = next(
                    (
                        address_of(facts[k])
                        for k in ("management address", "address")
                        if address_of(facts.get(k))
                    ),
                    None,
                )
                if not name and not address:
                    continue
                abilities = facts.get("system capabilities", "").lower()
                found.append(
                    {
                        "port": f"Port {p['portId']}",
                        "remote_name": text(name, 120),
                        "remote_address": address,
                        "remote_port": text(facts.get("port id"), 64),
                        "protocol": "LLDP" if lldp else "CDP",
                        "platform": text(
                            facts.get("platform") or facts.get("system description"),
                            120,
                        ),
                        "capabilities": [
                            label
                            for label, marks in (
                                ("bridge", ("bridge",)),
                                ("router", ("router",)),
                                ("access-point", ("wlan", "access point")),
                                ("telephone", ("telephone",)),
                            )
                            if any(mark in abilities for mark in marks)
                        ],
                    }
                )
            device["neighbors"] = found[:256]

    def alerts(self, result, alerts, network, inventory):
        """Open alerts of this network. One about an access point keeps its name."""
        if alerts is None:
            return self.attach_alerts(result, None)
        own = [a for a in alerts if (a.get("network") or {}).get("id") == network]
        members = {d["serial"] for d in result["meraki"]["devices"]}
        names = {
            d.get("serial"): text(d.get("name")) or text(d.get("model"))
            for d in inventory
        }
        rows = []
        for a in own:
            scope = a.get("scope") if isinstance(a.get("scope"), dict) else {}
            about = [
                d.get("serial")
                for d in scope.get("devices") or []
                if isinstance(d, dict)
            ]
            others = [names[s] for s in about if names.get(s) and s not in members]
            if others and not set(about) & members:
                title = text(a.get("title"), 80) or text(a.get("type"), 60) or "Alert"
                a = dict(a, title=f"{title}: {', '.join(others[:3])}", deviceType=None)
            rows.append(a)
        return self.attach_alerts(result, rows)

    # ------------------------------------------------------------------- setup
    async def discover(self, host, key):
        """Every organization and network the key reaches, with what each one holds."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + 50
        async with self.client(host, key) as client:
            rows = await self.pages(
                client,
                "/organizations",
                {"perPage": 1000},
                host=host,
                deadline=deadline,
            )
            if rows is None:
                raise MerakiProblem(
                    "The organization list was not in the documented form."
                )
            rows = [o for o in rows if re.fullmatch(r"[A-Za-z0-9]{1,30}", str(o.get("id")))]  # fmt: skip
            if not rows:
                raise MerakiProblem(
                    "This API key works, but its owner is not an administrator of any Meraki organization."
                )
            gate = asyncio.Semaphore(6)

            async def one(org):
                async with gate:
                    return await self.listed(client, host, org, deadline)

            found = await asyncio.gather(*(one(o) for o in rows[:MAX_ORGANIZATIONS]))
        notes = [n for _, note in found for n in ([note] if note else [])]
        networks = [n for some, _ in found for n in some]
        if len(rows) > MAX_ORGANIZATIONS:
            notes.append(
                f"Only the first {MAX_ORGANIZATIONS} organizations are listed."
            )
        if len(networks) > MAX_NETWORKS:
            notes.append(f"Only the first {MAX_NETWORKS} networks are listed.")
        empty = sum(n.pop("empty") for n in networks)
        if empty and empty == len(networks):
            raise MerakiProblem(
                "This API key works, but its networks have no devices yet. Add them in the Meraki dashboard first."
            )
        if not networks:
            raise MerakiProblem(
                notes[0]
                if notes
                else "This API key sees no networks with switches, access points or security appliances."
            )
        networks = [n for n in networks if n["devices"] != 0]
        networks.sort(key=lambda n: (n["organization"].lower(), n["name"].lower()))
        return {
            "account": {
                "host": host,
                "organizations": len({n["organization_id"] for n in networks}),
            },
            "networks": networks[:MAX_NETWORKS],
            "notes": notes[:8],
            "empty": empty,
        }

    async def listed(self, client, host, org, deadline):
        """The networks of one organization for the setup list: (rows, note)."""
        uid, name = str(org["id"]), text(org.get("name")) or str(org["id"])
        api = org.get("api") if isinstance(org.get("api"), dict) else {}
        off = (
            f"{name}: API access is turned off. In the Meraki dashboard turn it on under "
            "Organization, Configure, API & Webhooks, then list the networks again."
        )
        if api.get("enabled") is False:
            return [], off
        root = f"/organizations/{uid}"

        def read(path, params):
            return self.pages(client, root + path, params, host=host, deadline=deadline)

        try:
            rows = await read("/networks", {"perPage": 1000})
        except httpx.HTTPStatusError as exc:
            status = exc.response.status_code
            if status == 401:
                raise
            return [], off if status == 404 else f"{name}: {explain(status)}"
        except (httpx.HTTPError, TimeoutError, MerakiProblem):
            return [], f"{name} did not answer. List the networks again to retry."
        useful = {*KINDS, *OTHERS}
        rows = [
            n
            for n in rows or []
            if ADDRESS.fullmatch(f"{host}/{uid}/{n.get('id')}")
            and useful & set(n.get("productTypes") or useful)
        ]
        if not rows:
            return [], None
        # What each network holds, to recognize it by. The list works without.
        inventory, states, seen = await asyncio.gather(
            self.optional(read("/devices", {"perPage": 1000})),
            self.optional(read("/devices/availabilities", {"perPage": 1000})),
            self.optional(read("/summary/top/networks/byStatus", {"quantity": 50})),
        )
        note = None
        if inventory is None:
            note = (
                f"{name}: this key cannot read the organization's devices. Its owner needs "
                "at least read-only access to the whole organization, not only to some networks."
            )
        clients = {
            r.get("networkId"): ((r.get("clients") or {}).get("counts") or {}).get(
                "total"
            )
            for r in seen or []
        }
        counts: dict = {n["id"]: dict.fromkeys(KINDS.values(), 0) for n in rows}
        devices = dict.fromkeys(counts, 0)
        for d in inventory or []:
            held = counts.get(d.get("networkId"))
            if held is not None:
                devices[d["networkId"]] += 1
            if held is not None and d.get("productType") in KINDS:
                held[KINDS[d["productType"]]] += 1
        down: dict = {}
        for d in states or []:
            network = (d.get("network") or {}).get("id")
            if d.get("status") in ("offline", "dormant"):
                down[network] = down.get(network, 0) + 1
        return [
            {
                "address": f"{host}/{uid}/{n['id']}",
                "name": text(n.get("name")) or n["id"],
                "organization": name,
                "organization_id": uid,
                **(
                    counts[n["id"]]
                    if inventory is not None
                    else dict.fromkeys(KINDS.values())
                ),
                # A network without devices has nothing to read: it is only counted.
                "devices": devices[n["id"]] if inventory is not None else None,
                "empty": inventory is not None and not devices[n["id"]],
                "offline": down.get(n["id"], 0) if states is not None else None,
                "clients": clients.get(n["id"])
                if type(clients.get(n["id"])) is int
                else None,
            }
            for n in rows
        ], note


# --------------------------------------------------------------------- setup


async def discover(host, key, transport=None):
    """List what a key reaches. Fixed, safe text on every failure, nothing is saved."""
    host = str(host or "").strip().lower() or meraki.HOSTS[0]
    try:
        if host not in meraki.HOSTS:
            raise MerakiProblem("Choose the Meraki dashboard you sign in to.")
        if not key or not re.fullmatch(r"[\x21-\x7e]{1,512}", key):
            raise MerakiProblem("Paste the Dashboard API key.")
        async with asyncio.timeout(60):
            found = await Networks(transport or TRANSPORT).discover(host, key)
    except MerakiProblem as exc:
        return {"status": "error", "reason": exc.reason}
    except httpx.HTTPStatusError as exc:
        status = exc.response.status_code
        reason = (
            f"Meraki rejected this API key at {host}. Check that the whole key was copied, "
            "and that the dashboard region is the one you sign in to."
            if status == 401
            else "Meraki's request limit for this key is used up right now. Wait a minute and try again."
            if status == 429
            else explain(status)
        )
        return {"status": "error", "reason": reason}
    except (TimeoutError, httpx.TimeoutException):
        return {
            "status": "error",
            "reason": "The Meraki Dashboard API did not answer in time.",
        }
    except httpx.HTTPError:
        return {
            "status": "error",
            "reason": f"The Meraki Dashboard API could not be reached. Allow outbound HTTPS from Stratum Core to {host}.",
        }
    return {"status": "online"} | found


def mapped(c, tenant):
    """What this organization already reads: networks by address, whole organizations by ID."""
    from db import run

    networks, organizations = {}, {}
    for row in run(
        c,
        """SELECT name,address,site,latest FROM devices
        WHERE tenant=:t AND platform='meraki'""",
        t=tenant,
    ):
        entry = {"name": row.name, "site": row.site}
        if split(row.address):
            networks[row.address] = entry
            continue
        with contextlib.suppress(ValueError, AttributeError):
            uid = json.loads(row.latest or "{}")["meraki"]["organization_id"]
            organizations[row.address.partition("/")[0], uid] = entry
    return networks, organizations


def mark_mapped(found, have):
    networks, organizations = have
    for n in found.get("networks") or []:
        host = n["address"].partition("/")[0]
        whole = organizations.get((host, n["organization_id"]))
        n["mapped"] = networks.get(n["address"]) or (whole and dict(whole, whole=True))
    return found


def seal(organization, key):
    from db import vault

    return vault().encrypt(json.dumps([organization, key]).encode()).decode()


def device_name(c, tenant, wanted, taken):
    from db import run

    base = re.sub(r"[^\w.-]+", "-", str(wanted or "")).strip("-.")[:50] or "network"
    if not base.lower().startswith("meraki"):
        base = "meraki-" + base
    for name in (base, *(f"{base}-{n}" for n in range(2, 60))):
        if (
            name not in taken
            and run(
                c, "SELECT 1 FROM devices WHERE tenant=:t AND name=:n", t=tenant, n=name
            ).first()
            is None
        ):
            return name
    return f"{base[:40]}-{secrets.token_hex(3)}"


def enroll(c, user, host, key, choices, enrollment_target, audit):
    """Create one device per chosen network, each at its Stratum site."""
    from fastapi import HTTPException

    from db import run

    networks, organizations = mapped(c, user["tenant"])
    added: list = []
    names: set = set()
    for choice in choices:
        place = split(choice["address"])
        if not place or place[0] != host:
            raise HTTPException(422, "That Meraki network was not recognized")
        address, organization = "/".join(place), place[1]
        site = str(choice["site"]).strip()
        if not site:
            raise HTTPException(422, "Choose a site for each network")
        label = str(choice.get("label") or place[2]).strip()
        have = networks.get(address) or organizations.get((host, organization))
        if have:
            raise HTTPException(409, f"{have['name']} already reads {label}")
        pool = enrollment_target(c, user, site, address, cloud=True)
        if run(
            c,
            "SELECT 1 FROM devices WHERE collector=:p AND address=:a",
            p=pool,
            a=address,
        ).first():
            raise HTTPException(409, f"Another organization already reads {label}")
        name = device_name(c, user["tenant"], label, names)
        names.add(name)
        networks[address] = {"name": name, "site": site}
        uid = secrets.token_hex(12)
        run(
            c,
            """INSERT INTO devices(id,name,address,site,secret,tenant,platform,collector)
            VALUES(:i,:n,:a,:s,:k,:t,'meraki',:p)""",
            i=uid,
            n=name,
            a=address,
            s=site,
            k=seal(organization, key),
            t=user["tenant"],
            p=pool,
        )
        audit(c, user, "enroll", uid, site)
        added.append({"id": uid, "name": name, "site": site, "address": address})
    return added


def sharing(c, tenant, uid):
    """The matched networks that use the same key as this one: (host, addresses by id)."""
    from db import run, vault

    cipher = vault()

    def stored(row):
        try:
            return json.loads(cipher.decrypt(row.secret.encode()))[1]
        except Exception:  # noqa: BLE001 - an unreadable key matches only itself
            return None

    rows = [
        r
        for r in run(
            c,
            "SELECT id,address,site,secret FROM devices WHERE tenant=:t AND platform='meraki'",
            t=tenant,
        ).all()
        if split(r.address)
    ]
    mine = next((r for r in rows if r.id == uid), None)
    if mine is None:
        return None, {}
    host, key = split(mine.address)[0], stored(mine)
    return host, {
        r.id: r
        for r in rows
        if r.id == uid
        or (key is not None and split(r.address)[0] == host and stored(r) == key)
    }


def stored_key(c, tenant, uid):
    """(host, API key) of a matched network, for work on the server. Never sent out."""
    from db import run, vault

    row = run(
        c,
        """SELECT address,secret FROM devices WHERE id=:i AND tenant=:t
        AND platform='meraki'""",
        i=uid,
        t=tenant,
    ).first()
    place = split(row.address) if row else None
    if not place:
        return None
    try:
        return place[0], json.loads(vault().decrypt(row.secret.encode()))[1]
    except Exception:  # noqa: BLE001 - an unreadable key is like none
        return None


def saved_keys(c, tenant):
    """The API keys this organization already uses, each named by a network that has it.

    Adding the next site then needs no key. The key itself stays on the server."""
    from db import run

    found: dict = {}
    for row in run(
        c,
        """SELECT id,address,latest FROM devices WHERE tenant=:t AND platform='meraki'
        ORDER BY name""",
        t=tenant,
    ).all():
        held = stored_key(c, tenant, row.id)
        if not held:
            continue
        entry = found.setdefault(
            held, {"id": row.id, "host": held[0], "networks": 0, "customers": set()}
        )
        entry["networks"] += 1
        with contextlib.suppress(ValueError, AttributeError, KeyError):
            latest = json.loads(row.latest or "{}")
            if latest.get("status") in ("online", "partial"):
                entry["id"] = row.id  # One that works speaks for the key.
            name = latest["meraki"]["organization"]
            if name:
                entry["customers"].add(name)
    return [
        k | {"customers": sorted(k["customers"], key=str.lower)[:50]}
        for k in sorted(found.values(), key=lambda k: -k["networks"])
    ]


def rekey(c, user, uid, key, reached, audit):
    """Put a new key on every network that used the old one and that the new one reaches."""
    from db import run

    _, rows = sharing(c, user["tenant"], uid)
    updated = 0
    for row in rows.values():
        if row.address not in reached:
            continue
        run(
            c,
            "UPDATE devices SET secret=:k,due=0 WHERE id=:i",
            k=seal(split(row.address)[1], key),
            i=row.id,
        )
        run(c, "DELETE FROM managed_logins WHERE device=:i AND kind='key'", i=row.id)
        audit(c, user, "edit device", row.id, row.site, "API key")
        updated += 1
    return updated, len(rows) - updated
