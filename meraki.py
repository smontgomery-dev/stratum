"""Cisco Meraki: Dashboard API reads for MS switches and MX appliances.

A Meraki organization is enrolled once, as platform ``meraki``, with a Dashboard
API key. The hub reads it over HTTPS from the regional Dashboard API host (it is a
cloud service, so it is never polled by a site connector). Each poll creates or
updates one child device for every MS switch (``meraki-ms``) and MX appliance
(``meraki-mx``) in the organization, the way a UniFi console's switches appear, so
they show in Devices, Interfaces, Health, Firmware and CVEs. Children carry no
credentials and are never polled on their own.

Stored fields of the organization device:

- ``address``: ``<api host>/<organization>``, for example ``api.meraki.com/Acme``.
  The host is one of ``HOSTS``; nothing else is ever contacted. The part after the
  slash only keeps two organizations on one host apart.
- ``username``: the organization ID or name; ``default`` when the key sees one.
- ``password``: the Dashboard API key, sent as ``Authorization: Bearer``.

Reads are fixed GETs under /api/v1, checked against the Dashboard API v1
reference (developer.cisco.com/meraki/api-v1) in December 2026:

| Read | Path |
|---|---|
| Organizations | ``/organizations`` |
| Networks | ``/organizations/{id}/networks`` |
| Inventory, LAN IP, firmware | ``/organizations/{id}/devices`` |
| Online, alerting, offline | ``/organizations/{id}/devices/availabilities`` |
| LAN IP and public IP | ``/organizations/{id}/devices/statuses`` (deprecated, optional) |
| MX uplinks and warm spare | ``/organizations/{id}/appliance/uplink/statuses`` |
| MX uplink loss and latency | ``/organizations/{id}/devices/uplinksLossAndLatency`` (optional) |
| MS port status | ``/organizations/{id}/switch/ports/statuses/bySwitch`` |
| MS port names and VLANs | ``/organizations/{id}/switch/ports/bySwitch`` |
| Wired clients | ``/networks/{id}/clients`` (switch networks, online clients) |
| Open alerts | ``/organizations/{id}/assurance/alerts`` (active, not dismissed) |

Paging follows the ``Link`` header. The organization limit is 10 requests a
second, shared by every application that reads it: ``Pace`` keeps Stratum at half
of that. A 429 is retried after ``Retry-After`` and otherwise ends the poll with
what was read. This module writes nothing to the dashboard.

An address with a network ID, ``<api host>/<organization id>/<network id>``, is one
network matched to a Stratum site and is read by meraki_networks.py.

Dashboard alerts stand in for Meraki's SNMP traps and webhooks, which the Meraki
cloud sends to a public address that site connectors do not offer: each open
alert becomes a ``meraki_alert`` issue on the MS, MX or organization it names,
and closes when the dashboard resolves it.

This module also reads Meraki syslog lines (``parse_line``) and names the
MERAKI-CLOUD-CONTROLLER-MIB traps (``TRAPS``) should one arrive at a receiver.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import logging
import re
import secrets
import time
from urllib.parse import urlsplit

import httpx

import wireless
from drivers import UniFiProblem, uptime_seconds

PLATFORM = "meraki"
MS = "meraki-ms"
MX = "meraki-mx"
MEMBERS = (MS, MX)
# The Dashboard API hosts Cisco publishes: global, Canada, China, India, Government.
HOSTS = (
    "api.meraki.com",
    "api.meraki.ca",
    "api.meraki.cn",
    "api.meraki.in",
    "api.gov-meraki.com",
)
NEVER = 2**62  # The poller never claims a child. The organization writes its samples.
MAX_DEVICES = 500
MAX_NETWORKS_WITH_CLIENTS = 20
CLIENT_WINDOW = 3600  # Wired clients seen in the last hour.
ORG = re.compile(r"^[\w .&()'@,+-]{1,64}$")


class MerakiProblem(UniFiProblem):
    """A Meraki failure with a fixed, safe explanation. Never carries API text."""


# ------------------------------------------------------------------ addresses


def split_address(address):
    """``api.meraki.com/Acme`` -> ("api.meraki.com", "Acme"). Unknown hosts raise."""
    host, _, org = str(address or "").partition("/")
    host = host.strip().lower()
    if host not in HOSTS:
        raise MerakiProblem("Choose a Meraki Dashboard API host.")
    return host, org.strip()


def stored_address(host, organization):
    """The value kept in devices.address for an organization."""
    host = str(host or "").strip().lower() or HOSTS[0]
    if host not in HOSTS:
        raise ValueError("Choose a Meraki Dashboard API host.")
    org = str(organization or "").strip() or "default"
    if not ORG.fullmatch(org):
        raise ValueError(
            "Enter the organization ID or name in letters, digits and spaces."
        )
    return f"{host}/{org}"[:120]


def is_cloud_address(address):
    try:
        split_address(address)
        return True
    except MerakiProblem:
        return False


# ------------------------------------------------------------------ values


def text(value, limit=80):
    return value.strip()[:limit] if isinstance(value, str) and value.strip() else None


def number(value, low=0, high=10**12):
    return (
        value
        if isinstance(value, (int, float))
        and not isinstance(value, bool)
        and low <= value <= high
        else None
    )


def address_of(value):
    try:
        return (
            str(ipaddress.IPv4Address(value.strip()))
            if isinstance(value, str)
            else None
        )
    except ValueError:
        return None


def release(firmware):
    """Meraki firmware names as a version: "switch-17-1-4" -> "17.1.4".

    The inventory reports the running build as product, then numbers joined by
    dashes ("wired-18-211-2", "switch-15-21-1"). Anything else is kept as text.
    """
    value = text(firmware, 60)
    if not value:
        return None
    found = re.search(r"(\d+)[-.](\d+)(?:[-.](\d+))?", value)
    if not found:
        return value
    return ".".join(n for n in found.groups() if n is not None)


SPEEDS = {"Kbps": 0.001, "Mbps": 1, "Gbps": 1000}


def port_speed(value):
    """ "1 Gbps" -> ("1G", 1000). Empty or unknown -> (None, None)."""
    found = re.fullmatch(r"\s*([\d.]+)\s*(Kbps|Mbps|Gbps)\s*", str(value or ""))
    if not found:
        return None, None
    mbps = float(found[1]) * SPEEDS[found[2]]
    if mbps <= 0 or mbps > 1_000_000:
        return None, None
    label = f"{mbps / 1000:g}G" if mbps >= 1000 else f"{mbps:g}M"
    return label, mbps


PORT_STATES = {
    "Connected": "connected",
    "Disconnected": "notconnect",
    "Disabled": "disabled",
}
STATES = {"online": "online", "alerting": "alerting", "offline": "offline"}


def _rounded(value, high):
    return round(min(value, high), 2) if value is not None else None


UPLINK_STATES = {
    "active": "up",
    "ready": "standby",
    "connecting": "connecting",
    "failed": "down",
    "not connected": "not connected",
}


def explain(status):
    return {
        400: "The Meraki Dashboard API refused the request.",
        401: "Meraki rejected the API key. Create a key under My profile, API access in the Meraki dashboard.",
        403: "This API key has no access to the organization. Use a key from an organization administrator (read-only is enough).",
        404: "Meraki organization not found, or the Dashboard API is turned off for it (Organization, Settings, Dashboard API access).",
        429: "Meraki request limit reached. The next poll retries.",
    }.get(status, f"The Meraki Dashboard API returned HTTP {status}")


class Pace:
    """Spreads requests per organization. Meraki counts all applications together.

    ``wait`` books the next free moment and says how long to sleep until then:
    BURST requests may go at once, after that RATE a second. ``hold`` stops every
    reader of the organization after a 429.
    """

    RATE = 5.0
    BURST = 8

    def __init__(self):
        self.next: dict = {}

    def wait(self, bucket):
        stamp = time.monotonic()
        if len(self.next) > 2000:
            self.next = {k: v for k, v in self.next.items() if v > stamp}
        due = max(self.next.get(bucket, 0), stamp)
        self.next[bucket] = due + 1 / self.RATE
        return max(0.0, due - stamp - (self.BURST - 1) / self.RATE)

    def hold(self, bucket, seconds):
        until = time.monotonic() + seconds + (self.BURST - 1) / self.RATE
        self.next[bucket] = max(self.next.get(bucket, 0), until)


PACE = Pace()


# ------------------------------------------------------------------ the reader


class Dashboard:
    """Read one Meraki organization through the Dashboard API (GETs only)."""

    PAGES = 10
    DEADLINE = 22

    def __init__(self, transport=None):
        self.transport = transport
        self.bucket = None  # (host, organization) of reads that do not name it.

    def paced(self, url, host):
        """The organization whose limit a request counts against."""
        found = re.search(r"/organizations/(\w+)", str(url))
        return (host, found[1]) if found else self.bucket or (host, "")

    def client(self, host, key):
        return httpx.AsyncClient(
            base_url=f"https://{host}/api/v1",
            headers={
                "Authorization": f"Bearer {key}",
                "Accept": "application/json",
                "User-Agent": "Stratum Meraki reader",
            },
            timeout=10,
            transport=self.transport,
            # Redirects are followed by hand, only to Meraki hosts, so the key
            # is never sent anywhere else.
            follow_redirects=False,
        )

    @staticmethod
    def meraki_url(url, host):
        """A Link or Location target is followed only on HTTPS to a Meraki host."""
        parts = urlsplit(str(url))
        name = (parts.hostname or "").lower()
        base = host.split(".", 1)[1]  # meraki.com, meraki.ca, gov-meraki.com, ...
        return parts.scheme == "https" and (name == host or name.endswith("." + base))

    async def request(self, client, url, params=None, *, host, deadline):
        loop = asyncio.get_running_loop()
        for attempt in range(4):
            bucket = self.paced(url, host)
            pause = PACE.wait(bucket)
            if loop.time() + pause > deadline:
                raise MerakiProblem(explain(429))
            if pause:
                await asyncio.sleep(pause)
            response = await client.get(url, params=params)
            if response.status_code in (301, 302, 303, 307, 308):
                target = response.headers.get("location", "")
                target = str(response.url.join(target))
                if not self.meraki_url(target, host):
                    raise MerakiProblem(
                        "The Meraki Dashboard API redirected somewhere else."
                    )
                url, params = target, None
                continue
            if response.status_code == 429 and attempt < 3:
                try:
                    wait = float(response.headers.get("retry-after", "1"))
                except ValueError:
                    wait = 1.0
                wait = min(max(wait, 0.2), 60.0)
                PACE.hold(bucket, wait)
                if loop.time() + wait > deadline:
                    response.raise_for_status()
                continue
            response.raise_for_status()
            return response
        response.raise_for_status()
        return response

    async def get(self, client, path, params=None, *, host, deadline):
        response = await self.request(
            client, path, params, host=host, deadline=deadline
        )
        try:
            return response.json()
        except ValueError:
            return None

    async def pages(self, client, path, params=None, *, host, deadline, key=None):
        """Every page of a list, following the Link header (rel=next)."""
        rows: list = []
        url, query = path, params
        for _ in range(self.PAGES):
            response = await self.request(
                client, url, query, host=host, deadline=deadline
            )
            try:
                data = response.json()
            except ValueError:
                return None
            batch = data.get(key) if key and isinstance(data, dict) else data
            if not isinstance(batch, list):
                return None
            rows.extend(r for r in batch if isinstance(r, dict))
            following = response.links.get("next", {}).get("url")
            if not following or not batch:
                return rows
            following = str(response.url.join(following))
            if not self.meraki_url(following, host):
                return rows
            url, query = following, None
        return rows

    async def optional(self, coroutine):
        """An extra read whose failure only marks the poll partial."""
        try:
            return await coroutine
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 401:
                raise
            return None
        except (httpx.TransportError, TimeoutError, MerakiProblem):
            return None

    @staticmethod
    def pick(orgs, wanted):
        wanted = str(wanted or "").split(";")[0].strip()
        usable = [o for o in orgs if isinstance(o, dict) and text(o.get("id"))]
        if wanted.lower() in ("", "-", "default"):
            if len(usable) == 1:
                return usable[0]
            raise MerakiProblem(
                f"This API key sees {len(usable)} organizations. Enter the organization ID or name."
            )
        for org in usable:
            if (
                wanted == str(org.get("id"))
                or wanted.lower() == str(org.get("name", "")).strip().lower()
            ):
                return org
        raise MerakiProblem(
            "Meraki organization not found for this API key. Check the ID or name."
        )

    async def organization(self, client, host, username, deadline):
        orgs = await self.get(client, "/organizations", host=host, deadline=deadline)
        if not isinstance(orgs, list):
            raise MerakiProblem("The organization list was not in the documented form.")
        org = self.pick(orgs, username)
        api = org.get("api") if isinstance(org.get("api"), dict) else {}
        if api.get("enabled") is False:
            raise MerakiProblem(
                "The Dashboard API is turned off for this organization. Turn it on under Organization, Settings."
            )
        return org

    async def collect(self, address, username, password):
        import meraki_networks  # It builds on this class; resolve at call time.

        if meraki_networks.split(address):
            return await meraki_networks.Networks(self.transport).collect(
                address, username, password
            )
        try:
            return await self.read(address, username, password)
        except httpx.HTTPStatusError as exc:
            raise MerakiProblem(explain(exc.response.status_code)) from exc
        except httpx.ConnectError as exc:
            raise MerakiProblem(
                "The Meraki Dashboard API could not be reached. Allow outbound HTTPS from Stratum Core to the API host."
            ) from exc

    async def identify(self, address, username, password):
        """Test connection: the key, the organization and what it holds."""
        host, _ = split_address(address)
        loop = asyncio.get_running_loop()
        deadline = loop.time() + 15
        try:
            async with self.client(host, password) as client:
                org = await self.organization(client, host, username, deadline)
                devices = await self.optional(
                    self.pages(
                        client,
                        f"/organizations/{org['id']}/devices",
                        {"productTypes[]": ["switch", "appliance"], "perPage": 1000},
                        host=host,
                        deadline=deadline,
                    )
                )
        except httpx.HTTPStatusError as exc:
            raise MerakiProblem(explain(exc.response.status_code)) from exc
        counts = {"switch": 0, "appliance": 0}
        for d in devices or []:
            if d.get("productType") in counts:
                counts[d["productType"]] += 1
        return {
            "model": "Meraki Dashboard",
            "hostname": text(org.get("name")),
            "serial": text(str(org.get("id")), 40),
            "release": None,
            "meraki": {
                "organization": text(org.get("name")),
                "organization_id": text(str(org.get("id")), 40),
                "switches": counts["switch"] if devices is not None else None,
                "appliances": counts["appliance"] if devices is not None else None,
            },
        }

    async def read(self, address, username, password):
        host, _ = split_address(address)
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.DEADLINE
        missing: list[str] = []
        kinds = {"productTypes[]": ["switch", "appliance"], "perPage": 1000}

        def args():
            return {"host": host, "deadline": deadline}

        async with self.client(host, password) as client:
            org = await self.organization(client, host, username, deadline)
            root = f"/organizations/{org['id']}"
            self.bucket = (host, str(org["id"]))
            networks = await self.optional(
                self.pages(client, root + "/networks", {"perPage": 1000}, **args())
            )
            if networks is None:
                missing.append("network names")
            inventory = await self.pages(client, root + "/devices", kinds, **args())
            if inventory is None:
                raise MerakiProblem(
                    "The organization's device list was not in the documented form."
                )
            availability = await self.optional(
                self.pages(client, root + "/devices/availabilities", kinds, **args())
            )
            statuses = await self.optional(
                self.pages(client, root + "/devices/statuses", kinds, **args())
            )
            if availability is None and statuses is None:
                missing.append("device status")
            has = {d.get("productType") for d in inventory}
            uplinks = ports = config = None
            if "appliance" in has:
                uplinks = await self.optional(
                    self.pages(
                        client,
                        root + "/appliance/uplink/statuses",
                        {"perPage": 1000},
                        **args(),
                    )
                )
                if uplinks is None:
                    missing.append("MX uplinks")
                elif loop.time() < deadline - 4:
                    self.attach_quality(
                        uplinks,
                        await self.optional(
                            self.pages(
                                client,
                                root + "/devices/uplinksLossAndLatency",
                                {"timespan": 300},
                                **args(),
                            )
                        ),
                    )
            if "switch" in has:
                ports = await self.optional(
                    self.pages(
                        client,
                        root + "/switch/ports/statuses/bySwitch",
                        {"perPage": 20},
                        key="items",
                        **args(),
                    )
                )
                if ports is None:
                    missing.append("switch ports")
                if loop.time() < deadline - 4:
                    config = await self.optional(
                        self.pages(
                            client,
                            root + "/switch/ports/bySwitch",
                            {"perPage": 50},
                            **args(),
                        )
                    )
            found: dict = {}
            alerts = None
            if loop.time() < deadline - 4:
                alerts = await self.optional(
                    self.pages(
                        client,
                        root + "/assurance/alerts",
                        {"active": "true", "perPage": 300},
                        **args(),
                    )
                )
            if alerts is None:
                missing.append("dashboard alerts")
            clients: dict | None = found
            switch_networks = sorted(
                {
                    d.get("networkId")
                    for d in inventory
                    if d.get("productType") == "switch"
                    and isinstance(d.get("networkId"), str)
                }
            )
            for network in switch_networks[:MAX_NETWORKS_WITH_CLIENTS]:
                if loop.time() > deadline - 3 or not re.fullmatch(
                    r"[\w-]{1,40}", network
                ):
                    clients = None
                    break
                rows = await self.optional(
                    self.pages(
                        client,
                        f"/networks/{network}/clients",
                        {
                            "timespan": CLIENT_WINDOW,
                            "perPage": 1000,
                            "recentDeviceConnections[]": "Wired",
                        },
                        **args(),
                    )
                )
                if rows is None:
                    clients = None
                    break
                found[network] = rows
            if len(switch_networks) > MAX_NETWORKS_WITH_CLIENTS:
                clients = None
            if clients is None and switch_networks:
                missing.append("some wired clients")
        result = self.sample(
            org, networks, inventory, availability, statuses, uplinks, ports, config,
            clients, missing,
        )  # fmt: skip
        self.attach_alerts(result, alerts)
        return result

    @classmethod
    def attach_alerts(cls, result, alerts):
        """Open dashboard alerts on the devices they name; the rest on the organization."""
        meraki = result["meraki"]
        serials = {d["serial"]: d for d in meraki["devices"]}
        for d in meraki["devices"]:
            d["alerts"] = [] if alerts is not None else None
        meraki["alerts"] = [] if alerts is not None else None
        for a in (alerts or [])[:300]:
            title = text(a.get("title"), 120) or text(a.get("type"), 80)
            if not title or a.get("dismissedAt") or a.get("resolvedAt"):
                continue
            entry = {
                "id": text(str(a.get("id")), 40),
                "title": title,
                "type": text(a.get("type"), 60),
                "category": text(a.get("categoryType"), 40),
                "severity": {"critical": "critical", "warning": "warning"}.get(
                    str(a.get("severity")).lower(), "info"
                ),
                "started": text(a.get("startedAt"), 40),
                "network": text((a.get("network") or {}).get("name")),
            }
            scope = a.get("scope") if isinstance(a.get("scope"), dict) else {}
            named = [
                serials[s["serial"]]
                for s in scope.get("devices") or []
                if isinstance(s, dict) and s.get("serial") in serials
            ]
            for d in named:
                if len(d["alerts"]) < 20:
                    d["alerts"].append(entry)
            if (
                not named
                and a.get("deviceType") in (None, "MS", "MX")
                and len(meraki["alerts"]) < 50
            ):
                meraki["alerts"].append(entry)

    # -------------------------------------------------------------- shaping

    @staticmethod
    def ports(entry, settings):
        """Switch ports from statuses/bySwitch, named "Port 1" like other switches."""
        if not isinstance(entry, dict) or not isinstance(entry.get("ports"), list):
            return None
        named = {}
        for p in (settings or {}).get("ports") or []:
            if isinstance(p, dict) and text(p.get("portId"), 40):
                named[p["portId"]] = p
        out = []
        for p in entry["ports"][:128]:
            if not isinstance(p, dict) or not text(p.get("portId"), 40):
                continue
            label, mbps = port_speed(p.get("speed"))
            state = PORT_STATES.get(str(p.get("status")), "unknown")
            if p.get("enabled") is False:
                state = "disabled"
            conf = named.get(p["portId"]) or {}
            vlan = number(conf.get("vlan"), 1, 4094)
            poe: dict = p["poe"] if isinstance(p.get("poe"), dict) else {}
            secure: dict = (
                p["securePort"] if isinstance(p.get("securePort"), dict) else {}
            )
            notes = [
                text(w, 120)
                for w in [*(p.get("errors") or []), *(p.get("warnings") or [])]
                if text(w, 120)
            ][:4]
            out.append(
                {
                    "port": f"Port {p['portId']}",
                    "state": state,
                    "speed": label if state == "connected" else None,
                    "speed_mbps": mbps if state == "connected" else None,
                    "duplex": text(p.get("duplex"), 8),
                    "vlan": vlan,
                    "description": text(conf.get("name"), 64),
                    "mode": text(conf.get("type"), 12),
                    "rx_bps": None,
                    "tx_bps": None,
                    "uplink": p.get("isUplink") is True,
                    "poe": {"enabled": True, "state": "up"}
                    if poe.get("isAllocated") is True
                    else None,
                    "secure": text(secure.get("authenticationStatus"), 60)
                    if secure.get("active") is True
                    else None,
                    "alerts": notes or None,
                }
            )
        return out

    @staticmethod
    def attach_quality(uplinks, readings):
        """Put each uplink's average loss and latency over the last minutes on it."""
        found: dict = {}
        for r in readings or []:
            if not isinstance(r, dict):
                continue
            series = [p for p in r.get("timeSeries") or [] if isinstance(p, dict)]
            values = [
                [p[k] for p in series if type(p.get(k)) in (int, float) and p[k] >= 0]
                for k in ("latencyMs", "lossPercent")
            ]
            means = [sum(v) / len(v) if v else None for v in values]
            key = (r.get("serial"), r.get("uplink"))
            # Several test addresses: the best one speaks for the link.
            rank = (means[1] or 0, means[0] or 0)
            if means != [None, None] and (key not in found or rank < found[key][0]):
                found[key] = (rank, means)
        for entry in uplinks:
            for u in entry.get("uplinks") or [] if isinstance(entry, dict) else ():
                if isinstance(u, dict):
                    _, (latency, loss) = found.get(
                        (entry.get("serial"), u.get("interface")), (0, (None, None))
                    )
                    u["_latency"], u["_loss"] = latency, loss

    @staticmethod
    def uplinks(entry):
        rows = []
        for u in (entry or {}).get("uplinks") or []:
            if not isinstance(u, dict) or not text(u.get("interface"), 16):
                continue
            rows.append(
                {
                    "name": str(text(u.get("interface"), 16))
                    .upper()
                    .replace("WAN", "WAN "),
                    "status": UPLINK_STATES.get(str(u.get("status")), "unknown"),
                    "ip": address_of(u.get("ip")),
                    "public_ip": address_of(u.get("publicIp")),
                    "gateway": address_of(u.get("gateway")),
                    "assigned_by": text(u.get("ipAssignedBy"), 16),
                    "main": u.get("status") == "active",
                    "latency_ms": _rounded(u.get("_latency"), 60000),
                    "loss_pct": _rounded(u.get("_loss"), 100),
                    "source": "cloud",
                }
            )
        return rows[:6] or None

    def sample(
        self, org, networks, inventory, availability, statuses, uplinks, ports,
        config, clients, missing,
    ):  # fmt: skip
        names = {
            n["id"]: text(n.get("name")) for n in networks or [] if text(n.get("id"))
        }
        state = {
            d.get("serial"): STATES.get(d.get("status"), "dormant")
            for d in availability or []
        }
        status_rows = {d.get("serial"): d for d in statuses or []}
        if availability is None:
            state = {
                s: STATES.get(d.get("status"), "dormant")
                for s, d in status_rows.items()
            }
        by_uplink = {u.get("serial"): u for u in uplinks or []}
        by_ports = {p.get("serial"): p for p in ports or []}
        by_config = {p.get("serial"): p for p in config or []}
        wired: dict | None = {} if clients is not None else None
        counts: dict = {}
        seen_clients: set = set()
        for rows in (clients or {}).values():
            for c in rows:
                serial = c.get("recentDeviceSerial")
                mac = wireless.mac(c.get("mac"))
                if not mac or not isinstance(serial, str) or mac in seen_clients:
                    continue
                if c.get("recentDeviceConnection") not in (None, "Wired"):
                    continue
                seen_clients.add(mac)
                counts[serial] = counts.get(serial, 0) + 1
                port = text(c.get("switchport"), 40)
                if wired is not None and len(wired.get(serial, ())) < 2000:
                    wired.setdefault(serial, []).append(
                        {
                            "mac": mac,
                            "name": text(c.get("description"), 64)
                            or text(c.get("user"), 64),
                            "ip": address_of(c.get("ip")),
                            "port": f"Port {port}" if port else None,
                            "vlan": wireless.number(c.get("vlan"), 1, 4094)
                            if not isinstance(c.get("vlan"), str)
                            else wireless.number(
                                int(c["vlan"]) if c["vlan"].isdigit() else None, 1, 4094
                            ),
                            "manufacturer": text(c.get("manufacturer"), 40),
                            "os": text(c.get("os"), 40),
                        }
                    )
        devices = []
        for d in inventory[:MAX_DEVICES]:
            kind = d.get("productType")
            serial = text(d.get("serial"), 20)
            if kind not in ("switch", "appliance") or not serial:
                continue
            extra = status_rows.get(serial) or {}
            uplink = by_uplink.get(serial) or {}
            ha = uplink.get("highAvailability") or {}
            lan = address_of(d.get("lanIp")) or address_of(extra.get("lanIp"))
            device_ports = self.ports(by_ports.get(serial), by_config.get(serial))
            links = self.uplinks(uplink) if kind == "appliance" else None
            devices.append(
                {
                    "serial": serial,
                    "role": "switch" if kind == "switch" else "appliance",
                    "name": text(d.get("name")) or text(d.get("model")) or serial,
                    "model": text(d.get("model"), 40),
                    "mac": wireless.mac(d.get("mac")),
                    "network_id": text(d.get("networkId"), 40),
                    "network": names.get(d.get("networkId")),
                    "state": state.get(serial, "unknown"),
                    "firmware": text(d.get("firmware"), 60),
                    "release": release(d.get("firmware")),
                    "lan_ip": lan,
                    "public_ip": address_of(extra.get("publicIp")),
                    "address": lan
                    or next(
                        (
                            u["ip"]
                            for u in links or []
                            if u["status"] == "up" and u["ip"]
                        ),
                        None,
                    ),
                    "tags": [t for t in (d.get("tags") or []) if text(t, 40)][:10],
                    "ports": device_ports,
                    "uplinks": links,
                    "warm_spare": text(ha.get("role"), 12)
                    if ha.get("enabled") is True
                    else None,
                    "clients": counts.get(serial, 0)
                    if clients is not None and (kind == "switch" or serial in counts)
                    else None,
                }
            )
        if len(inventory) > MAX_DEVICES:
            missing.append(f"devices past the first {MAX_DEVICES}")
        switches = [d for d in devices if d["role"] == "switch"]
        appliances = [d for d in devices if d["role"] == "appliance"]
        result = {
            "hostname": text(org.get("name")),
            "model": "Meraki Dashboard",
            "release": None,
            "serial": text(str(org.get("id")), 40),
            "ports": None,
            "uptime_seconds": None,
            "_wired": wired,
            "meraki": {
                "organization": text(org.get("name")),
                "organization_id": text(str(org.get("id")), 40),
                "networks": len(names) if networks is not None else None,
                "devices": devices,
                "switches": len(switches),
                "appliances": len(appliances),
                "online": sum(d["state"] == "online" for d in devices),
                "alerting": sum(d["state"] == "alerting" for d in devices),
                "offline": sum(d["state"] == "offline" for d in devices),
                "wired_clients": len(seen_clients) if clients is not None else None,
            },
            "status": "partial" if missing else "online",
        }
        if missing:
            result["reason"] = "Unavailable: " + ", ".join(missing)
        return result


async def test_connection(address, username, password, transport=None):
    """The result shape connection_checks expects: status, reason or identity."""
    try:
        identity = await asyncio.wait_for(
            Dashboard(transport).identify(address, username, password), 20
        )
    except MerakiProblem as exc:
        return {"status": "error", "reason": exc.reason}
    except (TimeoutError, httpx.TimeoutException):
        return {"status": "error", "reason": "Timeout"}
    except httpx.HTTPError:
        return {
            "status": "error",
            "reason": "The Meraki Dashboard API could not be reached. Allow outbound HTTPS from Stratum Core to the API host.",
        }
    return dict(identity, status="online")


# ------------------------------------------------------------------ children


def member_sample(member):
    """A switch-shaped sample for one MS switch or MX appliance."""
    state = member["state"]
    status, reason = {
        "online": ("online", None),
        "alerting": ("partial", "Alerting in the Meraki dashboard"),
        "offline": ("error", "Offline in the Meraki dashboard"),
        "dormant": ("error", "Dormant in the Meraki dashboard"),
    }.get(state, ("partial", "State unknown in the Meraki dashboard"))
    ports = member.get("ports")
    if member["role"] == "switch" and status == "online" and ports is None:
        status, reason = "partial", "Unavailable: port details"
    result = {
        "status": status,
        "model": member.get("model"),
        "hostname": member.get("name"),
        "serial": member.get("serial"),
        "release": member.get("release"),
        "uptime_seconds": uptime_seconds(None),
        "ports": [
            {
                k: p.get(k)
                for k in (
                    "port",
                    "state",
                    "speed",
                    "vlan",
                    "description",
                    "rx_bps",
                    "tx_bps",
                    "poe",
                    "duplex",
                    "mode",
                    "uplink",
                    "secure",
                    "alerts",
                )
            }
            for p in ports
        ]
        if ports is not None and status != "error"
        else None,
        "neighbors": member.get("neighbors") if status != "error" else None,
        "meraki_member": {
            k: member.get(k)
            for k in (
                "role",
                "network",
                "network_id",
                "mac",
                "lan_ip",
                "public_ip",
                "firmware",
                "uplinks",
                "warm_spare",
                "clients",
                "tags",
                "alerts",
                "security_read",
            )
        },
    }
    if member.get("vpn") is not None and status != "error":
        up = sum(t["status"] == "up" for t in member["vpn"])
        result["health"] = {"tunnels": up, "tunnels_down": len(member["vpn"]) - up}
    if reason:
        result["reason"] = reason
    return result


def _alert_issues(c, uid, alerts, stamp):
    """Open dashboard alerts as issues on one device; close the ones Meraki resolved."""
    if alerts is None:
        return  # Not read this poll: leave open issues as they are.
    try:
        import issues
        from db import run

        with c.begin_nested():
            wanted = {}
            for a in alerts:
                subject = issues.clean(a["title"])
                wanted[subject] = a
            for subject, a in wanted.items():
                issues.open_issue(
                    c,
                    uid,
                    "meraki_alert",
                    subject,
                    stamp,
                    "poll",
                    detail=" · ".join(
                        filter(None, (a.get("category"), a.get("network")))
                    ),
                    severity="critical" if a["severity"] == "critical" else "warning",
                )
            for (subject,) in run(
                c,
                """SELECT subject FROM issues WHERE device=:d AND kind='meraki_alert'
                AND closed IS NULL""",
                d=uid,
            ).all():
                if subject not in wanted:
                    issues.close_issue(c, uid, "meraki_alert", subject, stamp)
    except Exception:
        logging.getLogger(__name__).warning(
            "Meraki alert issues skipped", exc_info=True
        )


def device_name(c, tenant, wanted, serial, current=None):
    from db import run

    base = re.sub(r"[^\w.-]+", "-", wanted or "meraki").strip("-")[:50] or "meraki"
    for name in (base, f"{base}-{serial[-4:]}", f"{base}-{serial}"):
        name = name[:64]
        owner = run(
            c, "SELECT id FROM devices WHERE tenant=:t AND name=:n", t=tenant, n=name
        ).scalar()
        if owner is None or owner == current:
            return name
    return None


def _address(c, org, member, current=None):
    """What to store as the address of a matched network's switch or appliance.

    Stratum never connects to it. Customers use the same private addresses, so one
    that is taken, and a device that reports none, is told apart by its serial.
    """
    from db import run

    own = member.get("address")
    for address in (own, f"{own or 'none'}/{member['serial']}"):
        if not address:
            continue
        owner = run(
            c,
            "SELECT id FROM devices WHERE collector=:p AND address=:a",
            p=org["collector"],
            a=address,
        ).scalar()
        if owner is None or owner == current:
            return address
    return None


def _watch(c, uid, latest, payload, stamp):
    """Port flaps and outages of a Meraki switch, from two dashboard polls."""
    try:
        import issues

        with c.begin_nested():
            issues.observe(c, uid, json.loads(latest or "{}"), payload, stamp)
    except Exception:  # noqa: BLE001 - never lose the organization poll
        logging.getLogger(__name__).warning("Meraki issue tracking skipped")


def log_source(c, org, member, vlans, site):
    """The LAN address an MX sends its syslog from.

    Meraki's syslog guide: towards a server on the LAN, the interface of the VLAN that
    server is in. An MX often reports no LAN address of its own, so without a Stratum
    Relay at the site it is the gateway of its first VLAN.
    """
    from db import run

    known = []
    for v in vlans or []:
        with contextlib.suppress(ValueError):
            if v.get("source") == "mx" and address_of(v.get("gateway")):
                known.append((ipaddress.ip_network(v["subnet"], strict=False), v["gateway"]))  # fmt: skip
    for (address,) in run(
        c,
        """SELECT lan_address FROM site_connectors WHERE tenant=:t AND site=:s
        AND revoked IS NULL AND certificate IS NOT NULL ORDER BY priority,id""",
        t=org["tenant"],
        s=site,
    ):
        if address_of(address):
            for network, gateway in known:
                if ipaddress.ip_address(address) in network:
                    return gateway
    return member.get("lan_ip") or (known[0][1] if known else None)


def link_firewall(c, org, member, uid, site, name, vlans, events, stamp):
    """Security, Firewall logs: one entry per MX of a matched network, with the
    security events of the dashboard. A site needs no Stratum Relay for it. Its syslog
    is accepted too once its LAN address is inside the site's management networks."""
    import firewall_logs
    from db import now, run
    from drivers import permitted

    if member.get("warm_spare") == "spare":
        return None  # Events belong to the network, so they are kept once.
    nets = run(
        c,
        """SELECT s.networks,o.networks AS parent FROM sites s JOIN organizations o
        ON o.id=s.tenant WHERE s.tenant=:t AND s.name=:s""",
        t=org["tenant"],
        s=site,
    ).first()
    address = log_source(c, org, member, vlans, site)
    local = bool(
        address
        and nets
        and nets.networks
        and permitted(address, nets.networks)
        and permitted(address, nets.parent or nets.networks)
    )
    rows = run(
        c,
        """SELECT id,device,address FROM firewalls WHERE tenant=:t
        AND (device=:d OR (site=:s AND address=:a AND device IS NULL))""",
        t=org["tenant"],
        d=uid,
        s=site,
        a=address or "",
    ).all()
    row = next((r for r in rows if r.device == uid), rows[0] if rows else None)
    taken = (
        address
        and run(
            c,
            """SELECT 1 FROM firewalls WHERE tenant=:t AND site=:s AND address=:a
        AND id<>:i""",
            t=org["tenant"],
            s=site,
            a=address,
            i=row.id if row else "",
        ).first()
    )
    values = {
        "s": site,
        "n": name[:64],
        # Another entry with this address keeps it, and receives the logs.
        "a": member["serial"] if taken or not address else address,
        "cloud": int(not local or bool(taken)),
        "d": uid,
    }
    if row:
        fid = row.id
        run(
            c,
            """UPDATE firewalls SET site=:s,name=:n,address=:a,vendor='meraki',cloud=:cloud,
            device=:d WHERE id=:i""",
            i=fid,
            **values,
        )
    else:
        fid = secrets.token_hex(12)
        run(
            c,
            """INSERT INTO firewalls(id,tenant,site,name,address,vendor,created,actor,cloud,device)
            VALUES(:i,:t,:s,:n,:a,'meraki',:now,'meraki',:cloud,:d)""",
            i=fid,
            t=org["tenant"],
            now=now(),
            **values,
        )
    if events is not None:
        firewall_logs.dashboard(c, org["tenant"], site, fid, events, stamp)
    return fid


def _register_firewall(c, org, member, uid, site, name):
    """An MX with a LAN address inside the site's networks is registered for its
    syslog (flows, URLs, IDS, VPN and DHCP) on Security, Firewall logs."""
    from db import now, run
    from drivers import permitted

    address = member.get("lan_ip")
    if not address:
        return
    try:
        with c.begin_nested():
            row = run(
                c,
                """SELECT s.networks,o.networks AS parent FROM sites s JOIN organizations o
                ON o.id=s.tenant WHERE s.tenant=:t AND s.name=:s""",
                t=org["tenant"],
                s=site,
            ).first()
            if not row or not row.networks:
                return
            if not (
                permitted(address, row.networks)
                and permitted(address, row.parent or row.networks)
            ):
                return
            if run(
                c,
                "SELECT 1 FROM firewalls WHERE tenant=:t AND site=:s AND address=:a",
                t=org["tenant"],
                s=site,
                a=address,
            ).first():
                return
            run(
                c,
                """INSERT INTO firewalls(id,tenant,site,name,address,vendor,created,actor)
                VALUES(:i,:t,:s,:n,:a,'meraki',:now,'meraki')""",
                i=secrets.token_hex(12),
                t=org["tenant"],
                s=site,
                n=name[:64],
                a=address,
                now=now(),
            )
    except Exception:  # noqa: BLE001 - before migration 055, or a race with an operator
        logging.getLogger(__name__).info("Meraki MX firewall registration skipped")


def _firewall(c, org, member, uid, site, name, vlans, events, stamp):
    """VPN tunnels, the firewall log entry and security events of a matched MX."""
    import vpn_tunnels

    try:
        with c.begin_nested():
            if member.get("vpn") is not None:
                place = {"id": uid, "tenant": org["tenant"], "site": site}
                vpn_tunnels.sync(c, place, member["vpn"], stamp)
        with c.begin_nested():
            link_firewall(c, org, member, uid, site, name, vlans, events, stamp)
    except Exception:  # noqa: BLE001 - never lose the network's poll
        logging.getLogger(__name__).warning("Meraki firewall details skipped")


def sync(c, org_id, result, stamp, wired=None, due=None, security=None):
    """Bring the organization's children in line with its latest poll. Return notes."""
    from db import run, vault

    org = (
        run(
            c,
            "SELECT id,tenant,site,collector,address FROM devices WHERE id=:i",
            i=org_id,
        )
        .mappings()
        .first()
    )
    if not org:
        return []
    meraki = result.get("meraki") if result.get("status") != "error" else None
    if not isinstance(meraki, dict):
        return []  # Children keep their last state and go stale.
    existing = {
        r.member: r
        for r in run(
            c,
            "SELECT id,member,name,address,site,platform,latest,offline_at FROM devices WHERE parent=:p",
            p=org_id,
        )
    }
    sites = {
        r[0] for r in run(c, "SELECT name FROM sites WHERE tenant=:t", t=org["tenant"])
    }
    notes: list[str] = []
    seen = set()
    # One network matched to one site: its devices stay there, whatever its name.
    matched = str(org["address"]).count("/") == 2
    for m in meraki.get("devices") or []:
        serial = m.get("serial")
        if not isinstance(serial, str) or m.get("role") not in ("switch", "appliance"):
            continue
        seen.add(serial)
        row = existing.get(serial)
        if row is not None and row.offline_at is not None:
            continue  # Marked offline (offline.py), whatever the dashboard says.
        platform = MS if m["role"] == "switch" else MX
        site = (
            m.get("network")
            if m.get("network") in sites and not matched
            else org["site"]
        )
        payload = member_sample(m)
        payload["stamp"] = stamp
        listed = wired is not None and (platform == MS or matched or serial in wired)
        if listed:
            # Clients and VLANs list only devices that say they reported a table.
            payload["learned_count"] = len(wired.get(serial, []))
        address = m.get("address")
        if matched:
            address = _address(c, org, m, row.id if row else None)

        def taken(value, current=None):
            owner = run(
                c,
                "SELECT id FROM devices WHERE collector=:p AND address=:a",
                p=org["collector"],
                a=value,
            ).scalar()
            return owner is not None and owner != current

        if row is None:
            if not address:
                notes.append(f"{m.get('name') or serial} reports no IPv4 address")
                continue
            if taken(address):
                notes.append(f"{m.get('name') or serial} address already registered")
                continue
            name = device_name(c, org["tenant"], m.get("name"), serial)
            if not name:
                notes.append(f"{m.get('name') or serial} name already in use")
                continue
            uid = secrets.token_hex(12)
            run(
                c,
                """INSERT INTO devices(id,name,address,site,secret,tenant,platform,collector,
                due,parent,member,latest) VALUES(:i,:n,:a,:s,'-',:t,:pl,:p,:due,:parent,:m,:l)""",
                i=uid,
                n=name,
                a=address,
                s=site,
                t=org["tenant"],
                pl=platform,
                p=org["collector"],
                due=NEVER,
                parent=org_id,
                m=serial,
                l=json.dumps(payload),
            )
            if platform == MX and not matched:
                _register_firewall(c, org, m, uid, site, name)
        else:
            uid, name = row.id, row.name
            _watch(c, uid, row.latest, payload, stamp)
            moved = address and address != row.address and not taken(address, uid)
            run(
                c,
                "UPDATE devices SET latest=:l,site=:s,address=:a WHERE id=:i AND offline_at IS NULL",
                l=json.dumps(payload),
                s=site,
                a=address if moved else row.address,
                i=uid,
            )
        if platform == MX and matched:
            events = (security or {}).get(serial)
            _firewall(c, org, m, uid, site, name, meraki.get("vlans"), events, stamp)
        run(c, "DELETE FROM wired_reports WHERE device=:d", d=uid)
        if listed:
            entries = [
                {
                    "port": w.get("port"),
                    "mac": w["mac"],
                    "vlan": w.get("vlan"),
                    "ip": w.get("ip"),
                    "name": w.get("name"),
                }
                for w in wired.get(serial, [])
            ]
            run(
                c,
                "INSERT INTO wired_reports(device,stamp,expires,encrypted) VALUES(:d,:t,:e,:x)",
                d=uid,
                t=stamp,
                e=(due or stamp) + 60,
                x=vault().encrypt(json.dumps(entries).encode()).decode(),
            )
        _alert_issues(c, uid, m.get("alerts"), stamp)
        import poll  # poll imports this module; resolve at call time.

        poll.store_sample(c, uid, stamp, json.dumps(payload), payload.get("status"))
    _alert_issues(c, org_id, meraki.get("alerts"), stamp)
    gone = {
        "status": "error",
        "reason": "No longer in the Meraki "
        + ("network" if matched else "organization"),
        "stamp": stamp,
    }
    for serial, row in existing.items():
        if serial not in seen:
            run(
                c,
                "UPDATE devices SET latest=:l WHERE id=:i AND offline_at IS NULL",
                l=json.dumps(gone),
                i=row.id,
            )
    return notes


# ------------------------------------------------------------------ syslog

# "1 1379967288.409907239 MS220_8P events port 3 status changed from 100fdx to down"
# after the priority, sometimes behind a BSD header added by a relay.
LINE = re.compile(
    r"^(?:[A-Z][a-z]{2} +\d{1,2} \d{2}:\d{2}:\d{2} \S+ )?1 (?P<ts>\d{9,11}(?:\.\d+)?) "
    r"(?P<host>\S{1,64}) (?P<cat>events|flows|urls|firewall|vpn_firewall|cellular_firewall|"
    r"ip_flow_start|ip_flow_end|ids-alerts|security_event|airmarshal_events|"
    r"bridge_anyconnect_client_vpn_firewall|appliance_events|switch_events)(?: (?P<rest>.*))?$",
    re.DOTALL,
)
_KV = re.compile(r"(\w+)=(?:'([^']*)'|\"([^\"]*)\"|(\S+))")


def kv(body):
    return {m[1]: m[2] if m[2] is not None else m[3] if m[3] is not None else m[4]
            for m in _KV.finditer(body)}  # fmt: skip


def parse_line(text):
    """A Meraki syslog line (priority removed) -> (host, tag, body) or None."""
    found = LINE.match(text)
    if not found:
        return None
    return found["host"], "meraki " + found["cat"], (found["rest"] or "").strip()


def classify(msg) -> bool:
    """Set kind, subject and state for a Meraki event line. True when it matched.

    Forms from Meraki's "Syslog Event Types and Log Samples": MS port status,
    STP, blocked DHCP servers, 802.1X, VRRP and power supplies; MX Auto VPN,
    uplink failover and cellular.
    """
    body = msg.text
    found = re.search(
        r"\bport (\S+) status changed from (\S+) to (\S+)", body, re.IGNORECASE
    )
    if found:
        msg.subject = f"Port {found[1]}"
        down = found[3].lower() == "down"
        msg.kind = "link_down" if down else "link_up"
        msg.state = "down" if down else "up"
        msg.severity = 3 if down else max(msg.severity, 5)
        return True
    found = re.search(
        r"\bPort (\S+) received an STP BPDU|\bport (\S+) STP role change|"
        r"\bport (\S+) .*\bSTP\b",
        body,
        re.IGNORECASE,
    )
    if found:
        msg.kind = "stp_change"
        msg.subject = f"Port {next(g for g in found.groups() if g)}"
        return True
    if re.search(r"Blocked DHCP server response", body):
        msg.kind = "client_security"
        port = re.search(r"\bport (\S+)", body)
        msg.subject = f"Port {port[1]}" if port else None
        msg.severity = min(msg.severity, 4)
        return True
    fields = kv(body)
    kind = fields.get("type", "")
    if kind.startswith("8021x"):
        port = fields.get("port")
        msg.subject = f"Port {port}" if port else None
        if re.search(r"fail|deauth|reject", kind):
            msg.kind = "auth_failure"
            msg.severity = min(msg.severity, 4)
        else:
            msg.kind = "info"
        return True
    if kind == "vpn_connectivity_change":
        up = fields.get("connectivity") == "true"
        msg.kind = "neighbor_up" if up else "neighbor_down"
        msg.protocol = "Auto VPN" if fields.get("vpn_type") != "non-meraki" else "VPN"
        peer = fields.get("peer_contact") or fields.get("peer_ident")
        msg.peer = (peer or "")[:64] or None
        msg.subject = f"{msg.protocol} {msg.peer}" if msg.peer else msg.protocol
        msg.severity = 5 if up else 3
        return True
    if re.search(r"\bfailover to (\S+)|\bCellular connection (?:up|down)", body):
        msg.kind = "redundancy"
        return True
    if re.search(r"\bVRRP\b", body):
        msg.kind = "redundancy"
        return True
    if re.search(r"Power supply", body, re.IGNORECASE):
        msg.kind = "hardware"
        part = re.search(r"slot (\d+)", body)
        msg.subject = f"power supply slot {part[1]}" if part else "power supply"
        if re.search(r"removed|fail|down", body, re.IGNORECASE):
            msg.severity = min(msg.severity, 3)
        return True
    return False


# ------------------------------------------------------------------ SNMP traps

# MERAKI-CLOUD-CONTROLLER-MIB notifications (enterprise 29671, merakiTraps 1.1.7).
# The Meraki cloud sends them, not the devices: Network-wide, Alerts, SNMP traps.
TRAP_ROOT = "1.3.6.1.4.1.29671.1.1.7."
TRAPS = {
    TRAP_ROOT + "1": ("meraki testTrap", "info", 6),
    TRAP_ROOT + "2": ("meraki deviceGoesDown", "hardware", 2),
    TRAP_ROOT + "3": ("meraki deviceComesOnline", "info", 5),
    TRAP_ROOT + "4": ("meraki foreignAPDetected", "info", 5),
    TRAP_ROOT + "5": ("meraki cellularNetworkUp", "info", 5),
    TRAP_ROOT + "6": ("meraki cellularNetworkDown", "redundancy", 4),
    TRAP_ROOT + "7": ("meraki newDhcpServerAlert", "client_security", 4),
    TRAP_ROOT + "8": ("meraki noDhcpLeases", "other_error", 3),
    TRAP_ROOT + "9": ("meraki uplinkStatusChanged", "redundancy", 4),
    TRAP_ROOT + "10": ("meraki unreachableDevicesDetected", "other_error", 3),
    TRAP_ROOT + "11": ("meraki upcomingFirewallInformationChanges", "info", 6),
    TRAP_ROOT + "12": ("meraki gatewayToRepeater", "info", 4),
    TRAP_ROOT + "13": ("meraki ipConflict", "duplicate_address", 4),
    TRAP_ROOT + "14": ("meraki newSplashSignup", "info", 6),
    TRAP_ROOT + "15": ("meraki portCableError", "hardware", 3),
    TRAP_ROOT + "16": ("meraki portConnected", "link_up", 5),
    TRAP_ROOT + "17": ("meraki portDisconnected", "link_down", 3),
    TRAP_ROOT + "18": ("meraki portSpeedChange", "info", 5),
    TRAP_ROOT + "19": ("meraki rogueDhcpServer", "client_security", 3),
    TRAP_ROOT + "20": ("meraki settingsChanged", "config_change", 5),
    TRAP_ROOT + "21": ("meraki unreachableRadiusServer", "auth_failure", 3),
    TRAP_ROOT + "22": ("meraki vpnConnectivityChange", "neighbor", 4),
    TRAP_ROOT + "23": ("meraki warmSpareFailoverDetected", "redundancy", 3),
    TRAP_ROOT + "24": ("meraki loginAttempt", "info", 5),
    TRAP_ROOT + "25": ("meraki malwareDetected", "client_security", 3),
    TRAP_ROOT + "26": ("meraki malwareBlocked", "client_security", 4),
    TRAP_ROOT + "27": ("meraki powerSupplyUp", "info", 5),
    TRAP_ROOT + "28": ("meraki powerSupplyDown", "hardware", 2),
    TRAP_ROOT + "29": ("meraki redundantPowerSupplyBackup", "hardware", 3),
    TRAP_ROOT + "30": ("meraki redundantPowerSupplyBackToPrimary", "info", 5),
    TRAP_ROOT + "31": ("meraki udldError", "err_disabled", 3),
    TRAP_ROOT + "32": ("meraki criticalTemperature", "hardware", 2),
    TRAP_ROOT + "33": ("meraki usageAlert", "info", 4),
}
# Varbinds (merakiObjects) worth naming. Prefixes end in "." where an index or .0 follows.
VARS = (
    ("1.3.6.1.4.1.29671.1.1.1.", "organizationName"),
    ("1.3.6.1.4.1.29671.1.1.2.1.2.", "networkName"),
    ("1.3.6.1.4.1.29671.1.1.2.1.3.", "networkAdmin"),
    ("1.3.6.1.4.1.29671.1.1.2.1.4.", "vpnPeer"),
    ("1.3.6.1.4.1.29671.1.1.4.1.1.", "devMac"),
    ("1.3.6.1.4.1.29671.1.1.4.1.2.", "devName"),
    ("1.3.6.1.4.1.29671.1.1.4.1.3.", "devStatus"),
    ("1.3.6.1.4.1.29671.1.1.4.1.12.", "devLanIp"),
    ("1.3.6.1.4.1.29671.1.1.5.1.3.", "devInterfaceName"),
    ("1.3.6.1.4.1.29671.1.1.5.1.10.", "devInterfaceDescription"),
    ("1.3.6.1.4.1.29671.1.1.5.1.11.", "devInterfacePortDescription"),
    ("1.3.6.1.4.1.29671.1.1.5.1.12.", "powerSupplyNum"),
    ("1.3.6.1.4.1.29671.1.1.5.1.14.", "portNumber"),
    ("1.3.6.1.4.1.29671.3.1.", "changeDescription"),
    ("1.3.6.1.4.1.29671.3.2.", "loginEmail"),
    ("1.3.6.1.4.1.29671.3.3.", "loginResult"),
    ("1.3.6.1.4.1.29671.3.5.", "tunnelDescription"),
)
# Values never copied into stored text: sign-in names and e-mail addresses.
PRIVATE = {"loginEmail", "networkAdmin"}


def trap_mac(value):
    """devMac arrives as six octets, which snmp_trap shows as 12 hex digits."""
    if isinstance(value, str) and re.fullmatch(r"[0-9a-fA-F]{12}", value):
        value = ":".join(value[i : i + 2] for i in range(0, 12, 2))
    return wireless.mac(value)


def is_trap(oid):
    return str(oid or "").startswith(TRAP_ROOT)


def trap_fields(trap):
    """Named Meraki varbinds of a decoded trap: {label: value}."""
    named = {}
    for item in (trap.get("vars") or [])[:40]:
        if not isinstance(item, (list, tuple)) or len(item) != 3:
            continue
        var = str(item[0])
        label = next((lbl for prefix, lbl in VARS if var.startswith(prefix)), None)
        if label and label not in named:
            named[label] = item[2]
    return named
