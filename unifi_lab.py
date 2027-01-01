"""A simulated UniFi OS console for tests and lab checks. Never used in production.

Responses follow Ubiquiti's published UniFi Network API OpenAPI documents for the
version being simulated (9.0.120 through 11.1.61, developer.ui.com/network):

- 9.0.x: sites without ``internalReference``; no firmware or ``supported`` in the
  device list; no PoE in port details; ``frequencyGHz`` is a string ("2.4").
- 9.1 to 10.0: PoE in port details; still string frequencies and no firmware in
  the device list. 10.0 adds networks, Wi-Fi broadcasts and WANs.
- 10.1 and later: firmware in the device list; numeric ``frequencyGHz``.
- 11.x: ``txPowerMode`` on radios and LAGs under ``features.switching``.

Lists use the documented envelope (offset, limit, count, totalCount, data) and
cap ``limit`` at 200. Errors use the documented body (statusCode, statusName,
code, message, timestamp, requestPath, requestId). The legacy stat/health and
stat/sta and stat/device reads answer with the API key only when ``legacy`` is on, and with
``api.err.LoginRequired`` otherwise, as a real console without that support does.
``standalone`` mimics the self-hosted UniFi Network Application 10.0.162 as
observed in a lab: Tomcat 404 under /proxy/network and 403 ``api.forbidden``
for every /integration request.

``serve()`` runs the same console over real TLS with a self-signed certificate
for certificate-pinning checks.
"""

import asyncio
import base64
import datetime
import ipaddress
import json
import ssl
import tempfile
import uuid
from pathlib import Path
from typing import ClassVar

import httpx

KEY = "lab-api-key"
SITE = "88f7af54-98f8-306a-a1c7-c9349722b1f6"
LAKE = "6a3d1e0b-7f0d-4c5e-9a1b-2b3c4d5e6f70"
GW, SW, AP, AP2, SW2 = (f"00000000-0000-4000-8000-00000000000{n}" for n in range(1, 6))


def nearby_rows(first, second, own=None):
    """What ``stat/rogueap`` lists: one row per access point and network it heard.

    The field names are those of the published clients of this read (unpoller's
    RogueAP, unifly's RogueAp). ``own`` adds a row for one of the site's own radios.
    """

    def row(ap, bssid, essid, radio, channel, signal, security, **more):
        return {
            "_id": f"{ap}-{bssid}",
            "ap_mac": ap,
            "bssid": bssid,
            "essid": essid,
            "radio": radio,
            "band": radio,
            "channel": channel,
            "signal": signal,
            "noise": -96,
            "rssi": signal + 96,
            "security": security,
            "age": 12,
            "last_seen": 1766600000,
            "is_rogue": False,
            "is_ubnt": False,
            "is_adhoc": False,
            "oui": "Lab",
        } | more

    rows = [
        row(first, "06:99:00:00:00:01", "Cafe Guest", "ng", 6, -71, "Open"),
        row(second, "06:99:00:00:00:02", "Harbor Dental", "na", 36, -58, "WPA2 (AES)"),
        row(first, "06:99:00:00:00:03", "", "ng", 1, -84, "WPA3 (SAE/CCMP)"),
        row(first, "06:99:00:00:00:04", "Lake Staff", "na", 149, -66, "WPA2-EAP")
        | {"is_rogue": True},
        # Some releases leave the radio out or send numbers as text.
        {
            "ap_mac": second,
            "bssid": "06:99:00:00:00:05",
            "essid": "Suite 210",
            "freq": "6135",
            "channel": 37,
            "signal": "-79",
        },
        {"ap_mac": second, "bssid": "not a mac", "essid": "Broken"},
    ]
    if second != first:
        # The same network, heard louder by the second access point.
        rows.append(
            row(second, "06:99:00:00:00:01", "Cafe Guest", "ng", 6, -49, "Open")
        )
    if own:
        rows.append(row(second, own, "Own", "na", 36, -50, "WPA2"))
    return rows


def version_tuple(text):
    return tuple(int(n) for n in text.split("."))


class Book:
    """The writable part of one site behind the controller's own API (``/api/s/{site}``).

    It mirrors what a UniFi Network Application 10.6.111 did in a lab: a PUT of a device
    replaces its whole ``port_overrides``, an unknown key is dropped without an error, an
    unknown network becomes the default one, a port is only turned off by an empty network
    with ``forward`` "disabled", and a network in use is not deleted. ``cut`` holds the
    switches that stop reporting after a write, ``ignore`` the keys it silently drops.
    """

    KEYS = frozenset(
        [
            "port_idx",
            "name",
            "native_networkconf_id",
            "tagged_vlan_mgmt",
            "forward",
            "portconf_id",
            "excluded_networkconf_ids",
            "voice_networkconf_id",
            "poe_mode",
            "autoneg",
            "speed",
            "full_duplex",
            "stormctrl_bcast_enabled",
            "stormctrl_bcast_rate",
            "stormctrl_type",
            "setting_preference",
            "op_mode",
            "mirror_port_idx",
            "aggregate_members",
        ]
    )
    TOOLS: ClassVar[dict] = {
        "usergroup": [
            {"_id": "users00default", "name": "Default", "attr_no_delete": True}
        ]
    }

    def __init__(self, devices, networks, wlans):
        self.devices, self.networks, self.wlans = devices, networks, wlans
        self.writes: list[tuple] = []
        self.commands: list[dict] = []
        self.cut: set = set()
        self.ignore: set = set()
        self.clock = 1766500000
        self.number = 0
        self.read_only = False
        self.clients: list[dict] = []
        # get/setting, as far as anything here looks at it (unifi_logs.py).
        self.syslog: dict = {"key": "rsyslogd", "enabled": False, "ip": "", "port": 514}

    @staticmethod
    def ok(data):
        return httpx.Response(200, json={"meta": {"rc": "ok"}, "data": data})

    @staticmethod
    def refuse(status, msg, **more):
        return httpx.Response(
            status, json={"meta": {"rc": "error", "msg": msg, **more}, "data": []}
        )

    def default(self):
        return next(
            n["_id"]
            for n in self.networks
            if not n.get("vlan_enabled") and n["purpose"] == "corporate"
        )

    def shown(self, row):
        """stat/device: the table of ports as the overrides make it."""
        held = {p["port_idx"]: p for p in row.get("port_overrides") or []}
        table = []
        for port in row.get("port_table") or []:
            entry = held.get(port["port_idx"], {})
            base = {
                "op_mode": "switch",
                "forward": "all",
                "enabled": True,
                "aggregated_by": False,
            }
            merged = {**base, **port, **entry}
            merged.setdefault("name", f"Port {port['port_idx']}")
            merged["enabled"] = merged["forward"] != "disabled"
            table.append(merged)
        if row["mac"] not in self.cut:
            self.clock += 15
            row["last_seen"] = self.clock
        return {
            **row,
            "port_table": table,
            "port_overrides": list(held.values()),
            "x_authkey": "never-leaves",
        }

    def settle(self, entry):
        entry = {k: v for k, v in entry.items() if k in self.KEYS - self.ignore}
        known = {n["_id"] for n in self.networks}
        if (
            entry.get("native_networkconf_id")
            and entry["native_networkconf_id"] not in known
        ):
            entry["native_networkconf_id"] = self.default()
        lans = {n["_id"] for n in self.networks if n["purpose"] != "wan"}
        if entry.get("tagged_vlan_mgmt") == "custom":
            left = lans - set(entry.get("excluded_networkconf_ids") or ())
            if not left - {entry.get("native_networkconf_id")}:
                entry.pop("excluded_networkconf_ids", None)
                entry.update(tagged_vlan_mgmt="block_all", forward="native")
        if (
            entry.get("forward") == "disabled"
            and entry.get("native_networkconf_id") != ""
        ):
            entry["forward"] = "all"
        if entry.get("tagged_vlan_mgmt") == "block_all":
            entry["voice_networkconf_id"] = ""
        return entry

    def write_device(self, row, body):
        table = {p["port_idx"]: p for p in row.get("port_table") or []}
        entries = body.get("port_overrides")
        for p in entries if isinstance(entries, list) else [{}]:
            if (
                p.get("port_idx") not in table
                or p.get("poe_mode", "auto") not in ("auto", "off", "pasv24")
                or p.get("speed", 1000) not in (10, 100, 1000, 2500, 10000)
            ):
                return self.refuse(400, "api.err.InvalidPayload")
        row["port_overrides"] = [self.settle(p) for p in entries]
        return self.ok([self.shown(row)])

    def write_network(self, uid, body, method):
        row = next((n for n in self.networks if n["_id"] == uid), None)
        if method == "DELETE":
            used = any(w.get("networkconf_id") == uid for w in self.wlans) or any(
                p.get("native_networkconf_id") == uid
                for d in self.devices
                for p in d.get("port_overrides") or []
            )
            if used:
                return self.refuse(
                    400,
                    "api.err.ResourceReferredBy",
                    reference_resources=[{"x_passphrase": "never-leaves"}],
                )
            self.networks.remove(row)
            return self.ok([])
        if body.get("vlan") and any(
            n is not row and str(n.get("vlan")) == str(body["vlan"])
            for n in self.networks
        ):
            return self.refuse(400, "api.err.VlanUsed")
        if row is None:
            self.number += 1
            row = {"_id": f"new{self.number:021d}"}
            self.networks.append(row)
        row.update(body)
        return self.ok([row])

    def write_wlan(self, uid, body, method):
        row = next((w for w in self.wlans if w["_id"] == uid), None)
        if method == "DELETE":
            self.wlans.remove(row)
            return self.ok([])
        if row is None:
            if not body.get("ap_group_ids"):
                return self.refuse(400, "api.err.ApGroupMissing")
            if body.get("security") != "open" and not body.get("x_passphrase"):
                return self.refuse(400, "api.err.InvalidPayload")
            self.number += 1
            row = {"_id": f"new{self.number:021d}"}
            self.wlans.append(row)
        row.update({k: v for k, v in body.items() if k not in self.ignore})
        return self.ok([row])

    def handle(self, method, parts, body):
        """parts: what follows /api/s/{site}/, such as ["rest", "device", id]."""
        kind, name, uid = (*parts, "", "", "")[:3]
        if method == "GET":
            if (kind, name) == ("get", "setting"):
                return self.ok([{"key": "mgmt", "x_ssh_password": "lab"}, self.syslog])
            if (kind, name) == ("stat", "device"):
                if not uid:
                    return self.ok([self.shown(d) for d in self.devices])
                found = [self.shown(d) for d in self.devices if d["mac"] == uid]
                return (
                    self.ok(found)
                    if found
                    else self.refuse(400, "api.err.UnknownDevice")
                )
            if (kind, name) == ("stat", "user"):
                rows = [c for c in self.clients if c["mac"] == uid]
                return (
                    self.ok(rows) if rows else self.refuse(400, "api.err.UnknownUser")
                )
            rows = {
                "networkconf": self.networks,
                "wlanconf": self.wlans,
                **self.TOOLS,
            }.get(name)
            return self.ok(rows) if kind == "rest" and rows is not None else None
        if self.read_only:
            return self.refuse(403, "api.err.NoPermission")
        self.writes.append((method, "/".join(parts), body))
        if (kind, name) == ("cmd", "devmgr"):
            self.commands.append(body)
            return self.ok([])
        if (kind, name) == ("cmd", "stamgr"):
            for client in self.clients:
                if client["mac"] == body.get("mac"):
                    client["blocked"] = body.get("cmd") == "block-sta"
            return self.ok([])
        if (kind, name, uid) == ("set", "setting", "rsyslogd"):
            self.syslog = self.syslog | {k: v for k, v in body.items() if k not in self.ignore}  # fmt: skip
            return self.ok([self.syslog])
        if kind != "rest":
            return self.refuse(404, "api.err.NotFound")
        if name == "device":
            row = next((d for d in self.devices if d["_id"] == uid), None)
            return (
                self.write_device(row, body)
                if row
                else self.refuse(400, "api.err.IdInvalid")
            )
        writer = {"networkconf": self.write_network, "wlanconf": self.write_wlan}.get(
            name
        )
        return (
            writer(uid, body, method)
            if writer
            else self.refuse(404, "api.err.NotFound")
        )


APGROUPS = [{"_id": "group00default", "name": "All APs", "attr_no_delete": True}]


class Firewall:
    """The zone-based firewall and the address lists of one site, as in Ubiquiti's OpenAPI
    document of Network 11.0.97. ``refuse(method, path, body)`` answers in its place."""

    SYSTEM = ("Internal", "External", "Gateway", "Vpn", "Hotspot", "Dmz")

    def __init__(self, zones=SYSTEM, own=("Cameras",)):
        self.zones = [
            {
                "id": str(uuid.uuid5(uuid.NAMESPACE_DNS, name)),
                "name": name,
                "networkIds": [],
                "metadata": {
                    "origin": "SYSTEM_DEFINED" if name in zones else "USER_DEFINED"
                },
            }
            for name in (*zones, *own)
        ]
        self.lists: dict[str, dict] = {}
        self.policies: dict[str, dict] = {}
        self.order: dict[tuple, dict] = {}
        self.refuse = lambda method, path, body: None
        self.writes: list[tuple] = []

    def zone(self, name):
        return next(z["id"] for z in self.zones if z["name"] == name)

    def allow(self, name, start, end):
        """A policy of the administrator's own."""
        return self.add(
            {
                "enabled": True,
                "name": name,
                "action": {"type": "ALLOW", "allowReturnTraffic": True},
                "source": {"zoneId": self.zone(start)},
                "destination": {"zoneId": self.zone(end)},
                "ipProtocolScope": {"ipVersion": "IPV4_AND_IPV6"},
                "loggingEnabled": False,
            }
        )

    def add(self, body):
        uid = str(uuid.uuid4())
        self.policies[uid] = body | {
            "id": uid,
            "index": 10000,
            "metadata": {"origin": "USER_DEFINED"},
            "reportFlowEnabled": body.get("reportFlowEnabled", True),
        }
        self.pair(body)["beforeSystemDefined"].append(uid)
        return self.policies[uid]

    def pair(self, body):
        key = (body["source"]["zoneId"], body["destination"]["zoneId"])
        empty = {"beforeSystemDefined": [], "afterSystemDefined": []}
        return self.order.setdefault(key, empty)

    def between(self, start, end):
        """The names of the policies of two zones, first the one that counts first."""
        found = self.order.get((self.zone(start), self.zone(end)))
        return [self.policies[p]["name"] for p in (found or {}).get("beforeSystemDefined", [])]  # fmt: skip

    def bad(self, body, path):
        """What the document requires of a body."""
        if path == "traffic-matching-lists":
            return not (
                body.get("name")
                and body.get("type") in ("IPV4_ADDRESSES", "IPV6_ADDRESSES", "PORTS")
                and body.get("items")
                and all({"type"} < set(i) for i in body["items"])
            )
        need = ("action", "destination", "enabled", "ipProtocolScope", "loggingEnabled", "name", "source")  # fmt: skip
        known = {z["id"] for z in self.zones}
        if any(k not in body for k in need):
            return True
        sides = [body["source"], body["destination"]]
        lists = [
            (s.get("trafficFilter") or {}).get("ipAddressFilter", {}) for s in sides
        ]
        return any(s.get("zoneId") not in known for s in sides) or any(
            x
            and (
                "matchOpposite" not in x or x["trafficMatchingListId"] not in self.lists
            )
            for x in lists
        )

    def handle(self, console, request, rest):
        """The answer, or None for a path that is not the firewall's."""
        path, _, uid = rest.strip("/").rpartition("/")
        if rest.strip("/") in ("firewall/zones", "firewall/policies", "traffic-matching-lists"):  # fmt: skip
            path, uid = rest.strip("/"), ""
        if path not in ("firewall/zones", "firewall/policies", "traffic-matching-lists"):  # fmt: skip
            return None
        method = request.method
        body = json.loads(request.content or b"{}")
        if method != "GET":
            self.writes.append((method, rest, body))
        if (answer := self.refuse(method, rest, body)) is not None:
            return answer
        reply = lambda data, status=200: httpx.Response(status, json=data)
        wrong = lambda: console.error(request, 400, "BAD_REQUEST", "api.request.argument-validation-failed", "no")  # fmt: skip
        if path == "firewall/zones":
            return console.page(request, self.zones)
        if uid == "ordering":
            key = tuple(request.url.params.get(k, "") for k in ("sourceFirewallZoneId", "destinationFirewallZoneId"))  # fmt: skip
            order = self.order.setdefault(key, {"beforeSystemDefined": [], "afterSystemDefined": []})  # fmt: skip
            if method == "PUT":
                asked = body["orderedFirewallPolicyIds"]
                every = lambda found: sorted(p for ids in found.values() for p in ids)
                if every(asked) != every(order):
                    return wrong()
                self.order[key] = order = asked
            return reply({"orderedFirewallPolicyIds": order})
        held = self.lists if path == "traffic-matching-lists" else self.policies
        if uid and uid not in held:
            return console.error(
                request, 404, "NOT_FOUND", "api.resource.not-found", ""
            )
        if method == "GET":
            return reply(held[uid]) if uid else console.page(request, list(held.values()))  # fmt: skip
        if method == "DELETE":
            used = json.dumps([p["source"] for p in self.policies.values()] + [p["destination"] for p in self.policies.values()])  # fmt: skip
            if held is self.lists and uid in used:
                return wrong()
            gone = held.pop(uid)
            if held is self.policies:
                for ids in self.pair(gone).values():
                    ids[:] = [i for i in ids if i != uid]
            return httpx.Response(200)
        if self.bad(body, path):
            return wrong()
        if method == "POST" and held is self.policies:
            return reply(self.add(body), 201)
        uid = uid or str(uuid.uuid4())
        held[uid] = body | {"id": uid}
        return reply(held[uid], 201 if method == "POST" else 200)


class Console:
    def __init__(
        self,
        version="11.1.61",
        *,
        key=KEY,
        legacy=True,
        standalone=False,
        extra_switches=0,
        extra_clients=0,
        limit_after=None,
        sites=None,
    ):
        self.version = version
        self.v = version_tuple(version)
        self.key = key
        self.legacy = legacy
        self.standalone = standalone
        self.limit_after = limit_after
        self.requests: list[httpx.Request] = []
        self.actions: list[tuple[str, dict]] = []
        self.sites = sites or [
            {"id": SITE, "internalReference": "default", "name": "Default"}
        ]
        self.devices = self._devices(extra_switches)
        self.book = Book(self._classic(), *self._classic_settings())
        self.clients = self._clients(extra_clients)
        # {site id: its zone-based firewall}; a test takes one away or adds one.
        self.firewalls = {SITE: Firewall()} if self.v >= (10, 0) else {}

    # ------------------------------------------------------------------ data
    def _devices(self, extra):
        rows = [
            (
                GW,
                "home-gateway",
                "UDM Pro",
                "192.0.2.1",
                "ONLINE",
                ["gateway", "switching"],
                ["ports"],
                "4.1.13",
                False,
            ),
            (
                SW,
                "garage-switch",
                "USW Lite 8 PoE",
                "192.0.2.2",
                "ONLINE",
                ["switching"],
                ["ports"],
                "7.0.50",
                True,
            ),
            (
                AP,
                "living-room-ap",
                "U7 Pro",
                "192.0.2.3",
                "ONLINE",
                ["accessPoint"],
                ["radios"],
                "8.0.19",
                False,
            ),
            (
                AP2,
                "patio-ap",
                "U6 Mesh",
                "192.0.2.4",
                "OFFLINE",
                ["accessPoint"],
                ["radios"],
                "6.6.55",
                False,
            ),
        ]
        for n in range(extra):
            rows.append(
                (
                    str(uuid.UUID(int=0x1000 + n)),
                    f"rack-{n:03d}",
                    "USW Pro 24",
                    f"192.0.2.{20 + n % 200}",
                    "ONLINE",
                    ["switching"],
                    ["ports"],
                    "7.1.26",
                    False,
                )
            )
        devices = []
        for (
            i,
            name,
            model,
            ip,
            state,
            features,
            interfaces,
            firmware,
            updatable,
        ) in rows:
            row = {
                "id": i,
                "name": name,
                "model": model,
                "macAddress": f"02:00:00:00:{(len(devices) >> 8) & 255:02x}:{len(devices) & 255:02x}",
                "ipAddress": ip,
                "state": state,
                "features": features,
                "interfaces": interfaces,
            }
            if self.v >= (10, 1):
                row.update(
                    firmwareVersion=firmware,
                    firmwareUpdatable=updatable,
                    supported=True,
                )
            row["_firmware"] = (firmware, updatable)
            devices.append(row)
        return devices

    def _classic(self):
        """The devices as ``stat/device/{mac}`` shows them: ids are not the API's."""
        kinds = {GW: "udm", AP: "uap", AP2: "uap"}
        out = []
        for n, row in enumerate(self.devices):
            poe = lambda idx, uid=row["id"]: uid == SW and idx <= 4
            ports = [
                {"port_idx": idx, "media": "GE", "port_poe": poe(idx)}
                | ({"poe_mode": "auto"} if poe(idx) else {})
                | ({"is_uplink": True} if idx == 8 else {})
                for idx in range(1, 9)
            ]
            out.append(
                {
                    "_id": f"classic{n:017d}",
                    "mac": row["macAddress"],
                    "type": kinds.get(row["id"], "usw"),
                    "name": row["name"],
                    "state": 1 if row["state"] == "ONLINE" else 0,
                    "adopted": True,
                    "uplink": {"type": "wire", "port_idx": 8},
                    "port_table": ports,
                    "port_overrides": [],
                }
            )
        return out

    @staticmethod
    def _classic_settings():
        lan = lambda n, name, purpose, vlan: (
            {
                "_id": f"net{n:021d}",
                "name": name,
                "purpose": purpose,
                "vlan_enabled": vlan is not None,
            }
            | (
                {"vlan": vlan}
                if vlan
                else {"attr_hidden_id": "LAN", "attr_no_delete": True}
            )
        )
        networks = [
            lan(1, "Default", "corporate", None),
            lan(20, "Voice", "corporate", 20),
            lan(30, "Cameras", "vlan-only", 30),
            lan(40, "Printers", "vlan-only", 40),
            {"_id": f"net{99:021d}", "name": "Internet 1", "purpose": "wan"},
        ]
        wlans = [
            {
                "_id": f"wlan{1:020d}",
                "name": "Lake",
                "enabled": True,
                "security": "wpapsk",
                "wpa_mode": "wpa2",
                "wpa_enc": "ccmp",
                "x_passphrase": "lab-wifi-secret",
                "networkconf_id": f"net{1:021d}",
            },
        ]
        return networks, wlans

    def _clients(self, extra):
        rows = [
            {
                "type": "WIRED",
                "id": str(uuid.UUID(int=1)),
                "name": "nas",
                "macAddress": "02:aa:00:00:00:01",
                "uplinkDeviceId": SW,
                "ipAddress": "192.0.2.60",
            },
            {
                "type": "WIRELESS",
                "id": str(uuid.UUID(int=2)),
                "name": "phone",
                "ipAddress": "192.0.2.50",
                "macAddress": "02:aa:00:00:00:02",
                "uplinkDeviceId": AP,
            },
            {
                "type": "WIRELESS",
                "id": str(uuid.UUID(int=3)),
                "name": "tablet",
                "macAddress": "02:aa:00:00:00:03",
                "uplinkDeviceId": AP,
            },
            {"type": "VPN", "id": str(uuid.UUID(int=4)), "name": "remote"},
        ]
        for n in range(extra):
            rows.append(
                {
                    "type": "WIRED",
                    "id": str(uuid.UUID(int=0x2000 + n)),
                    "name": f"cam-{n}",
                    "macAddress": f"02:bb:00:00:{n >> 8:02x}:{n & 255:02x}",
                    "uplinkDeviceId": SW,
                }
            )
        for r in rows:
            r["connectedAt"] = "2026-12-16T10:00:00Z"
            r["access"] = {"type": "DEFAULT"}
        return rows

    def frequency(self, value):
        return str(value) if self.v < (10, 1) else value

    def detail(self, row):
        firmware, updatable = row["_firmware"]
        out = {
            k: v
            for k, v in row.items()
            if not k.startswith("_") and k not in ("features", "interfaces")
        }
        out.update(
            supported=True,
            firmwareVersion=firmware,
            firmwareUpdatable=updatable,
            configurationId="cfg-1",
            features={},
            interfaces={},
        )
        if row["id"] != GW:
            out["uplink"] = {"deviceId": SW if row["id"] in (AP, AP2) else GW}
        if "ports" in row["interfaces"]:
            ports = []
            for idx in range(1, 9 if row["id"] != GW else 12):
                port = {
                    "idx": idx,
                    "state": "UP" if idx in (1, 8) else "DOWN",
                    "connector": "SFPPLUS" if idx > 9 else "RJ45",
                    "maxSpeedMbps": 10000 if idx > 9 else 1000,
                }
                if idx in (1, 8):
                    port["speedMbps"] = 1000
                if self.v >= (9, 1) and row["id"] == SW and idx <= 4:
                    port["poe"] = {
                        "standard": "802.3at",
                        "type": 2,
                        "enabled": True,
                        "state": "UP" if idx == 1 else "DOWN",
                    }
                ports.append(port)
            out["interfaces"]["ports"] = ports
            out["features"]["switching"] = {"lags": []} if self.v >= (11, 0) else None
        if "radios" in row["interfaces"]:
            radios = [
                {
                    "wlanStandard": "802.11be",
                    "frequencyGHz": self.frequency(2.4),
                    "channelWidthMHz": 20,
                    "channel": 6,
                },
                {
                    "wlanStandard": "802.11be",
                    "frequencyGHz": self.frequency(5),
                    "channelWidthMHz": 80,
                    "channel": 36,
                },
                {
                    "wlanStandard": "802.11be",
                    "frequencyGHz": self.frequency(6),
                    "channelWidthMHz": 160,
                    "channel": 37,
                },
            ]
            if self.v >= (11, 0):
                for r in radios:
                    r["txPowerMode"] = "AUTO"
            out["interfaces"]["radios"] = radios
            out["features"]["accessPoint"] = {}
        return out

    def statistics(self, row):
        stats = {
            "uptimeSec": 86400,
            "lastHeartbeatAt": "2026-12-16T10:00:00Z",
            "nextHeartbeatAt": "2026-12-16T10:00:10Z",
            "loadAverage1Min": 0.4,
            "loadAverage5Min": 0.3,
            "loadAverage15Min": 0.2,
            "cpuUtilizationPct": 12.5,
            "memoryUtilizationPct": 41.0,
            "uplink": {"txRateBps": 9000000, "rxRateBps": 52000000},
            "interfaces": {},
        }
        if "radios" in row["interfaces"]:
            stats["interfaces"]["radios"] = [
                {"frequencyGHz": self.frequency(5), "txRetriesPct": 4.2},
                {"frequencyGHz": self.frequency(2.4), "txRetriesPct": 9.1},
            ]
        return stats

    NETWORKS: ClassVar[list[dict]] = [
        {
            "id": "11111111-0000-4000-8000-000000000001",
            "name": "Default",
            "management": "GATEWAY",
            "enabled": True,
            "vlanId": 1,
            "default": True,
            "metadata": {"origin": "SYSTEM_DEFINED"},
        },
        {
            "id": "11111111-0000-4000-8000-000000000030",
            "name": "Cameras",
            "management": "GATEWAY",
            "enabled": True,
            "vlanId": 30,
            "default": False,
            "metadata": {"origin": "USER_DEFINED"},
        },
    ]
    BROADCASTS: ClassVar[list[dict]] = [
        {
            "id": "22222222-0000-4000-8000-000000000001",
            "type": "STANDARD",
            "name": "Lake",
            "enabled": True,
            "metadata": {"origin": "USER_DEFINED"},
            "network": {"type": "NATIVE"},
            "securityConfiguration": {
                "type": "WPA2_PERSONAL",
                "passphrase": "lab-wifi-secret",
            },
            "broadcastingFrequenciesGHz": [2.4, 5],
        }
    ]
    WANS: ClassVar[list[dict]] = [
        {"id": "33333333-0000-4000-8000-000000000001", "name": "Internet 1"},
        {"id": "33333333-0000-4000-8000-000000000002", "name": "Internet 2"},
    ]
    HEALTH: ClassVar[list[dict]] = [
        {"subsystem": "wlan", "status": "ok", "num_ap": 2, "num_user": 2},
        {
            "subsystem": "wan",
            "status": "ok",
            "wan_ip": "198.51.100.7",
            "isp_name": "Lake Fiber",
            "gw_name": "home-gateway",
            "num_gw": 1,
            "rx_bytes-r": 6500000,
            "tx_bytes-r": 1125000,
            "uptime_stats": {
                "WAN": {
                    "availability": 99.98,
                    "latency_average": 11,
                    "time_period": 86400,
                }
            },
        },
        {
            "subsystem": "www",
            "status": "ok",
            "latency": 12,
            "xput_down": 940.5,
            "xput_up": 880.1,
            "drops": 0,
        },
        {"subsystem": "lan", "status": "ok", "num_sw": 1},
        {"subsystem": "vpn", "status": "unknown"},
    ]
    STATIONS: ClassVar[list[dict]] = [
        {
            "mac": "02:aa:00:00:00:01",
            "is_wired": True,
            "sw_mac": "02:00:00:00:00:01",
            "sw_port": 5,
            "vlan": 30,
            "hostname": "nas",
        },
        {
            "mac": "02:aa:00:00:00:02",
            "is_wired": False,
            "essid": "Lake",
            "radio": "na",
            "channel": 36,
            "signal": -58,
            "noise": -94,
            "tx_rate": 866700,
            "nss": 2,
            "tx_retries": 900,
            "wifi_tx_attempts": 12000,
            "latest_assoc_time": 1766500000,
            "rssi": 38,
            "ap_mac": "02:00:00:00:00:02",
        },
        {
            "mac": "02:aa:00:00:00:03",
            "is_wired": False,
            "essid": "Lake",
            "radio": "ng",
            "channel": 6,
            "signal": -71,
            "rssi": 25,
        },
    ]

    AIR: ClassVar = [
        {
            "mac": "02:00:00:00:00:02",
            "radio_table": [
                {"radio": "ng", "channel": "auto", "ht": "20"},
                {"radio": "na", "channel": 36, "ht": 80},
            ],
            "radio_table_stats": [
                {
                    "radio": "ng",
                    "channel": 6,
                    "state": "RUN",
                    "tx_power": 17,
                    "num_sta": 1,
                    "cu_total": 74,
                    "cu_self_rx": 3,
                    "cu_self_tx": 5,
                },
                {"radio": "na", "cu_total": 12},
                {"radio": "unknown", "cu_total": 50},
            ],
        },
        {"mac": "bad", "radio_table_stats": None},
    ]
    NEARBY: ClassVar[list[dict]] = nearby_rows("02:00:00:00:00:02", "02:00:00:00:00:02")

    # ------------------------------------------------------------- responses
    def error(self, request, status, name, code, message):
        return httpx.Response(
            status,
            json={
                "statusCode": status,
                "statusName": name,
                "code": code,
                "message": message,
                "timestamp": datetime.datetime.now(datetime.UTC).isoformat(),
                "requestPath": request.url.path,
                "requestId": str(uuid.uuid4()),
            },
        )

    def page(self, request, rows):
        try:
            offset = int(request.url.params.get("offset", 0))
            limit = int(request.url.params.get("limit", 25))
        except ValueError:
            return self.error(
                request,
                400,
                "BAD_REQUEST",
                "api.request.argument-type-mismatch",
                "Bad request",
            )
        if limit > 200 or limit < 0 or offset < 0:
            return self.error(
                request,
                400,
                "BAD_REQUEST",
                "api.request.argument-validation-failed",
                "limit must be at most 200",
            )
        chunk = [
            {k: v for k, v in r.items() if not k.startswith("_")}
            for r in rows[offset : offset + limit]
        ]
        return httpx.Response(
            200,
            json={
                "offset": offset,
                "limit": limit,
                "count": len(chunk),
                "totalCount": len(rows),
                "data": chunk,
            },
        )

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path
        if self.standalone:
            if path.startswith("/integration/"):
                return self.error(
                    request, 403, "FORBIDDEN", "api.forbidden", "Forbidden"
                )
            if path.startswith("/api/"):
                return httpx.Response(
                    401,
                    json={
                        "meta": {"rc": "error", "msg": "api.err.LoginRequired"},
                        "data": [],
                    },
                )
            return httpx.Response(
                404, text="<!doctype html><title>HTTP Status 404 – Not Found</title>"
            )
        if path.startswith(("/proxy/network/api/s/", "/proxy/network/v2/api/site/")):
            return self.classic(request, path)
        if not path.startswith("/proxy/network/integration/"):
            return httpx.Response(404, text="Not Found")
        if request.headers.get("x-api-key") != self.key:
            return httpx.Response(
                401, json={"error": {"code": 401, "message": "Unauthorized"}}
            )
        if self.limit_after is not None and len(self.requests) > self.limit_after:
            return self.error(
                request,
                429,
                "TOO_MANY_REQUESTS",
                "api.rate-limit.exceeded",
                "Too many requests",
            )
        path = path.split("/integration", 1)[1]
        for uid, firewall in self.firewalls.items():
            root = f"/v1/sites/{uid}"
            if path.startswith(root + "/"):
                answer = firewall.handle(self, request, path[len(root) :])
                if answer is not None:
                    return answer
        if request.method == "POST":
            return self.post(request, path)
        if request.method != "GET":
            return self.error(
                request,
                405,
                "METHOD_NOT_ALLOWED",
                "api.method-not-allowed",
                "Method not allowed",
            )
        if path == "/v1/info":
            return httpx.Response(200, json={"applicationVersion": self.version})
        if path == "/v1/sites":
            sites = (
                self.sites
                if self.v >= (9, 1)
                else [{"id": s["id"], "name": s["name"]} for s in self.sites]
            )
            return self.page(request, sites)
        for site in self.sites:
            root = f"/v1/sites/{site['id']}"
            if not path.startswith(root):
                continue
            rest = path[len(root) :]
            mine = site["id"] == SITE
            if rest == "/devices":
                return self.page(request, self.devices if mine else [])
            if rest == "/clients":
                return self.page(request, self.clients if mine else [])
            if self.v >= (10, 0):
                if rest == "/networks":
                    return self.page(request, self.NETWORKS)
                if rest == "/wifi/broadcasts":
                    return self.page(
                        request,
                        [
                            {k: v for k, v in b.items() if k != "securityConfiguration"}
                            | {
                                "securityConfiguration": {
                                    "type": b["securityConfiguration"]["type"]
                                }
                            }
                            for b in self.BROADCASTS
                        ],
                    )
                if rest == "/wans":
                    return self.page(request, self.WANS)
            for row in self.devices if mine else []:
                if rest == f"/devices/{row['id']}":
                    return httpx.Response(200, json=self.detail(row))
                if rest == f"/devices/{row['id']}/statistics/latest":
                    if row["state"] == "OFFLINE":
                        return self.error(
                            request,
                            404,
                            "NOT_FOUND",
                            "api.resource.not-found",
                            "No statistics",
                        )
                    return httpx.Response(200, json=self.statistics(row))
        return self.error(
            request, 404, "NOT_FOUND", "api.resource.not-found", "Not found"
        )

    def post(self, request, path):
        body = json.loads(request.content or b"{}")
        for row in self.devices:
            root = f"/v1/sites/{SITE}/devices/{row['id']}"
            if path == root + "/actions" and body == {"action": "RESTART"}:
                self.actions.append((row["name"], body))
                return httpx.Response(200, json={})
            if (
                path.startswith(root + "/interfaces/ports/")
                and path.endswith("/actions")
                and body == {"action": "POWER_CYCLE"}
            ):
                idx = int(path.split("/")[-2])
                port = next(
                    (
                        p
                        for p in self.detail(row)["interfaces"].get("ports", [])
                        if p["idx"] == idx
                    ),
                    None,
                )
                if not port or not (port.get("poe") or {}).get("enabled"):
                    return self.error(
                        request,
                        400,
                        "BAD_REQUEST",
                        "api.port.poe-not-supported",
                        "Port does not deliver PoE",
                    )
                self.actions.append((f"{row['name']} port {idx}", body))
                return httpx.Response(200, json={})
        return self.error(
            request,
            400,
            "BAD_REQUEST",
            "api.request.unsupported-action",
            "Unsupported action",
        )

    def classic(self, request, path):
        if not self.legacy or request.headers.get("x-api-key") != self.key:
            return httpx.Response(
                401,
                json={
                    "meta": {"rc": "error", "msg": "api.err.LoginRequired"},
                    "data": [],
                },
            )
        name = path.rsplit("/", 1)[-1]
        parts = path.split("/api/s/", 1)[-1].split("/")[1:]
        if path.endswith("/v2/api/site/default/apgroups"):
            return httpx.Response(200, json=APGROUPS)
        if parts != ["stat", "device"]:
            body = json.loads(request.content or b"{}")
            answer = self.book.handle(request.method, parts, body)
            if answer is not None:
                return answer
        data = {
            "health": self.HEALTH,
            "sta": self.STATIONS,
            "device": self.AIR,
            "rogueap": self.NEARBY,
        }.get(name)
        if data is None:
            return httpx.Response(
                404,
                json={"meta": {"rc": "error", "msg": "api.err.NotFound"}, "data": []},
            )
        return httpx.Response(200, json={"meta": {"rc": "ok"}, "data": data})

    def transport(self):
        return httpx.MockTransport(self)


# ---------------------------------------------------------------- hosted controllers
# Simulators for unifi_hosted.py: Ubiquiti's Site Manager API in front of consoles,
# and a controller that is read with a user name. Tests and demos only.


class Cloud:
    """Ubiquiti's cloud (api.ui.com) in front of simulated consoles.

    ``/v1/hosts`` and ``/v1/sites`` follow the Site Manager API 1.0 document
    (developer.ui.com/site-manager): the ``data``/``httpStatusCode``/``traceId``
    envelope, ``X-API-Key``, and the connector ``/v1/connector/consoles/{id}/*path``
    that forwards to the console's ``/proxy/*path``.
    """

    HOST = "api.ui.com"

    def __init__(self, consoles, key="lab-cloud-key", unreachable=()):
        # {console id: (name, Console)}
        self.consoles = consoles
        self.key = key
        self.unreachable = set(unreachable)
        self.requests: list[httpx.Request] = []

    def body(self, data, status=200, **more):
        return httpx.Response(
            status,
            json={
                "data": data,
                "httpStatusCode": status,
                "traceId": "lab-trace",
                **more,
            },
        )

    def __call__(self, request):
        self.requests.append(request)
        if request.url.host != self.HOST:
            return httpx.Response(599, text="The simulated cloud is api.ui.com only")
        if request.headers.get("x-api-key") != self.key:
            return httpx.Response(
                401,
                json={
                    "code": "unauthorized",
                    "httpStatusCode": 401,
                    "message": "unauthorized",
                    "traceId": "lab-trace",
                },
            )
        path = request.url.path
        if path == "/v1/hosts":
            return self.body(
                [
                    {
                        "id": cid,
                        "hardwareId": str(uuid.uuid5(uuid.NAMESPACE_DNS, cid)),
                        "type": "console",
                        "ipAddress": "198.51.100.20",
                        "owner": True,
                        "isBlocked": False,
                        "reportedState": {
                            "name": name,
                            "hostname": name.replace(" ", "-"),
                            "state": "connected",
                            "version": "5.0.6",
                        },
                    }
                    for cid, (name, _) in self.consoles.items()
                ]
            )
        if path == "/v1/sites":
            rows = []
            for cid, (_, console) in self.consoles.items():
                for site in console.sites:
                    mine = site["id"] == SITE
                    rows.append(
                        {
                            "siteId": site["id"].replace("-", "")[:24],
                            "hostId": cid,
                            "meta": {
                                "name": site.get("internalReference", "default"),
                                "desc": site["name"],
                                "timezone": "America/Chicago",
                            },
                            "statistics": {
                                "counts": {
                                    "totalDevice": len(console.devices) if mine else 0,
                                    "offlineDevice": sum(
                                        d["state"] == "OFFLINE" for d in console.devices
                                    )
                                    if mine
                                    else 0,
                                    "wifiClient": sum(
                                        c["type"] == "WIRELESS" for c in console.clients
                                    )
                                    if mine
                                    else 0,
                                    "wiredClient": sum(
                                        c["type"] == "WIRED" for c in console.clients
                                    )
                                    if mine
                                    else 0,
                                }
                            },
                            "permission": "admin",
                            "isOwner": True,
                        }
                    )
            return self.body(rows)
        prefix = "/v1/connector/consoles/"
        if path.startswith(prefix):
            cid, _, rest = path[len(prefix) :].partition("/")
            if cid not in self.consoles:
                return httpx.Response(
                    404,
                    json={
                        "code": "NOT_FOUND",
                        "httpStatusCode": 404,
                        "message": "console not found",
                        "traceId": "lab-trace",
                    },
                )
            if cid in self.unreachable:
                return httpx.Response(
                    502,
                    json={
                        "code": "bad_gateway",
                        "httpStatusCode": 502,
                        "message": "console is offline",
                        "traceId": "lab-trace",
                    },
                )
            console = self.consoles[cid][1]
            return console(
                httpx.Request(
                    request.method,
                    httpx.URL(
                        f"https://192.0.2.1/proxy/{rest}", query=request.url.query
                    ),
                    headers={"x-api-key": console.key},
                    content=request.content,
                )
            )
        return httpx.Response(404, json={"code": "NOT_FOUND", "httpStatusCode": 404})

    def transport(self):
        return httpx.MockTransport(self)


class Controller:
    """A hosted controller that is read with a user name and password.

    By default a UniFi Network Application (``/api/login``, cookie ``unifises``, a
    redirect to ``/manage`` at ``/``). With ``unifi_os`` it is UniFi OS
    (``/api/auth/login``, cookie ``TOKEN``, the Network API under ``/proxy/network``).
    Rows have the field names a real controller returns from ``stat/device``,
    ``stat/sta``, ``stat/health``, ``rest/networkconf`` and ``rest/wlanconf``.
    """

    CSRF = "lab-csrf-token"
    SITES: ClassVar[list[tuple]] = [
        # reference, name, switches, access points, clients, third octet
        ("default", "Harbor Dental", 2, 3, 22, 10),
        ("k3x9m2pq", "Lakeside Veterinary", 1, 2, 12, 20),
        ("w7c4n8ad", "Oak Street Law", 3, 4, 31, 30),
        ("p2h6t5rz", "Pine Ridge Storage", 0, 0, 0, 40),
    ]

    def __init__(
        self,
        *,
        user="stratum",
        password="lab-password",
        unifi_os=False,
        mfa=False,
        version="9.0.114",
        sites=None,
        read_only_role=False,
    ):
        self.user, self.password = user, password
        self.unifi_os = unifi_os
        self.mfa = mfa
        self.version = version
        self.read_only_role = read_only_role
        self.requests: list[httpx.Request] = []
        self.logins = 0
        self.sessions: set[str] = set()
        self.books: dict[str, Book] = {}
        self.sites = {
            ref: self.build(ref, name, switches, aps, clients, octet)
            for ref, name, switches, aps, clients, octet in (sites or self.SITES)
        }

    # ------------------------------------------------------------------ data
    @staticmethod
    def mac(octet, kind, n):
        return f"02:{octet:02x}:{kind:02x}:00:00:{n:02x}"

    def build(self, ref, name, switches, aps, clients, octet):
        net = f"10.{octet}"
        lan = f"lan{octet:02d}00000000000000000001"[:24]
        voice = f"lan{octet:02d}00000000000000000020"[:24]
        devices = []
        if switches or aps:
            devices.append(
                {
                    "_id": f"dev{octet:02d}000000000000000000a"[:24],
                    "mac": self.mac(octet, 1, 1),
                    "type": "ugw",
                    "model": "UXGPRO",
                    "name": f"{ref}-gateway" if ref != "default" else "harbor-gateway",
                    "ip": f"{net}.1.1",
                    "version": "4.1.13.16482",
                    "upgradable": False,
                    "state": 1,
                    "adopted": True,
                    "uptime": 1728000,
                    "system-stats": {"cpu": "7.3", "mem": "38.1", "uptime": "1728000"},
                    "port_table": [
                        {
                            "port_idx": 1,
                            "name": "WAN",
                            "network_name": "wan",
                            "is_uplink": True,
                            "up": True,
                            "speed": 1000,
                            "media": "GE",
                            "full_duplex": True,
                            "rx_bytes-r": 812500,
                            "tx_bytes-r": 140625,
                        },
                        {
                            "port_idx": 2,
                            "name": "LAN",
                            "up": True,
                            "speed": 1000,
                            "media": "GE",
                            "full_duplex": True,
                            "rx_bytes-r": 140625,
                            "tx_bytes-r": 812500,
                            "native_networkconf_id": lan,
                        },
                        {
                            "port_idx": 3,
                            "name": "SFP+ 1",
                            "up": False,
                            "speed": 0,
                            "media": "SFP+",
                        },
                    ],
                    "uplink": {
                        "type": "wire",
                        "rx_bytes-r": 812500,
                        "tx_bytes-r": 140625,
                    },
                    # The networks the gateway serves, as a gateway lists them.
                    "network_table": [
                        {
                            "name": "Default",
                            "ip_subnet": f"{net}.1.1/24",
                            "dhcpd_enabled": True,
                            "dhcpd_start": f"{net}.1.100",
                            "dhcpd_stop": f"{net}.1.249",
                            "active_dhcp_lease_count": clients,
                        },
                        {
                            "name": "Cameras",
                            "ip_subnet": f"{net}.40.1/24",
                            "dhcpd_enabled": False,
                        },
                    ],
                }
            )
        for n in range(switches):
            ports = []
            for idx in range(1, 25 if n == 0 else 9):
                up = idx % 3 != 0
                ports.append(
                    {
                        "port_idx": idx,
                        "name": {1: "Uplink", 2: "Front desk", 5: "Phones"}.get(
                            idx, f"Port {idx}"
                        ),
                        "up": up,
                        "speed": 1000 if up else 0,
                        "media": "GE",
                        "full_duplex": True,
                        "port_poe": idx <= 16,
                        "poe_enable": up and idx <= 16 and idx % 2 == 0,
                        "poe_mode": "auto" if idx <= 16 else None,
                        "poe_class": "Class 4" if idx % 2 == 0 else "Unknown",
                        "poe_power": "6.42" if up and idx % 2 == 0 else "0.00",
                        "rx_bytes-r": 25000 * idx if up else 0,
                        "tx_bytes-r": 90000 * idx if up else 0,
                        "native_networkconf_id": voice if idx == 5 else lan,
                    }
                )
            if n == 0:
                ports += [
                    {
                        "port_idx": 25,
                        "name": "SFP+ 1",
                        "up": True,
                        "speed": 10000,
                        "media": "SFP+",
                        "rx_bytes-r": 2500000,
                        "tx_bytes-r": 1250000,
                        "native_networkconf_id": lan,
                    },
                    {
                        "port_idx": 26,
                        "name": "SFP+ 2",
                        "up": False,
                        "speed": 0,
                        "media": "SFP+",
                    },
                ]
            devices.append(
                {
                    "_id": f"dev{octet:02d}0000000000000000b{n}"[:24],
                    "mac": self.mac(octet, 2, n + 1),
                    "type": "usw",
                    "model": "US24PRO" if n == 0 else "USL8LP",
                    "name": f"{('idf', 'mdf', 'annex')[n % 3]}-switch-{n + 1}",
                    "ip": f"{net}.1.{n + 2}",
                    "version": "7.1.26.15869",
                    "upgradable": n == 1,
                    "state": 1,
                    "adopted": True,
                    "uptime": 950400 + n,
                    "system-stats": {"cpu": "11.0", "mem": "44.5"},
                    "total_max_power": 400 if n == 0 else 52,
                    "port_table": ports,
                    "uplink": {
                        "type": "wire",
                        "uplink_mac": self.mac(octet, 1, 1)
                        if n == 0
                        else self.mac(octet, 2, 1),
                        "port_idx": 1,
                        "uplink_remote_port": 2,
                        "rx_bytes-r": 312500,
                        "tx_bytes-r": 62500,
                    },
                }
            )
        for n in range(aps):
            offline = n == 2
            devices.append(
                {
                    "_id": f"dev{octet:02d}0000000000000000c{n}"[:24],
                    "mac": self.mac(octet, 3, n + 1),
                    "type": "uap",
                    "model": "U7PRO" if n % 2 == 0 else "U6LR",
                    "name": f"{('lobby', 'office', 'warehouse', 'suite')[n % 4]}-ap",
                    "ip": f"{net}.1.{n + 20}",
                    "version": "8.0.19.15951",
                    "upgradable": False,
                    "state": 0 if offline else 1,
                    "adopted": True,
                    "uptime": 0 if offline else 432000,
                    "system-stats": {} if offline else {"cpu": "4.0", "mem": "52.0"},
                    "radio_table": [
                        {"radio": "ng", "name": "wifi0", "channel": "auto", "ht": "20"},
                        {"radio": "na", "name": "wifi1", "channel": "auto", "ht": "80"},
                        *(
                            [
                                {
                                    "radio": "6e",
                                    "name": "wifi2",
                                    "channel": 37,
                                    "ht": "160",
                                }
                            ]
                            if n % 2 == 0
                            else []
                        ),
                    ],
                    "radio_table_stats": []
                    if offline
                    else [
                        {
                            "radio": "ng",
                            "name": "wifi0",
                            "channel": (1, 6, 11)[n % 3],
                            "state": "RUN",
                            "tx_power": 17,
                            "num_sta": 3,
                            "cu_self_rx": 4,
                            "cu_self_tx": 6,
                            "cu_total": 31 + n * 9,
                            "tx_retries_pct": 8.5,
                        },
                        {
                            "radio": "na",
                            "name": "wifi1",
                            "channel": (36, 149, 44)[n % 3],
                            "state": "RUN",
                            "tx_power": 23,
                            "num_sta": 5,
                            "tx_packets": 900000,
                            "tx_retries": 100000,
                            "cu_total": 9 + n,
                            "tx_retries_pct": 3.1,
                        },
                    ],
                    "last_seen": 1766600000,
                    "vap_table": [
                        {"bssid": self.mac(octet, 13, n + 1), "radio": "na"},
                    ],
                    "uplink": {
                        "type": "wire",
                        "speed": 1000,
                        "rx_errors": 0,
                        "tx_errors": 2,
                        "uplink_mac": self.mac(octet, 2, 1)
                        if switches
                        else self.mac(octet, 1, 1),
                        "rx_bytes-r": 62500,
                        "tx_bytes-r": 187500,
                    },
                }
            )
        stations = []
        live_aps = [d for d in devices if d["type"] == "uap" and d["state"] == 1]
        names = (
            "front-desk-pc",
            "reception-phone",
            "xray-workstation",
            "printer",
            "owner-laptop",
            "tablet",
            "conference-tv",
            "camera-nvr",
            "label-printer",
            "iphone",
            "pixel",
            "thinkpad",
        )
        for n in range(clients):
            wired = n % 3 == 0 or not live_aps
            row = {
                "_id": f"sta{octet:02d}00000000000000{n:04d}"[:24],
                "mac": self.mac(octet, 9, n + 1),
                "ip": f"{net}.{20 if n % 5 == 1 else 1}.{100 + n}",
                "hostname": f"{names[n % len(names)]}-{n + 1}",
                "is_wired": wired,
                "x_password": "never-read",
            }
            if wired and switches:
                row.update(
                    sw_mac=self.mac(octet, 2, 1),
                    sw_port=2 + n % 20,
                    vlan=20 if n % 5 == 1 else 1,
                )
            elif wired:
                row.update(sw_mac=self.mac(octet, 1, 1), sw_port=2, vlan=1)
            else:
                ap = live_aps[n % len(live_aps)]
                five = n % 2 == 0
                row.update(
                    ap_mac=ap["mac"],
                    essid=f"{name.split()[0]} Staff"
                    if n % 4
                    else f"{name.split()[0]} Guest",
                    radio="na" if five else "ng",
                    channel=36 if five else 6,
                    signal=-52 - n % 25,
                    noise=-95,
                    rssi=40,
                    tx_rate=866700 if five else 144400,
                    nss=2,
                    tx_retries=400 + n,
                    wifi_tx_attempts=9000,
                    latest_assoc_time=1766500000,
                    vlan=30 if n % 4 == 0 else 1,
                )
            stations.append(row)
        # What a real controller adds to stat/device: serial numbers, LLDP neighbors
        # and the MAC table of every port, the uplink's included.
        gear = [d for d in devices if d["type"] in ("usw", "ugw")]
        for d in devices:
            d["serial"] = d["mac"].replace(":", "").upper()
        first = next((d for d in devices if d["type"] == "usw"), None)
        for d in gear:
            if d["type"] != "usw":
                continue
            d["port_table"][0]["is_uplink"] = True
            d["lldp_table"] = [
                {
                    "local_port_idx": 1,
                    "local_port_name": "eth0",
                    "chassis_id": d["uplink"]["uplink_mac"],
                    "port_id": "Port 2"
                    if d is first
                    else f"Port {8 + devices.index(d)}",
                    "is_wired": True,
                },
            ]
            # Everything behind the uplink is learned there too.
            d["port_table"][0]["mac_table"] = [
                {"mac": row["mac"], "vlan": 1, "age": 5, "uptime": 900}
                for row in stations[:40]
            ]
        if first is not None:
            for n, ap in enumerate(
                d for d in devices if d["type"] == "uap" and d["state"] == 1
            ):
                first["lldp_table"].append(
                    {
                        "local_port_idx": 17 + n,
                        "chassis_id": ap["mac"],
                        "port_id": "eth0",
                        "is_wired": True,
                    }
                )
            # A switch from another vendor, and what is plugged into it.
            first["lldp_table"].append(
                {
                    "local_port_idx": 23,
                    "chassis_id": "00:1b:54:aa:10:01",
                    "chassis_name": "legacy-c2960",
                    "port_id": "Gi0/24",
                    "is_wired": True,
                }
            )
            by_idx = {p["port_idx"]: p for p in first["port_table"]}
            for row in stations:
                if row.get("sw_mac") == first["mac"] and row["sw_port"] in by_idx:
                    by_idx[row["sw_port"]].setdefault("mac_table", []).append(
                        {
                            "mac": row["mac"],
                            "vlan": row["vlan"],
                            "age": 12,
                            "uptime": 86400,
                            "ip": row["ip"],
                            "hostname": row["hostname"],
                        }
                    )
            # Learned on a port, but not a client the controller lists.
            by_idx[22].setdefault("mac_table", []).append(
                {
                    "mac": self.mac(octet, 8, 1),
                    "vlan": 20,
                    "age": 40,
                    "uptime": 300,
                    "ip": f"{net}.20.250",
                }
            )
        word = name.split()[0]
        return {
            "site": {
                "_id": f"site{octet:02d}000000000000000000"[:24],
                "name": ref,
                "desc": name,
                "role": "readonly" if self.read_only_role else "admin",
            },
            "device": devices,
            "sta": stations,
            "health": [
                {
                    "subsystem": "wlan",
                    "status": "ok",
                    "num_adopted": aps,
                    "num_ap": sum(
                        d["type"] == "uap" and d["state"] == 1 for d in devices
                    ),
                    "num_disconnected": aps - len(live_aps),
                    "num_user": sum(not s["is_wired"] for s in stations),
                    "num_guest": 0,
                },
                {
                    "subsystem": "wan",
                    "status": "ok",
                    "num_adopted": 1 if devices else 0,
                    "num_gw": 1 if devices else 0,
                    "num_disconnected": 0,
                    "wan_ip": f"203.0.113.{octet}",
                    "isp_name": "Great Lakes Fiber",
                    "rx_bytes-r": 812500,
                    "tx_bytes-r": 140625,
                    "uptime_stats": {
                        "WAN": {"availability": 99.97, "latency_average": 9}
                    },
                },
                {
                    "subsystem": "www",
                    "status": "ok",
                    "latency": 9,
                    "xput_down": 480.2,
                    "xput_up": 41.7,
                },
                {
                    "subsystem": "lan",
                    "status": "ok",
                    "num_adopted": switches,
                    "num_sw": switches,
                    "num_disconnected": 0,
                    "num_user": sum(s["is_wired"] for s in stations),
                },
            ],
            "networkconf": [
                {
                    "_id": lan,
                    "name": "Default",
                    "purpose": "corporate",
                    "attr_hidden_id": "LAN",
                    "attr_no_delete": True,
                    "ip_subnet": f"{net}.1.1/24",
                    "vlan_enabled": False,
                    "dhcpd_enabled": True,
                },
                {
                    "_id": voice,
                    "name": "Voice",
                    "purpose": "corporate",
                    "ip_subnet": f"{net}.20.1/24",
                    "vlan_enabled": True,
                    "vlan": 20,
                },
                {
                    "_id": f"lan{octet:02d}00000000000000000030"[:24],
                    "name": "Guest Wi-Fi",
                    "purpose": "guest",
                    "ip_subnet": f"{net}.30.1/24",
                    "vlan_enabled": True,
                    "vlan": "30",
                },
                {
                    "_id": f"lan{octet:02d}00000000000000000099"[:24],
                    "name": "Internet 1",
                    "purpose": "wan",
                    "wan_type": "dhcp",
                },
            ],
            "wlanconf": [
                {
                    "_id": "w1",
                    "name": f"{word} Staff",
                    "enabled": True,
                    "security": "wpapsk",
                    "x_passphrase": "lab-wifi-secret",
                },
                {
                    "_id": "w2",
                    "name": f"{word} Guest",
                    "enabled": True,
                    "security": "wpapsk",
                    "x_passphrase": "lab-guest-secret",
                    "is_guest": True,
                },
            ],
            "rogueap": nearby_rows(
                live_aps[0]["mac"],
                live_aps[-1]["mac"],
                live_aps[0]["vap_table"][0]["bssid"],
            )
            if live_aps
            else [],
            "sysinfo": [
                {
                    "version": self.version,
                    "name": "Hosted controller",
                    "timezone": "America/Chicago",
                }
            ],
        }

    # ------------------------------------------------------------- responses
    @staticmethod
    def rows(data):
        return httpx.Response(200, json={"meta": {"rc": "ok"}, "data": data})

    @staticmethod
    def refuse(status, msg):
        return httpx.Response(
            status, json={"meta": {"rc": "error", "msg": msg}, "data": []}
        )

    def book(self, ref):
        """The writable part of a site, over the same rows the reads return."""
        if ref not in self.books:
            site = self.sites[ref]
            self.books[ref] = Book(
                site["device"], site["networkconf"], site["wlanconf"]
            )
            self.books[ref].read_only = self.read_only_role
        return self.books[ref]

    def sign_out_everyone(self):
        self.sessions.clear()

    def login(self, request):
        try:
            body = json.loads(request.content or b"{}")
        except ValueError:
            body = {}
        if body.get("username") != self.user or body.get("password") != self.password:
            if self.unifi_os:
                return httpx.Response(
                    403,
                    json={
                        "code": "AUTHENTICATION_FAILED_INVALID_CREDENTIALS",
                        "message": "Invalid username or password",
                    },
                )
            return self.refuse(400, "api.err.Invalid")
        if self.mfa:
            if self.unifi_os:
                return httpx.Response(
                    499, json={"code": "MFA_AUTH_REQUIRED", "message": "MFA required"}
                )
            return self.refuse(400, "api.err.Ubic2faTokenRequired")
        self.logins += 1
        token = f"session-{self.logins}"
        if self.unifi_os:
            # UniFi OS keeps its CSRF token inside the session cookie (a JWT).
            held = json.dumps({"csrfToken": self.CSRF, "n": self.logins}).encode()
            token = f"h.{base64.urlsafe_b64encode(held).decode().rstrip('=')}.s"
        self.sessions.add(token)
        cookie = "TOKEN" if self.unifi_os else "unifises"
        return httpx.Response(
            200,
            headers={"set-cookie": f"{cookie}={token}; Path=/; Secure; HttpOnly"},
            json={"unique_id": "lab"}
            if self.unifi_os
            else {"meta": {"rc": "ok"}, "data": []},
        )

    def __call__(self, request):
        self.requests.append(request)
        path = request.url.path
        if path == "/":
            if self.unifi_os:
                return httpx.Response(
                    200, text="<!doctype html><title>UniFi OS</title>"
                )
            return httpx.Response(302, headers={"location": "/manage"})
        login = "/api/auth/login" if self.unifi_os else "/api/login"
        if path == login and request.method == "POST":
            return self.login(request)
        if path in ("/api/auth/login", "/api/login"):
            return httpx.Response(404, text="Not Found")
        prefix = "/proxy/network" if self.unifi_os else ""
        if not path.startswith((prefix + "/api/", prefix + "/v2/api/")):
            return httpx.Response(404, text="Not Found")
        cookie = request.headers.get("cookie", "")
        if not any(f"={token}" in cookie for token in self.sessions):
            return self.refuse(401, "api.err.LoginRequired")
        if (
            self.unifi_os
            and request.method != "GET"
            and (request.headers.get("x-csrf-token") != self.CSRF)
        ):
            return self.refuse(403, "api.err.CsrfTokenMissing")
        rest = path[len(prefix) :]
        if rest == "/api/self/sites":
            return self.rows([s["site"] for s in self.sites.values()])
        if rest == "/api/stat/sites":
            if self.read_only_role:
                return self.refuse(403, "api.err.NoPermission")
            return self.rows(
                [s["site"] | {"health": s["health"]} for s in self.sites.values()]
            )
        parts = rest.split("/")
        if rest.startswith("/v2/api/site/") and rest.endswith("/apgroups"):
            return httpx.Response(200, json=APGROUPS)
        # /api/s/{site}/{stat|rest}/{name}
        inside = parts[4:]
        if parts[3] in self.sites and (
            request.method != "GET"
            or len(inside) > 2
            or inside in (["rest", "usergroup"], ["stat", "device"])
        ):
            book = self.book(parts[3])
            answer = book.handle(
                request.method, inside, json.loads(request.content or b"{}")
            )
            return answer or self.refuse(404, "api.err.NotFound")
        if len(parts) == 6 and parts[:3] == ["", "api", "s"] and parts[3] in self.sites:
            site = self.sites[parts[3]]
            if (parts[4], parts[5]) in (
                ("stat", "device"),
                ("stat", "sta"),
                ("stat", "health"),
                ("stat", "sysinfo"),
                ("stat", "rogueap"),
                ("rest", "networkconf"),
                ("rest", "wlanconf"),
            ):
                return self.rows(site[parts[5]])
        return self.refuse(404, "api.err.NotFound")

    def transport(self):
        return httpx.MockTransport(self)


# ---------------------------------------------------------------- real TLS
def certificate(folder, name="unifi.local"):
    """A self-signed certificate like a console's: it names the console, not its IP."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False
        )
        .sign(key, hashes.SHA256())
    )
    folder = Path(folder)
    (folder / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (folder / "key.pem").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    import hashlib

    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


class Server:
    """The simulated console over real HTTPS on 127.0.0.1, one request per connection."""

    def __init__(self, console):
        self.console = console
        self.folder = tempfile.TemporaryDirectory()
        self.pin = certificate(self.folder.name)
        self.handshakes = 0
        self.received = 0

    async def __aenter__(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(
            Path(self.folder.name) / "cert.pem", Path(self.folder.name) / "key.pem"
        )
        self.server = await asyncio.start_server(self.handle, "127.0.0.1", 0, ssl=ctx)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *exc):
        self.server.close()
        await self.server.wait_closed()
        self.folder.cleanup()

    async def handle(self, reader, writer):
        self.handshakes += 1
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
        except (
            asyncio.IncompleteReadError,
            TimeoutError,
            ConnectionError,
            ssl.SSLError,
        ):
            writer.close()
            return
        self.received += 1
        lines = head.decode("latin-1").split("\r\n")
        method, target, _ = lines[0].split(" ", 2)
        headers = dict(line.split(": ", 1) for line in lines[1:] if ": " in line)
        length = int(
            headers.get("Content-Length") or headers.get("content-length") or 0
        )
        body = await reader.readexactly(length) if length else b""
        request = httpx.Request(
            method,
            f"https://127.0.0.1:{self.port}{target}",
            headers=headers,
            content=body,
        )
        response = self.console(request)
        payload = response.content
        writer.write(
            f"HTTP/1.1 {response.status_code} X\r\nContent-Type: {response.headers.get('content-type', 'application/json')}\r\n"
            f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode()
            + payload
        )
        await writer.drain()
        writer.close()


def main():
    """Print what Stratum reads from a simulated console, for a quick lab look."""
    import drivers

    console = Console()
    sample = asyncio.run(
        drivers.UniFi(console.transport()).collect("192.0.2.1", "default", KEY)
    )
    print(json.dumps(sample, indent=2, default=str))


if __name__ == "__main__":
    ipaddress.ip_address("192.0.2.1")
    main()
