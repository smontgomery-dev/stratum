"""A simulated Meraki dashboard for tests and lab checks. Never used in production.

Answers follow the response examples of Meraki's published OpenAPI document
(github.com/meraki/openapi, v1.77.0). One key sees four organizations, as an MSP's
would: a customer with one network, one with two clinics that use the same private
addresses, one that keeps firewall, switches and Wi-Fi in separate networks, and one
with API access turned off. Lists page with a ``Link`` header, a second key sees only
the first organization, and more than ``limit`` requests a second to one organization
are answered with 429, as the real dashboard does.
"""

import json
import re
import secrets
import time
from datetime import UTC, datetime

import httpx

KEY = "lab-dashboard-key"
SMALL_KEY = "lab-key-one-customer"
WRITE_KEY = "lab-key-full-administrator"
HARBOR, LAKESIDE, SUMMIT, MILL = "100001", "100002", "100003", "100004"
ORGANIZATIONS = {
    HARBOR: "Harbor Dental",
    LAKESIDE: "Lakeside Veterinary Group",
    SUMMIT: "Summit Law",
    MILL: "Old Mill Bakery",
}
# id: (organization, name, first octets of its LAN, switches, access points, appliance)
NETWORKS = {
    "L_1001": (HARBOR, "Harbor Dental", "10.10.1", 2, 3, True),
    "L_2001": (LAKESIDE, "North Clinic", "192.168.1", 1, 2, True),
    "L_2002": (LAKESIDE, "South Clinic", "192.168.1", 1, 2, True),
    "N_3001": (SUMMIT, "Summit Law - appliance", "172.16.5", 0, 0, True),
    "N_3002": (SUMMIT, "Summit Law - switch", "172.16.5", 3, 0, False),
    "N_3003": (SUMMIT, "Summit Law - wireless", "172.16.5", 0, 6, False),
    "N_4001": (MILL, "Old Mill Bakery", "10.40.1", 1, 1, True),
}
VLANS = [
    (1, "Office", "1"),
    (20, "Phones", "20"),
    (30, "Cameras", "30"),
    (90, "Guest", "90"),
]
PORT_VLANS = (1, 1, 20, 20, 30, 1, 40, 1)
PEOPLE = ("front-desk", "reception-pc", "printer", "ipad", "phone", "laptop", "camera")


class Dashboard:
    def __init__(self, *, page=None, limit=None, refuse=()):
        self.page = page
        self.limit = limit
        self.refuse = refuse  # Paths (regular expressions) answered with 403.
        self.requests: list = []
        self.recent: dict = {}
        self.networks = dict(NETWORKS)
        self.vlans_off = {"N_3001"}
        self.offline = {"Q2SW-1001-0002"}
        self.no_lan_ip = False  # As a real MX, which reports only its WAN addresses.
        self.unlicensed: set = set()  # Networks without Advanced Security.
        self.syslog: dict = {}
        self.snmp: dict = {}
        self.rules: dict = {}  # network: its outbound rules, without the default one
        self.logs_default = True  # What the default rule of a network starts with.
        self.logs: dict = {}
        self.templates: set = set()
        # Site-to-site VPN: the settings of a network that were written, the non-Meraki
        # peers of an organization, the tags of a network, and the peers that answer.
        self.vpn: dict = {}
        self.peers: dict = {}
        self.tags: dict = {}
        self.reachable: set = set()
        self.no_secrets = False  # Lists the peers without their keys.
        self.spoil = False  # Saves something else than it was asked for.
        self.deny = False  # Refuses to save anything.
        # Keys of the same administrator, the pasted one first, and organizations that do
        # not accept a new key yet.
        self.keys = {k: [k] for k in (KEY, SMALL_KEY, WRITE_KEY)}
        self.waiting: set = set()
        self.now = time.time

    def transport(self):
        return httpx.MockTransport(self.answer)

    # ------------------------------------------------------------- inventory
    def devices(self, organization):
        rows = []
        for uid, (org, name, lan, switches, points, appliance) in self.networks.items():
            if org != organization:
                continue
            digits = uid[2:]
            number = int(digits)
            kinds = [("appliance", "MX", "MX68", 1, "wired-19-1-7")] * appliance
            kinds += [("switch", "SW", "MS130-24P", n + 1, "switch-17-1-4") for n in range(switches)]  # fmt: skip
            kinds += [("wireless", "AP", "MR46", n + 1, "wireless-31-1-6") for n in range(points)]  # fmt: skip
            for kind, code, model, n, firmware in kinds:
                last = {"MX": 1, "SW": 10, "AP": 20}[code] + n - 1
                spot = {"MX": "gateway", "SW": f"switch-{n}", "AP": f"ap-{n}"}[code]
                rows.append(
                    {
                        "name": f"{name.split()[0].lower()}-{spot}",
                        "serial": f"Q2{code}-{digits}-{n:04}",
                        "mac": f"e0:55:3d:{number // 256:02x}:{number % 256:02x}:{last:02x}",
                        "networkId": uid,
                        "productType": kind,
                        "model": model,
                        "lanIp": None
                        if self.no_lan_ip and kind == "appliance"
                        else f"{lan}.{last}",
                        "firmware": firmware,
                        "tags": [],
                    }
                )
        return rows

    def clients(self, uid):
        organization, _, lan, *_ = self.networks[uid]
        devices = [d for d in self.devices(organization) if d["networkId"] == uid]
        rows = []
        for place, d in enumerate(devices):
            if d["serial"] in self.offline:
                continue
            count = {"switch": 6, "wireless": 5, "appliance": 1}[d["productType"]]
            for n in range(count):
                wifi = d["productType"] == "wireless"
                vlan = VLANS[n % 3][0] if not wifi else (90 if n > 2 else 1)
                third = next(v[2] for v in VLANS if v[0] == vlan)
                # Without a matching VLAN, everything is on the network's one LAN.
                subnet = lan if vlan == 1 else f"{lan.rsplit('.', 1)[0]}.{third}"
                rows.append(
                    {
                        "id": f"k{uid}{place}{n}",
                        "mac": f"22:33:{int(uid[2:]) // 256:02x}:{int(uid[2:]) % 256:02x}:{place:02x}:{n:02x}",
                        "ip": f"{subnet}.{50 + place * 10 + n}",
                        "description": f"{PEOPLE[(place + n) % 7]}-{place}{n}",
                        "manufacturer": "Apple" if wifi else "Dell",
                        "os": None,
                        "user": None,
                        "vlan": str(vlan),
                        "ssid": ("Guest" if n > 2 else "Office") if wifi else None,
                        "switchport": None if wifi else str(n + 1),
                        "status": "Offline" if n == 4 else "Online",
                        "recentDeviceSerial": d["serial"],
                        "recentDeviceName": d["name"],
                        "recentDeviceConnection": "Wireless" if wifi else "Wired",
                    }
                )
        return rows

    # --------------------------------------------------------------- answers
    def error(self, status, text, **headers):
        return httpx.Response(status, json={"errors": [text]}, headers=headers)

    def paged(self, request, rows, wrap=False):
        size = min(int(request.url.params.get("perPage", 1000)), self.page or 10**6)
        start = int(request.url.params.get("startingAfter", 0))
        batch, headers = rows[start : start + size], {}
        if start + size < len(rows):
            following = request.url.copy_set_param("startingAfter", str(start + size))
            headers["Link"] = f'<{request.url}>; rel=first, <{following}>; rel="next"'
        left = {"total": len(rows), "remaining": max(0, len(rows) - start - size)}
        body = {"items": batch, "meta": {"counts": {"items": left}}} if wrap else batch
        return httpx.Response(200, json=body, headers=headers)

    def answer(self, request):
        self.requests.append(request)
        writes = request.method == "PUT" and (request.url.path.endswith(("/devices/syslog/servers", "/snmp", "/l3FirewallRules", "/vpn/siteToSiteVpn", "/vpn/thirdPartyVPNPeers")) or re.fullmatch(r"/api/v1/networks/[^/]+", request.url.path))  # fmt: skip
        mine = request.method == "POST" and "/administered/identities/me/api/keys/" in request.url.path  # fmt: skip
        assert request.method == "GET" or writes or mine
        if request.url.host != "api.meraki.com":
            return self.error(401, "Invalid API key")
        key = request.headers.get("authorization", "").removeprefix("Bearer ")
        used = key
        key = next((k for k, own in self.keys.items() if used in own), None)
        if key is None:
            return self.error(401, "Invalid API key")
        seen = [HARBOR] if key == SMALL_KEY else list(ORGANIZATIONS)
        path = request.url.path.removeprefix("/api/v1")
        if any(re.search(p, path) for p in self.refuse):
            return self.error(403, "Access to this resource is forbidden")
        if path.startswith("/administered/identities/me/api/keys"):
            return self.identity(path, self.keys[key])
        if path == "/organizations":
            rows = [
                {"id": o, "name": ORGANIZATIONS[o], "api": {"enabled": o != MILL}}
                for o in seen
            ]
            return self.paged(request, rows)
        found = re.fullmatch(r"/(organizations|networks)/([^/]+)(/.*)?", path)
        if not found:
            return self.error(404, "Not found")
        kind, uid, rest = found[1], found[2], found[3] or ""
        if kind == "networks" and uid not in self.networks:
            return self.error(404, "Not found")
        org = uid if kind == "organizations" else self.networks[uid][0]
        if org not in seen or org == MILL:
            return self.error(404, "Not found")
        if org in self.waiting and used != key:
            return self.error(401, "Invalid API key")
        if self.limit:
            stamp = time.monotonic()
            recent = [t for t in self.recent.get(org, []) if t > stamp - 1]
            self.recent[org] = [*recent, stamp]
            if len(recent) >= self.limit:
                return self.error(429, "Rate limit exceeded", **{"Retry-After": "1"})
        if writes:
            if key != WRITE_KEY:
                return self.error(403, "Access to this resource is forbidden")
            body = json.loads(request.content)
            if self.deny:
                return self.error(400, "Too many rules")
            if kind == "networks" and rest == "":
                assert set(body) == {"tags"} and all(" " not in t for t in body["tags"])
                self.tags[uid] = body["tags"]
                return httpx.Response(200, json={"id": uid, "tags": body["tags"]})
            if rest == "/appliance/vpn/siteToSiteVpn":
                assert body["mode"] in ("none", "hub", "spoke") and all(set(r) == {"localSubnet", "useVpn"} for r in body["subnets"])  # fmt: skip
                assert [r["localSubnet"] for r in body["subnets"]] == [r["localSubnet"] for r in self.lans(uid)]  # fmt: skip
                self.vpn[uid] = body
                return httpx.Response(200, json=body)
            if rest == "/appliance/vpn/thirdPartyVPNPeers":
                rows = body["peers"]
                assert all({"name", "privateSubnets", "secret"} <= set(r) and r["secret"] for r in rows)  # fmt: skip
                assert all("names" not in (r.get("network") or {}) for r in rows)
                if self.spoil:  # another peer loses a network
                    rows = [dict(r, privateSubnets=r["privateSubnets"][:1]) for r in rows]  # fmt: skip
                self.spoil = False
                # As the dashboard: what was not said gets its default.
                self.peers[uid] = [{"peerId": r.get("peerId") or str(8000 + n), "ipsecPoliciesPreset": "custom", "isRouteBased": False, **r} for n, r in enumerate(rows)]  # fmt: skip
                return httpx.Response(200, json={"peers": self.peers[uid]})
            if rest == "/snmp":
                self.snmp[uid] = {"access": "none"} if self.spoil else body
                self.spoil = False
                return httpx.Response(200, json=body)
            if rest == "/appliance/firewall/l3FirewallRules":
                assert all(r["comment"] != "Default rule" for r in body["rules"])
                self.rules[uid] = body["rules"][:-1] if self.spoil else body["rules"]
                self.logs[uid] = body["syslogDefaultRule"]
                self.spoil = False
                return httpx.Response(200, json=body)
            servers = body["servers"]
            self.syslog[uid] = servers[:-1] if self.spoil else servers
            self.spoil = False
            return httpx.Response(200, json={"network": {"id": uid}, **body})
        if kind == "networks":
            return self.network(request, uid, rest)
        return self.organization(request, org, rest)

    def lans(self, uid):
        """The networks of an MX as its VPN settings list them. The guests stay out."""
        lan = self.networks[uid][2]
        if uid in self.vlans_off:
            return [{"localSubnet": f"{lan}.0/24", "useVpn": True}]
        base = lan.rsplit(".", 1)[0]
        return [{"localSubnet": f"{lan if n == 1 else base + '.' + third}.0/24", "useVpn": name != "Guest"} for n, name, third in VLANS]  # fmt: skip

    def identity(self, path, own):
        rest = path.partition("/api/keys")[2]
        if rest == "":
            return httpx.Response(200, json=[{"suffix": k[-4:], "createdAt": "2026-12-01"} for k in own])  # fmt: skip
        if rest == "/generate":
            if len(own) >= 2:
                return self.error(400, "Too many API keys")
            made = "lab-made-" + secrets.token_hex(16)
            own.append(made)
            return httpx.Response(202, json={"key": made})
        gone = next(k for k in own if rest == f"/{k[-4:]}/revoke")
        own.remove(gone)
        return httpx.Response(202)

    def network(self, request, uid, rest):
        _, _, lan, *_, appliance = self.networks[uid]
        if rest == "/clients":
            return self.paged(request, self.clients(uid))
        if rest == "/appliance/vlans" and appliance:
            if uid in self.vlans_off:
                return self.error(400, "VLANs are not enabled for this network")
            base = lan.rsplit(".", 1)[0]
            return httpx.Response(
                200,
                json=[
                    {
                        "id": str(n),
                        "name": name,
                        "subnet": f"{lan if n == 1 else base + '.' + third}.0/24",
                        "applianceIp": f"{lan if n == 1 else base + '.' + third}.1",
                        "dhcpHandling": "Run a DHCP server",
                    }
                    for n, name, third in VLANS
                ],
            )
        if rest == "":
            return httpx.Response(200, json={"id": uid, "tags": self.tags.get(uid, []), "isBoundToConfigTemplate": uid in self.templates})  # fmt: skip
        if rest == "/appliance/vpn/siteToSiteVpn" and appliance:
            return httpx.Response(200, json=self.vpn.get(uid) or {"mode": "hub", "hubs": [], "subnets": self.lans(uid)})  # fmt: skip
        if rest == "/syslogServers":
            return httpx.Response(200, json={"servers": self.syslog.get(uid, [])})
        if rest == "/appliance/firewall/l3FirewallRules" and appliance:
            last = {"comment": "Default rule", "policy": "allow", "protocol": "Any", "srcPort": "Any", "srcCidr": "Any", "destPort": "Any", "destCidr": "Any", "syslogEnabled": self.logs.get(uid, self.logs_default)}  # fmt: skip
            return httpx.Response(200, json={"rules": [*self.rules.get(uid, []), last]})
        if rest == "/snmp":
            return httpx.Response(200, json=self.snmp.get(uid, {"access": "none"}))
        if rest == "/appliance/security/events" and appliance:
            if uid in self.unlicensed:
                return self.error(400, "Advanced Security is not licensed")
            at = lambda ago: datetime.fromtimestamp(self.now() - ago, UTC).isoformat().replace("+00:00", "Z")  # fmt: skip
            alert = {
                "eventType": "IDS Alert",
                "deviceMac": "e0:55:3d:00:00:01",
                "srcIp": "198.51.100.77:34195",
                "destIp": f"{lan}.50:443",
                "protocol": "tcp/ip",
                "priority": "1",
                "blocked": True,
                "message": "SERVER-WEBAPP JBoss JMX console access attempt",
                "signature": "1:21516:9",
            }
            scanned = {
                "eventType": "File Scanned",
                "clientName": "front-desk",
                "clientMac": "10:dd:b1:eb:88:f8",
                "srcIp": f"{lan}.51",
                "destIp": "203.0.113.48",
                "protocol": "http",
                "uri": "http://files.example/setup.exe?token=private",
                "canonicalName": "PUA.Win.Dropper.Example",
                "destinationPort": 80,
                "disposition": "Malicious",
                "action": "Blocked",
            }
            return httpx.Response(
                200,
                json=[
                    alert | {"ts": at(60)},
                    alert | {"ts": at(61)},
                    scanned | {"ts": at(7200)},
                    scanned
                    | {"ts": at(7300), "disposition": "Clean", "action": "Allowed"},
                ],
            )
        if rest == "/appliance/singleLan" and appliance:
            return httpx.Response(
                200, json={"subnet": f"{lan}.0/24", "applianceIp": f"{lan}.1"}
            )
        return self.error(404, "Not found")

    def organization(self, request, org, rest):
        wanted = request.url.params.get_list("networkIds[]")
        devices = [
            d for d in self.devices(org) if not wanted or d["networkId"] in wanted
        ]
        of = lambda kind: [d for d in devices if d["productType"] == kind]
        place = lambda d: {
            "id": d["networkId"],
            "name": self.networks[d["networkId"]][1],
        }
        status = lambda d: "offline" if d["serial"] in self.offline else "online"
        if rest == "":
            return httpx.Response(200, json={"id": org, "name": ORGANIZATIONS[org]})
        if rest == "/networks":
            rows = [
                {
                    "id": uid,
                    "organizationId": org,
                    "name": n[1],
                    "productTypes": [
                        k
                        for k, on in (
                            ("appliance", n[5]),
                            ("switch", n[3]),
                            ("wireless", n[4]),
                        )
                        if on
                    ],
                }
                for uid, n in self.networks.items()
                if n[0] == org
            ]
            if org == SUMMIT:
                # Phones managed by Systems Manager are no network hardware.
                rows.append({"id": "N_3009", "organizationId": org, "name": "Phones", "productTypes": ["systemsManager"]})  # fmt: skip
            return self.paged(request, rows)
        if rest == "/devices":
            return self.paged(request, devices)
        if rest == "/devices/availabilities":
            return self.paged(
                request,
                [
                    {
                        "serial": d["serial"],
                        "status": status(d),
                        "network": {"id": d["networkId"]},
                        "productType": d["productType"],
                    }
                    for d in devices
                ],
            )
        if rest == "/devices/statuses":
            return self.paged(
                request,
                [
                    {
                        "serial": d["serial"],
                        "status": status(d),
                        "lanIp": d["lanIp"],
                        "publicIp": "198.51.100.10",
                        "networkId": d["networkId"],
                    }
                    for d in devices
                ],
            )
        if rest == "/summary/top/networks/byStatus":
            return self.paged(
                request,
                [
                    {
                        "networkId": uid,
                        "name": n[1],
                        "clients": {"counts": {"total": len(self.clients(uid))}},
                    }
                    for uid, n in self.networks.items()
                    if n[0] == org
                ],
            )
        if rest == "/appliance/vpn/thirdPartyVPNPeers":
            rows = self.peers.get(org, [])
            if self.no_secrets:
                rows = [{k: v for k, v in r.items() if k != "secret"} for r in rows]
            return httpx.Response(200, json={"peers": rows})
        if rest == "/appliance/uplink/statuses":
            return self.paged(
                request,
                [
                    {
                        "networkId": d["networkId"],
                        "serial": d["serial"],
                        "highAvailability": {"enabled": False, "role": "primary"},
                        "uplinks": [
                            {
                                "interface": "wan1",
                                "status": "active",
                                "ip": "203.0.113.2",
                                "gateway": "203.0.113.1",
                                "publicIp": "198.51.100.10",
                                "ipAssignedBy": "static",
                            },
                            {"interface": "wan2", "status": "ready", "ip": None},
                        ],
                    }
                    for d in of("appliance")
                ],
            )
        if rest == "/appliance/vpn/statuses":
            rows = []
            for d in of("appliance"):
                others = [
                    {"networkId": u, "networkName": n[1], "reachability": "reachable"}
                    for u, n in self.networks.items()
                    if n[0] == org and n[5] and u != d["networkId"]
                ]
                rows.append(
                    {
                        "networkId": d["networkId"],
                        "deviceSerial": d["serial"],
                        "deviceStatus": status(d),
                        "vpnMode": "hub",
                        "merakiVpnPeers": others,
                        "exportedSubnets": [
                            {"subnet": r["localSubnet"], "name": "lan"}
                            for r in (self.vpn.get(d["networkId"]) or {}).get(
                                "subnets", self.lans(d["networkId"])
                            )
                            if r["useVpn"]
                        ],
                        "thirdPartyVpnPeers": [
                            {
                                "name": "Billing provider",
                                "publicIp": "198.51.100.200",
                                "reachability": "unreachable",
                            },
                            *(
                                {
                                    "name": p["name"],
                                    "publicIp": p.get("publicIp"),
                                    "reachability": "reachable"
                                    if p["name"] in self.reachable
                                    else "unreachable",
                                }
                                for p in self.peers.get(org, [])
                                if set(p.get("networkTags") or ["all"])
                                & {"all", *self.tags.get(d["networkId"], [])}
                            ),
                        ],
                    }
                )
            return self.paged(request, rows)
        if rest == "/devices/syslog/servers/byNetwork":
            rows = [
                {"network": {"id": u}, "servers": s}
                for u, s in self.syslog.items()
                if u in wanted
            ]
            return self.paged(request, rows, wrap=True)
        if rest == "/devices/syslog/servers/roles/byNetwork":
            names = {
                "applianceEventLog": "Appliance Event Log",
                "applianceIpfilter": "Appliance Flows",
                "applianceUrlLog": "Appliance URLs",
                "securityEvents": "Security Events",
                "switchEventLog": "Switch Event Log",
                "wirelessEventLog": "Wireless Event Log",
                "wirelessIpfilter": "Wireless Flows",
                "airMarshalEvents": "Air Marshal Events",
            }
            rows = [
                {
                    "network": {"id": u},
                    "available": [{"name": n, "value": v} for v, n in names.items()],
                }
                for u in wanted
            ]
            return self.paged(request, rows, wrap=True)
        if rest == "/devices/uplinksLossAndLatency":
            return httpx.Response(
                200,
                json=[
                    {
                        "networkId": d["networkId"],
                        "serial": d["serial"],
                        "uplink": "wan1",
                        "ip": "198.51.100.8",
                        "timeSeries": [{"lossPercent": 0.0, "latencyMs": 14.0}],
                    }
                    for d in of("appliance")
                ],
            )
        if rest in ("/switch/ports/statuses/bySwitch", "/switch/ports/bySwitch"):
            live = "statuses" in rest
            rows = []
            for d in of("switch"):
                up = d["serial"] not in self.offline
                ports = []
                for n in range(1, 29):
                    on = up and (n % 3 != 0 or n < 7 or n == 25)
                    ports.append(
                        {
                            "portId": str(n),
                            "enabled": True,
                            "status": "Connected" if on else "Disconnected",
                            "isUplink": n == 25,
                            "errors": [],
                            "warnings": [],
                            "speed": ("10 Gbps" if n > 24 else "1 Gbps") if on else "",
                            "duplex": "full" if on else "",
                            "poe": {"isAllocated": on and n < 9},
                            "securePort": {"active": False},
                        }
                        if live
                        else {
                            "portId": str(n),
                            "name": {25: "Uplink", 1: "Front desk"}.get(n),
                            "enabled": True,
                            "type": "trunk" if n > 20 else "access",
                            "vlan": 1 if n > 20 else PORT_VLANS[n % 8],
                        }
                    )
                rows.append(
                    {
                        "serial": d["serial"],
                        "name": d["name"],
                        "network": place(d),
                        "ports": ports,
                    }
                )
            return self.paged(request, rows, wrap=live)
        if rest == "/switch/ports/topology/discovery/byDevice":
            rows = []
            for d in of("switch"):
                near = [x for x in devices if x["networkId"] == d["networkId"]]
                gateway = [x for x in near if x["productType"] == "appliance"]
                points = [x for x in near if x["productType"] == "wireless"]
                heard = [(25, x) for x in gateway]
                if d["serial"].endswith("0001"):
                    heard += [(n + 1, x) for n, x in enumerate(points)]
                rows.append(
                    {
                        "serial": d["serial"],
                        "network": place(d),
                        "ports": [
                            {
                                "portId": str(n),
                                "cdp": [],
                                "lldp": [
                                    {
                                        "name": "System name",
                                        "value": f"{x['model']} - {x['name']}",
                                    },
                                    {"name": "Chassis ID", "value": x["mac"]},
                                    {"name": "Port ID", "value": "0"},
                                    {
                                        "name": "System capabilities",
                                        "value": "Two-port MAC Relay, WLAN Access Point"
                                        if x["productType"] == "wireless"
                                        else "Bridge, Router",
                                    },
                                    {"name": "Management address", "value": x["lanIp"]},
                                ],
                            }
                            for n, x in heard
                        ],
                    }
                )
            return self.paged(request, rows, wrap=True)
        if rest == "/wireless/ssids/statuses/byDevice":
            rows = []
            for place_, d in enumerate(of("wireless")):
                sets = []
                for number, (name, bands) in enumerate(
                    (("Office", ("2.4", "5")), ("Guest", ("5",)))
                ):
                    for band in bands:
                        sets.append(
                            {
                                "bssid": d["mac"],
                                "ssid": {
                                    "name": name,
                                    "number": number,
                                    "enabled": True,
                                    "advertised": True,
                                },
                                "radio": {
                                    "band": band,
                                    "channel": (1, 6, 11)[place_ % 3]
                                    if band == "2.4"
                                    else (36, 52, 149)[place_ % 3],
                                    "channelWidth": 20 if band == "2.4" else 40,
                                    "power": 15,
                                    "isBroadcasting": True,
                                    "index": "0" if band == "2.4" else "1",
                                },
                            }
                        )
                rows.append(
                    {
                        "serial": d["serial"],
                        "name": d["name"],
                        "network": place(d),
                        "basicServiceSets": sets,
                    }
                )
            return self.paged(request, rows, wrap=True)
        if rest == "/wireless/devices/channelUtilization/byDevice":
            return self.paged(
                request,
                [
                    {
                        "serial": d["serial"],
                        "mac": d["mac"],
                        "network": {"id": d["networkId"]},
                        "byBand": [
                            {"band": "2.4", "total": {"percentage": 41.2}},
                            {"band": "5", "total": {"percentage": 12.7}},
                        ],
                    }
                    for d in of("wireless")
                ],
            )
        if rest == "/assurance/alerts":
            rows = [
                {
                    "id": "a" + d["serial"],
                    "network": place(d),
                    "categoryType": "connectivity",
                    "deviceType": "MR",
                    "type": "ap_became_repeater",
                    "title": "Access point became a repeater",
                    "severity": "warning",
                    "startedAt": "2026-12-24T15:00:00Z",
                    "scope": {"devices": [{"serial": d["serial"]}]},
                }
                for d in devices
                if d["serial"] == "Q2AP-1001-0003"
            ]
            return self.paged(request, rows)
        return self.error(404, "Not found")
