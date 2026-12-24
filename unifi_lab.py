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


def version_tuple(text):
    return tuple(int(n) for n in text.split("."))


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
        self.clients = self._clients(extra_clients)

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
            "radio_table_stats": [
                {"radio": "ng", "cu_total": 74, "cu_self_rx": 3, "cu_self_tx": 5},
                {"radio": "na", "cu_total": 12},
                {"radio": "unknown", "cu_total": 50},
            ],
        },
        {"mac": "bad", "radio_table_stats": None},
    ]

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
        if path.startswith("/proxy/network/api/s/"):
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
        data = {
            "health": self.HEALTH,
            "sta": self.STATIONS,
            "device": self.AIR,
        }.get(name)
        if data is None:
            return httpx.Response(
                404,
                json={"meta": {"rc": "error", "msg": "api.err.NotFound"}, "data": []},
            )
        return httpx.Response(200, json={"meta": {"rc": "ok"}, "data": data})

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
