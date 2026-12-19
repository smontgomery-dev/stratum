"""Syslog and SNMPv3 trap reception at a site connector.

Network devices send to the connector host at their own site, never to the main
Stratum install, so the main install opens no syslog or SNMP ports. The
connector forwards what it receives to the hub inside its existing encrypted
channel (mutual TLS, or the end-to-end tunnel channel), where syslog_intake.py
parses, classifies and stores it.

Listeners (inside the container; compose.connector.yaml publishes them):

- syslog over TLS, RFC 5425, TCP 6514 (recommended). TLS 1.2+, AEAD ciphers
  only. The connector creates its own certificate unless one is provided in
  ``CONNECTOR_SYSLOG_TLS`` (cert.pem, key.pem). With a ``client-ca.pem`` there
  (or ``CONNECTOR_SYSLOG_CLIENT_CA``), devices must present a certificate issued
  by that CA (mutual TLS).
- syslog over UDP, RFC 5426, port 5514 (published as 514). For devices that
  cannot do TLS. Unencrypted: keep it on the management network.
- plain syslog over TCP (RFC 6587) only when ``CONNECTOR_INTAKE`` lists ``tcp``.
- SNMPv3 traps, UDP 5162 (published as 162), authPriv only (snmp_trap.py).
  Credentials come from the hub (entered per site in Stratum) and stay in memory.

Only senders inside the site's MANAGEMENT_CIDRS are accepted. Each sender is
rate limited, and the buffer is bounded so a flood or a long hub outage cannot
exhaust memory. Messages are forwarded as received (at most 8 KiB each).
"""

from __future__ import annotations

import asyncio
import base64
import collections
import datetime
import hashlib
import ipaddress
import json
import logging
import os
import ssl
import time
from functools import partial
from pathlib import Path

try:
    import events
except ImportError:  # pragma: no cover - older installs
    events = None  # type: ignore[assignment]
try:
    import snmp_trap
except ImportError:  # pragma: no cover
    snmp_trap = None  # type: ignore[assignment]

LOG = logging.getLogger("stratum.intake")
MAX_MESSAGE = 8192
BUFFER = 20000
BATCH = 300
RATE = 200  # messages per second per sender, with a burst of 2000
BURST = 2000
MAX_CONNECTIONS = 256
IDLE = 600
PORTS = {"udp": 5514, "tcp": 5515, "tls": 6514, "snmp": 5162, "dhcp": 6767}
# Client DHCP requests copied here by an extra "ip helper-address" on the site's
# gateways. Listen only: nothing is ever answered, so the real DHCP server is
# unaffected. Off unless CONNECTOR_INTAKE names "dhcp". The hub reads the
# hostname, vendor class and option 55 fingerprint from each packet.
DHCP_TAG = "<134>1 - - stratum-dhcp-packet - - - "
DHCP_MAX = 1500


def note(name, message=None, level=logging.INFO, **fields):
    if events is not None:
        events.emit(name, message, **fields)
    else:
        LOG.log(level, "%s %s", message or name, fields)


def enabled() -> set[str]:
    default = "udp,tls,snmp" if os.getenv("CONNECTOR_KIND") == "docker" else ""
    value = os.getenv("CONNECTOR_INTAKE", default)
    return {p.strip().lower() for p in value.split(",") if p.strip().lower() in PORTS}


def configured_ports() -> dict[str, int]:
    """Listening ports from CONNECTOR_INTAKE_PORTS, for example "udp=514,tls=6514,snmp=162".

    Docker maps the standard ports to the defaults above. A native host such as
    the Windows service has no mapping, so it listens on the standard ports.
    """
    ports = {}
    for item in os.getenv("CONNECTOR_INTAKE_PORTS", "").split(","):
        kind, _, number = item.partition("=")
        kind, number = kind.strip().lower(), number.strip()
        if kind in PORTS and number.isdigit() and 0 < int(number) < 65536:
            ports[kind] = int(number)
    return ports


def inside(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if ip.version != 4:
        return False
    from drivers import permitted

    return permitted(str(ip))


class Bucket:
    def __init__(self):
        self.tokens = float(BURST)
        self.at = time.monotonic()

    def take(self) -> bool:
        moment = time.monotonic()
        self.tokens = min(BURST, self.tokens + (moment - self.at) * RATE)
        self.at = moment
        if self.tokens >= 1:
            self.tokens -= 1
            return True
        return False


class Intake:
    def __init__(self, state: Path | None = None, accept=inside):
        self.buffer: collections.deque = collections.deque()
        self.accept = accept
        self.buckets: dict[str, Bucket] = {}
        self.counts: collections.Counter[str] = collections.Counter()
        self.refused: collections.Counter[str] = collections.Counter()
        self.listening: dict[str, int] = {}
        self.failed: dict[str, str] = {}
        self.state = state or Path(os.getenv("CONNECTOR_STATE", "state"))
        self.certificate: str | None = None
        self.mutual = False
        self.servers: list = []
        self.snmp = snmp_trap.Receiver() if snmp_trap else None
        self.snmp_digest: str | None = None
        self.limited_at: dict[str, float] = {}

    # ---------------------------------------------------------- intake

    def admit(self, source: str) -> bool:
        if not self.accept(source):
            self.refused["outside management ranges"] += 1
            return False
        bucket = self.buckets.get(source)
        if bucket is None:
            if len(self.buckets) > 4096:
                self.buckets.clear()
            bucket = self.buckets[source] = Bucket()
        if not bucket.take():
            self.refused["rate limited"] += 1
            if time.monotonic() - self.limited_at.get(source, 0) > 300:
                self.limited_at[source] = time.monotonic()
                note("syslog.rate_limited", source=source, limit=RATE)
            return False
        return True

    def add(self, record: dict):
        if len(self.buffer) >= BUFFER:
            self.buffer.popleft()
            self.refused["buffer full"] += 1
        self.buffer.append(record)
        self.counts[record["transport"]] += 1

    def syslog(self, raw: bytes, source: str, transport: str):
        raw = raw.strip(b"\r\n\x00")
        if not raw or not self.admit(source):
            return
        self.add(
            {
                "source": source,
                "raw": raw[:MAX_MESSAGE].decode("utf-8", "replace"),
                "transport": transport,
                "received": int(time.time()),
            }
        )

    def dhcp(self, data: bytes, source: str):
        """One relayed client request, forwarded whole as a tagged syslog record."""
        # BOOTREQUEST for Ethernet with the DHCP magic cookie; anything else is noise.
        if (
            not 240 <= len(data) <= DHCP_MAX
            or data[0] != 1
            or data[1] != 1
            or data[2] != 6
            or data[236:240] != b"\x63\x82\x53\x63"
        ):
            self.refused["DHCP malformed"] += 1
            return
        if not self.admit(source):
            return
        self.buffer_dhcp(data, source)

    def buffer_dhcp(self, data: bytes, source: str):
        if len(self.buffer) >= BUFFER:
            self.buffer.popleft()
            self.refused["buffer full"] += 1
        self.buffer.append(
            {
                "source": source,
                "raw": DHCP_TAG + base64.b64encode(data).decode("ascii"),
                "transport": "udp",
                "received": int(time.time()),
            }
        )
        self.counts["dhcp"] += 1

    def trap(self, data: bytes, source: str):
        if not self.admit(source):
            return
        if self.snmp is None or self.snmp.credentials is None:
            self.refused["SNMP credentials not set"] += 1
            return
        try:
            trap = self.snmp.decode(data)
        except snmp_trap.Refused as reason:
            self.refused["SNMP " + str(reason)] += 1
            return
        except Exception:  # noqa: BLE001 - malformed input must not stop the listener
            self.refused["SNMP malformed"] += 1
            return
        self.add(
            {
                "source": source,
                "trap": trap,
                "transport": "snmp",
                "received": int(time.time()),
            }
        )

    # ---------------------------------------------------------- hub exchange

    def peek(self, limit=BATCH) -> list:
        """The oldest records, kept until delivered() after the hub's reply."""
        out: list[dict] = []
        size = 0
        for record in self.buffer:
            size += len(record.get("raw") or "") + 400
            if len(out) >= limit or size > 2_000_000:
                break
            out.append(record)
        return out

    def delivered(self, count: int):
        for _ in range(min(count, len(self.buffer))):
            self.buffer.popleft()

    def configure_snmp(self, data):
        """Credentials from the hub: a dict, or {} to clear. Never logged."""
        if self.snmp is None or data is None:
            return
        digest = data.pop("digest", None) if isinstance(data, dict) else None
        try:
            self.snmp.credentials = snmp_trap.Credentials.load(data or None)
        except (ValueError, KeyError, TypeError):
            self.snmp.credentials = None
            self.failed["snmp"] = "Unsupported SNMPv3 settings"
        else:
            self.failed.pop("snmp", None)
        self.snmp_digest = digest

    def status(self) -> dict:
        return {
            "listening": self.listening,
            "failed": self.failed,
            "received": dict(self.counts),
            "refused": dict(self.refused.most_common(12)),
            "buffered": len(self.buffer),
            "certificate": self.certificate,
            "mutual_tls": self.mutual,
            "snmp": bool(self.snmp and self.snmp.credentials),
        }

    # ---------------------------------------------------------- listeners

    def tls_context(self) -> ssl.SSLContext:
        operator = Path(os.getenv("CONNECTOR_SYSLOG_TLS", "") or "/nonexistent")
        cert, key = operator / "cert.pem", operator / "key.pem"
        if not (cert.is_file() and key.is_file()):
            # No operator certificate: the connector's own, kept in its state folder.
            folder = self.state / "syslog-tls"
            cert, key = folder / "cert.pem", folder / "key.pem"
            if not (cert.is_file() and key.is_file()):
                folder.mkdir(parents=True, exist_ok=True)
                make_certificate(cert, key)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20")
        context.options |= ssl.OP_NO_COMPRESSION | ssl.OP_NO_RENEGOTIATION
        context.load_cert_chain(cert, key)
        client_ca = os.getenv("CONNECTOR_SYSLOG_CLIENT_CA", "") or str(
            operator / "client-ca.pem"
        )
        if Path(client_ca).is_file():
            context.load_verify_locations(client_ca)
            context.verify_mode = ssl.CERT_REQUIRED
            self.mutual = True
        self.certificate = cert.read_text()
        return context

    async def start(
        self, kinds: set[str] | None = None, host: str = "0.0.0.0", ports=None
    ):
        kinds = enabled() if kinds is None else kinds
        ports = {**PORTS, **configured_ports(), **(ports or {})}
        loop = asyncio.get_running_loop()
        gate = asyncio.Semaphore(MAX_CONNECTIONS)
        for kind in sorted(kinds):
            try:
                if kind in ("udp", "snmp", "dhcp"):
                    transport, _ = await loop.create_datagram_endpoint(
                        partial(Datagram, self, kind), local_addr=(host, ports[kind])
                    )
                    self.servers.append(transport)
                    port = transport.get_extra_info("sockname")[1]
                else:
                    context = self.tls_context() if kind == "tls" else None
                    server = await asyncio.start_server(
                        partial(self.stream, kind=kind, gate=gate),
                        host,
                        ports[kind],
                        ssl=context,
                        ssl_handshake_timeout=10 if context else None,
                    )
                    self.servers.append(server)
                    port = server.sockets[0].getsockname()[1]
                self.listening[kind] = port
                note("syslog.listener.started", transport=kind, port=port)
                if kind in ("udp", "tcp"):
                    note(
                        "system.insecure_transport",
                        "Plain syslog accepted. Prefer TLS (6514) where devices support it.",
                        transport=kind,
                    )
            except (OSError, ssl.SSLError, ValueError) as exc:
                self.failed[kind] = type(exc).__name__
                note(
                    "syslog.listener.failed",
                    transport=kind,
                    port=ports[kind],
                    error=type(exc).__name__,
                )
        return self

    async def stream(self, reader, writer, kind, gate):
        peer = writer.get_extra_info("peername") or ("", 0)
        source = str(peer[0])
        if not self.accept(source):
            self.refused["outside management ranges"] += 1
            writer.close()
            return
        if gate.locked():
            self.refused["too many connections"] += 1
            writer.close()
            return
        async with gate:
            try:
                await self.frames(reader, source, kind)
            except (
                TimeoutError,
                ConnectionError,
                ssl.SSLError,
                asyncio.IncompleteReadError,
                asyncio.LimitOverrunError,
                ValueError,
            ):
                pass
            finally:
                writer.close()

    async def frames(self, reader, source, kind):
        """RFC 6587/5425 octet counting, or newline-delimited frames."""
        while True:
            first = await asyncio.wait_for(reader.read(1), IDLE)
            if not first:
                return
            if first.isdigit():
                digits = first + await asyncio.wait_for(reader.readuntil(b" "), IDLE)
                size = int(digits[:-1])
                if size <= 0 or size > MAX_MESSAGE * 8:
                    raise ValueError("frame size")
                data = await asyncio.wait_for(reader.readexactly(size), IDLE)
            else:
                rest = await asyncio.wait_for(reader.readuntil(b"\n"), IDLE)
                data = first + rest
            self.syslog(data, source, kind)

    def close(self):
        for server in self.servers:
            server.close()
        self.servers.clear()


class Datagram(asyncio.DatagramProtocol):
    def __init__(self, intake: Intake, kind: str):
        self.intake = intake
        self.kind = kind

    def datagram_received(self, data, addr):
        if self.kind == "snmp":
            self.intake.trap(data, str(addr[0]))
        elif self.kind == "dhcp":
            self.intake.dhcp(data, str(addr[0]))
        else:
            self.intake.syslog(data, str(addr[0]), "udp")


def make_certificate(cert_path: Path, key_path: Path):
    """A self-signed ECDSA certificate for the site's syslog TLS listener."""
    import socket

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = os.getenv("CONNECTOR_SYSLOG_NAME") or socket.gethostname() or "stratum-site"
    names: list[x509.GeneralName] = [x509.DNSName(name)]
    for item in os.getenv("CONNECTOR_SYSLOG_ADDRESSES", "").split(","):
        try:
            names.append(x509.IPAddress(ipaddress.ip_address(item.strip())))
        except ValueError:
            pass
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name[:64])])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=825))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    key_path.chmod(0o600)
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def digest(config: dict | None) -> str:
    return hashlib.sha256(
        json.dumps(config or {}, sort_keys=True).encode()
    ).hexdigest()[:32]
