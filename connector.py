"""Outbound-only site service. No listener or database.

Nothing here signs in to a device. The server does that itself, through connections
this service opens for it inside the site's management networks (relay_link, and the
relay in connector_link.py). They carry HTTPS and SSH that end on the server, so a
device password is never on this computer.
"""

import asyncio
import importlib
import json
import logging
import os
import random
import re
import secrets
import shutil
import signal
import socket
import ssl
import sys
import threading
import time
import weakref
from contextlib import AsyncExitStack, asynccontextmanager, suppress
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

from websockets.asyncio.client import connect
from websockets.exceptions import (
    ConnectionClosed,
    InvalidStatus,
    WebSocketException,
)

try:
    import events
except ImportError:  # older installs keep plain logging
    events = None  # type: ignore[assignment]
try:
    import site_receiver
except ImportError:  # installs from before syslog intake; the hub copes without it
    site_receiver = None  # type: ignore[assignment]
try:
    import dhcp_role
except ImportError:  # installs from before the DHCP/DNS agent link
    dhcp_role = None  # type: ignore[assignment]
try:
    import site_probe
except ImportError:  # installs from before connection quality measurements
    site_probe = None  # type: ignore[assignment]
try:
    import flow_collector
except ImportError:  # installs from before flow analysis
    flow_collector = None  # type: ignore[assignment]
try:
    import decoy
except ImportError:  # installs from before decoys
    decoy = None  # type: ignore[assignment]
try:
    import dns_block
except ImportError:  # installed code: its first update brings it
    dns_block = None  # type: ignore[assignment]
try:
    import feed_serve
except ImportError:  # installed code: its first update brings it
    feed_serve = None  # type: ignore[assignment]
try:
    import packet_probe
except ImportError:  # installs from before packet capture
    packet_probe = None  # type: ignore[assignment]
try:
    import lan_watch
except ImportError:  # installs from before it; the first update brings it
    lan_watch = None  # type: ignore[assignment]
try:
    import ping_probe
except ImportError:  # installs from before ping tests
    ping_probe = None  # type: ignore[assignment]
try:
    import radius_collector
except ImportError:  # installs from before the Authentication pages
    radius_collector = None  # type: ignore[assignment]
try:
    import outer_update
except ImportError:  # releases from before the outer install updated itself
    outer_update = None
try:
    import outer_linux
except ImportError:  # only the Linux service install has it
    outer_linux = None  # type: ignore[assignment]
try:
    import synthetic_probe
except ImportError:  # installs from before synthetic monitoring
    synthetic_probe = None  # type: ignore[assignment]
try:
    import site_scan_probe
except ImportError:  # installs from before security scans, until their first update
    site_scan_probe = None  # type: ignore[assignment]
try:
    import wan_speed
except ImportError:  # installs from before speed tests
    wan_speed = None  # type: ignore[assignment]
try:
    import log_spool
except ImportError:  # installs from before logs were kept on disk
    log_spool = None  # type: ignore[assignment]
try:
    import box_health
except ImportError:  # installs from before the computer's own health
    box_health = None  # type: ignore[assignment]
try:
    import site_box
except ImportError:  # installs from before the managed box
    site_box = None  # type: ignore[assignment]
import connector_link
from connector_link import (
    PATH,
    WIRE_LOG,
    TunnelRefused,
    access_headers,
    public_context,
    tls,
    tunnel_client,
    tunnel_mode,
)
from drivers import permitted

# Its own log and restarts are in there too. Installed code gets them with its first update.
site_self = site_box if hasattr(site_box, "Journal") else None

PERIOD = 1.5
PORT = 443
# A packet capture on this computer (packet_probe.TIMEOUT plus packing the file).
CAPTURE_LIMIT = 230
# Hub replies stay small, except a signed code update (compressed, about 100 KiB).
MAX_REPLY = 2 * 1024 * 1024
# A staged release is confirmed after this many exchanges with the hub, and once every
# listener that worked before the update works again (BEFORE, in the state folder).
CONFIRM_AFTER = 3
BEFORE = "before-update.json"
# The launcher's writable state folder (Docker /state, Windows Site\\updates,
# native CONNECTOR_STATE), or None when run without the launcher.
STATE: dict = {"path": None}


def device_trust():
    """The device certificates and SSH host keys an administrator once put on this
    computer. The server takes them over a single time (site_relay.py): from then on
    it decides which devices to trust, and this computer has no say in it."""
    found = {}
    for key, name in (("ca", "DEVICE_CA"), ("hosts", "DEVICE_KNOWN_HOSTS")):
        path = os.getenv(name) or (os.getenv("NX_CA") if key == "ca" else None)
        with suppress(OSError, ValueError):
            if path and Path(path).stat().st_size <= connector_link.TRUST_LIMIT:
                found[key] = Path(path).read_text(encoding="utf-8")
    # Also when empty, so the server knows there is nothing to take over.
    return found or {"ca": ""}


async def relay_link(host, port, folder, state, edge):
    """Keep the relay's own connection to the hub open beside the exchange."""
    delay = 1
    log, trouble = logging.getLogger(__name__), None
    while True:
        await edge.ready.wait()
        try:
            ident = connector_link.active_identity(folder, state)
            async with outbound(host, port, context_for(ident), ident) as ws:
                await ws.send(connector_link.RELAY)
                if await asyncio.wait_for(ws.recv(), 8) != connector_link.RELAY:
                    raise PermissionError()
                delay = 1
                trouble = None
                log.info("The connection for device traffic is open.")
                await edge.serve(ws)
        except Exception as exc:  # noqa: BLE001 - tried again; the exchange reports why
            # Said once, not with every try.
            if type(exc).__name__ != trouble:
                trouble = type(exc).__name__
                log.warning(
                    "The connection for device traffic is closed (%s). Trying again.",
                    trouble,
                )
        await asyncio.sleep(delay + random.random())
        delay = min(30, delay * 2)


# The outer install (outer_update.py): this computer's own, and one that is handed
# on to a DHCP/DNS agent of the site. Made in run(); None without the launcher.
OUTER: dict = {"own": None, "agents": None, "tasks": {}}


async def outer_fetch(host, port, context, folder, courier):
    """Download an offered outer install from the hub, going on where it stopped."""
    trouble = "The update could not be downloaded from Stratum. It is tried again."
    for attempt in range(5):
        if attempt:
            await asyncio.sleep(30 * attempt)
        try:
            partial, offset = await asyncio.to_thread(courier.prepare)
            size = courier.entry["size"]
            if partial is not None and offset < size:
                async with outbound(host, port, context, folder) as ws:
                    await ws.send(f"outer:{courier.entry['sha256']}:{offset}")
                    header = json.loads(await asyncio.wait_for(ws.recv(), 15))
                    if header.get("size") != size or header.get("offset") != offset:
                        raise OSError(trouble)
                    with partial.open("ab") as out:
                        while True:
                            frame = await asyncio.wait_for(ws.recv(), 120)
                            if isinstance(frame, str):
                                break
                            offset += len(frame)
                            if offset > size:
                                raise OSError(trouble)
                            out.write(frame)
            await asyncio.to_thread(courier.finish, partial)
            return
        except (OSError, ValueError, TimeoutError, WebSocketException) as problem:
            if type(problem) is OSError and problem.args and len(problem.args) == 1:
                trouble = str(problem)
    courier.drop(trouble)


def outer_start(host, port, context, folder, which, offer, name=None):
    courier, task = OUTER[which], OUTER["tasks"].get(which)
    if courier is None or not isinstance(offer, dict):
        return
    if task is not None and not task.done():
        return
    if courier.apply(offer, name):
        OUTER["tasks"][which] = asyncio.create_task(
            outer_fetch(host, port, context, folder, courier)
        )


# The download of detection rules, one at a time (packet_probe.Engine).
RULES: dict = {"task": None, "after": 0.0}


async def rules_fetch(host, port, context, folder, rules):
    """Download the detection rules that the site settings name."""
    data = bytearray()
    try:
        async with outbound(host, port, context, folder) as ws:
            await ws.send("rules:" + rules["sha256"])
            header = json.loads(await asyncio.wait_for(ws.recv(), 15))
            if header.get("size") != rules["size"]:
                raise ValueError()
            while isinstance(frame := await asyncio.wait_for(ws.recv(), 120), bytes):
                data += frame
                if len(data) > rules["size"]:
                    raise ValueError()
        await asyncio.to_thread(DECRYPTED.store, rules, bytes(data))
    except (OSError, ValueError, TimeoutError, WebSocketException) as problem:
        # A plain line: a new event would change events.py, and with it the installers.
        logging.getLogger(__name__).warning(
            "The detection rules could not be downloaded (%s). Trying again.",
            type(problem).__name__,
        )


async def rules_start(host, port, context, folder):
    task = RULES["task"]
    if DECRYPTED is None or time.monotonic() < RULES["after"]:
        return
    if task is not None and not task.done():
        return
    RULES["after"] = time.monotonic() + 60
    if rules := await asyncio.to_thread(DECRYPTED.missing):
        RULES["task"] = asyncio.create_task(
            rules_fetch(host, port, context, folder, rules)
        )


# The download of threat lists for this site's firewalls (feed_serve.py) and for its DNS
# (dns_block.py), one at a time.
LISTS: dict = {"task": None, "after": 0.0}


async def lists_fetch(host, port, context, folder):
    """Download every list that the site settings name and this connector lacks."""
    for holder in (DNS, FEEDS):
        if holder is not None:
            await lists_for(holder, host, port, context, folder)


async def lists_for(holder, host, port, context, folder):
    try:
        while wanted := holder.missing():
            name, item = wanted
            data = bytearray()
            async with outbound(host, port, context, folder) as ws:
                await ws.send("feeds:" + item["sha256"])
                header = json.loads(await asyncio.wait_for(ws.recv(), 30))
                if header.get("size") != item["size"]:
                    raise ValueError()
                while isinstance(
                    frame := await asyncio.wait_for(ws.recv(), 120), bytes
                ):
                    data += frame
                    if len(data) > item["size"]:
                        raise ValueError()
            stored = await asyncio.to_thread(holder.store, name, item, bytes(data))
            holder.use(name, item, stored)
    except (
        OSError,
        ValueError,
        TimeoutError,
        PermissionError,
        WebSocketException,
    ) as problem:
        holder.failed(type(problem).__name__)
        logging.getLogger(__name__).warning(
            "A threat list for the site could not be downloaded (%s). The copy "
            "from before stays in use. Trying again.",
            type(problem).__name__,
        )


def lists_start(host, port, context, folder):
    task = LISTS["task"]
    if time.monotonic() < LISTS["after"]:
        return
    if task is not None and not task.done():
        return
    if any(x is not None and x.missing() for x in (DNS, FEEDS)):
        LISTS["after"] = time.monotonic() + 60
        LISTS["task"] = asyncio.create_task(lists_fetch(host, port, context, folder))


# Internet speed tests (speedtests.py on the server): one at a time, in threads.
SPEED = wan_speed.Runner() if wan_speed is not None else None


async def capture(job):
    """A packet capture on this computer's own network card (packet_captures.py)."""
    if packet_probe is None or job.get("source") != "connector":
        return {"id": job["id"], "result": {"code": "unsupported"}}
    return {"id": job["id"], "result": await packet_probe.run_capture(job)}


def expire(pending, kind, reference):
    # A prolonged outage must not retain site observations indefinitely.
    task = pending.get(kind)
    if task and task is reference():
        task.cancel()
        del pending[kind]


def proxy_address():
    """An HTTP proxy the site must use to reach the internet (CONNECTOR_PROXY),
    for example http://proxy.example.net:3128. Off unless set."""
    value = os.getenv("CONNECTOR_PROXY", "").strip()
    if not value:
        return None
    if not re.fullmatch(r"https?://[^\s/@]+(:\d{1,5})?/?", value):
        # A user name and password in it would be a credential kept at the site.
        raise ValueError("Set CONNECTOR_PROXY to http://HOST:PORT, without a password")
    return value


LAN = {"for": None, "at": 0.0, "address": None}


def _routed(networks):
    """The IPv4 address this computer would send from to each of the site's networks.
    A UDP socket is only aimed, never used: nothing leaves this computer."""
    found = []
    for item in networks.split(","):
        try:
            network = IPv4Network(item.strip())
        except ValueError:
            continue
        target = str(network.network_address + (1 if network.num_addresses > 2 else 0))
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                probe.connect((target, 9))
                found.append(probe.getsockname()[0])
        except OSError:
            continue
    return found


def lan_address(ws):
    """This connector's IPv4 address on the site network, or None.

    CONNECTOR_LAN_ADDRESS wins (a container on a bridge network sets its host's
    address). Else the address of the socket to the hub, which sits under the signed
    channel when there is one (tunnel, or a key in a TPM). That one is no use when
    the hub is reached over IPv6: then, and whenever it is outside the site's
    networks, the address this computer reaches those networks from."""
    fixed = os.getenv("CONNECTOR_LAN_ADDRESS", "").strip()
    if fixed:
        return fixed if ":" not in fixed else None
    local = getattr(ws, "local_address", None) or getattr(
        getattr(ws, "link", None), "local_address", None
    )
    own = (
        local[0]
        if local and isinstance(local[0], str) and ":" not in local[0]
        else None
    )
    networks = os.getenv("MANAGEMENT_CIDRS", "")

    def inside(address):
        for item in networks.split(","):
            with suppress(ValueError):
                if IPv4Address(address) in IPv4Network(item.strip()):
                    return True
        return False

    if own and inside(own):
        return own
    key, t = (networks, own), time.monotonic()
    if LAN["for"] != key or t - LAN["at"] > 60:
        routed = _routed(networks)
        best = next((a for a in routed if inside(a)), None)
        LAN.update(
            {"for": key, "at": t, "address": best or own or next(iter(routed), None)}
        )
    return LAN["address"]


@asynccontextmanager
async def outbound(host, port, context, folder=None):
    """Try the next routed proxy only before a direct session is established."""
    if tunnel_mode() or proxy_address():
        async with _dial(host, host, port, context, folder) as ws:
            yield ws
        return
    records = await asyncio.get_running_loop().getaddrinfo(
        host, port, type=socket.SOCK_STREAM
    )
    addresses = list(dict.fromkeys(record[4][0] for record in records))
    if not addresses:
        raise OSError("No Stratum Relay endpoint")
    async with AsyncExitStack() as stack:
        for i, address in enumerate(addresses):
            try:
                ws = await stack.enter_async_context(
                    _dial(host, address, port, context, folder)
                )
                break
            except ssl.SSLCertVerificationError:
                raise
            except (OSError, WebSocketException):
                if i == len(addresses) - 1:
                    raise
        # Never replay pairing, polling or a job after yielding the session.
        yield ws


@asynccontextmanager
async def _dial(host, address, port, context, folder):
    """The hub link. Direct: mutual TLS. Tunnel: public TLS to the proxy, then the
    end-to-end channel from connector_link, so the proxy only relays ciphertext.

    Through an HTTP proxy (CONNECTOR_PROXY) the proxy only sees a CONNECT to the
    hub's name; TLS and the channel run end to end through it."""
    proxy = proxy_address()
    options = {
        "ssl": context,
        "server_hostname": host,
        "compression": None,
        "logger": WIRE_LOG,
        "open_timeout": 15 if proxy else 10,
        "close_timeout": 3,
        "max_size": MAX_REPLY,
        # Cloudflare closes idle WebSockets; the exchange runs every 1.5 s and the
        # pings keep console and download streams alive between frames. They also
        # find a path that went silent, within 25 seconds, while the hub may take
        # longer than that over an answer (REPLY_SECONDS).
        "ping_interval": 10,
        "ping_timeout": 15,
        "user_agent_header": "StratumConnector",
        "additional_headers": access_headers() if tunnel_mode() else None,
    }
    sock = None
    if proxy:
        options["proxy"] = proxy
    else:
        # A preconnected socket fixes the destination, including during HTTP redirects.
        sock = await asyncio.to_thread(socket.create_connection, (address, port), 8)
        sock.setblocking(False)
        options.update(sock=sock, proxy=None)
    try:
        async with connect(f"wss://{host}:{port}{PATH}", **options) as ws:
            if connector_link.channel_mode(folder):
                # Through a tunnel, or with a key in the TPM or Windows key storage:
                # the site signs inside the channel instead of in TLS.
                secured, _ = await tunnel_client(ws, host, "site", folder=folder)
                yield secured
            else:
                yield ws
    finally:
        if sock is not None:
            sock.close()


def refusal(error):
    """What a refused WebSocket upgrade means, in words an operator can act on.

    Through Cloudflare the hub never sees the request when the edge blocks it,
    so the response headers tell which part of Cloudflare answered."""
    response = getattr(error, "response", None)
    status = getattr(response, "status_code", None)
    headers = getattr(response, "headers", None) or {}

    def header(name):
        try:
            return str(headers.get(name) or "").lower()
        except Exception:  # noqa: BLE001 - a malformed response is just unknown
            return ""

    cloudflare = bool(header("cf-ray")) or header("server") == "cloudflare"
    if header("cf-mitigated") == "challenge" or (cloudflare and status == 403):
        return (
            "cloudflare-blocked",
            (
                "Cloudflare blocked the Stratum Relay (Bot Fight Mode, a WAF rule or an "
                "Access policy). Skip them for the path /stratum/ on the tunnel hostname."
            ),
        )
    if cloudflare and status in (502, 503, 504, 520, 521, 522, 523, 524, 530):
        return (
            "cloudflare-origin",
            (
                "Cloudflare could not reach Stratum. Check that cloudflared is running "
                "and its public hostname points at api:8000."
            ),
        )
    if status == 404:
        return (
            "no-connector-path",
            (
                "The hub address answered without the Stratum Relay path. Turn on tunnel "
                "mode on the server (./stratumctl set-tunnel) or check the address."
            ),
        )
    if status in (401, 403):
        return (
            "refused",
            (
                "A proxy in front of the hub refused the Stratum Relay. If Cloudflare "
                "Access protects the hostname, bypass it for /stratum/."
            ),
        )
    return ("unexpected", f"The hub address answered HTTP {status}.")


def context_for(folder):
    if tunnel_mode():
        # The proxy's public certificate. The hub is checked inside the channel.
        return public_context()
    if connector_link.protected(folder):
        # The hub is checked against its CA by TLS. A protected key cannot be a
        # TLS client certificate, so this site proves it inside the channel.
        return connector_link.hub_context(folder)
    return tls(folder, server=False)


async def probe(host, folder):
    """Verify mutual trust and protocol without registering or claiming a job."""
    async with outbound(host, PORT, context_for(folder), folder) as ws:
        await ws.send("probe")
        if await asyncio.wait_for(ws.recv(), 8) != "ready":
            raise PermissionError()


ROLES = {"active": "connected", "standby": "standby"}


# How often (exchanges) the site reports its syslog/SNMP listener status.
INTAKE_STATUS_EVERY = 40
# How often it reports the network cards it can capture packets on.
CAPTURE_STATUS_EVERY = 40


class Rotated(Exception):
    """A new certificate is stored. Reconnect with it now."""


class Rekey(Exception):
    """The hub ended the session on schedule. Reconnect at once, quietly."""


class StartAgain(Exception):
    """An administrator asked for a restart, and nothing is under way any more."""


# Site settings the hub sends (networks, firewalls), applied without a restart.
CONFIG: dict = {"digest": None, "firewalls": set(), "ports": None, "seal": None}
# Logs on this computer's disk while the hub is away, and how the computer is doing.
# Both start in run(), where the launcher keeps a state folder.
KEPT: dict = {"spool": None, "box": None}
# This connector's own log, and starting it again when Stratum asks (site_box.py).
SELF: dict = {"log": None, "power": None}
# Once-a-second pings of this site's internet connection, when the hub asks for them.
PROBER = site_probe.Prober() if site_probe else None
# NetFlow and sFlow from this site's devices, when the hub turned it on.
FLOWS = flow_collector.Collector() if flow_collector else None
# The decrypted copy of traffic a firewall sends to a network card of this computer,
# read where the hub names the card (packet_probe.Observer). Older installs have none.
DECRYPTED = getattr(packet_probe, "Mirror", lambda: None)()
# DHCP servers, ARP and switches on the network of this computer (lan_watch.py).
WATCH = lan_watch.Watch() if lan_watch and hasattr(packet_probe, "lan") else None
# What arrives on each listener of this connector.
ACTIVITY = getattr(site_receiver, "ACTIVITY", None)
# DNS, web, application and call quality checks the hub asks for.
SYNTHETICS = synthetic_probe.Runner(permitted) if synthetic_probe else None
# Ping tests (pings.py on the server): one at a time, in a thread.
PINGS = ping_probe.Runner(permitted) if ping_probe else None
# Security scans (site_scans.py on the server): one at a time, in a thread.
SCANS = site_scan_probe.Runner(permitted) if site_scan_probe else None
# Fake services beside this connector, in processes of their own (decoy.py).
DECOYS = decoy.Link() if decoy else None
# Threat lists that this site's firewalls read from this connector (feed_serve.py).
FEEDS = feed_serve.Server() if feed_serve else None
# DNS for this site beside this connector, in a process of its own (dns_block.py).
DNS = dns_block.Link() if dns_block else None
# The relay's own page for the site it stands in, on TCP 447 (feed_serve.Page). It
# listens once the hub turned it on. A feed_serve from before it has none.
WEB = feed_serve.Page() if feed_serve and hasattr(feed_serve, "Page") else None
# What the page shows about the link: its state in one word, and the last trouble.
LINK: dict = {"state": "starting", "trouble": "", "watch": None}
# RADIUS accounting from this site's servers and switches, and checks of its RADIUS
# servers. Its settings hold a shared secret: they are kept in memory only.
RADIUS = radius_collector.Collector() if radius_collector else None
# What guards this computer, and credentials an earlier setup left on it.
BOX = site_box.Box() if site_box else None
CONFIG_FILE = "site-config.json"
# Firewalls log every connection: they get a far larger share of the intake.
FIREWALL_RATE = 2000
FIREWALL_BURST = 20000
FIREWALL_BATCH = 2000


def _networks(value):
    """Pushed management networks, checked like MANAGEMENT_CIDRS."""
    if not isinstance(value, str) or len(value) > 4096:
        raise ValueError()
    networks = [IPv4Network(n.strip()) for n in value.split(",") if n.strip()]
    if not networks or any(n.prefixlen < 8 for n in networks):
        raise ValueError()
    return ",".join(map(str, networks))


def apply_config(data, intake=None, save=True):
    """Apply settings from the hub. Only what is listed here can change; anything
    else in the message is ignored. Bad values leave the current settings."""
    if not isinstance(data, dict):
        return False
    digest = data.get("digest")
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        return False
    try:
        networks = _networks(data.get("networks"))
        listed = data.get("firewalls") or []
        if not isinstance(listed, list) or len(listed) > 64:
            return False
        if not all(isinstance(a, str) for a in listed):
            return False
        hosts = [IPv4Network(a) for a in listed]
        if any(h.prefixlen != 32 for h in hosts):
            return False
        firewalls = {str(h.network_address) for h in hosts}
    except ValueError:
        return False
    pings = data.get("probe")
    if PROBER is not None:
        try:
            PROBER.configure(site_probe.settings(pings))
        except (ValueError, TypeError):
            pings = None  # bad ping settings never hold back the others
            PROBER.configure(None)
    os.environ["MANAGEMENT_CIDRS"] = networks
    flows = data.get("flows")
    if FLOWS is not None:
        # After the networks: they decide who may send.
        try:
            FLOWS.configure(flow_collector.settings(flows))
        except ValueError:
            flows = None
            FLOWS.configure(None)
    checks = data.get("synthetics")
    if SYNTHETICS is not None:
        # Also after the networks: private addresses are checked against them.
        try:
            SYNTHETICS.configure(synthetic_probe.settings(checks))
        except (ValueError, TypeError):
            checks = None
            SYNTHETICS.configure(None)
    copied = data.get("decrypted")
    if DECRYPTED is not None:
        try:
            rules = DECRYPTED.detection(copied)
            if STATE["path"]:
                DECRYPTED.folder = str(Path(STATE["path"]) / "rules")
            calls = isinstance(copied, dict) and copied.get("calls") is True
            DECRYPTED.configure(DECRYPTED.settings(copied), rules, calls=calls)
        except ValueError:
            copied = None
            DECRYPTED.configure(None)
    watched = data.get("watch")
    if WATCH is not None:
        try:
            WATCH.configure(lan_watch.settings(watched))
        except (ValueError, TypeError):
            watched = None
            WATCH.configure(None)
    baits = data.get("decoys")
    if DECOYS is not None:
        try:
            DECOYS.configure(decoy.settings(baits))
        except (ValueError, TypeError):
            baits = None
            DECOYS.configure(None)
    feeds = data.get("feeds")
    if FEEDS is not None:
        FEEDS.place(STATE["path"])
        try:
            FEEDS.configure(feed_serve.settings(feeds))
        except (ValueError, TypeError):
            feeds = None  # what is served stays as it was
    page = data.get("web")
    if WEB is not None:
        try:
            WEB.configure(feed_serve.page_settings(page))
        except (ValueError, TypeError):
            page = None  # the page stays as it was
    # Only when the hub says something about it, and never off because of a mistake: the
    # site's clients may depend on it.
    names = {"dns": data["dns"]} if "dns" in data else {}
    if DNS is not None and names:
        try:
            DNS.configure(dns_block.settings(names["dns"]))
        except (ValueError, TypeError):
            names = {}
    # Syslog and trap ports set in the console. None: this computer's own setting.
    ports = data.get("ports")
    if not isinstance(ports, dict):
        ports = None
    # The server's public key for what is sealed at the site (sealed.py). The box
    # guard on the host reads it from the saved settings (box_guard.py).
    seal = data.get("seal")
    if not isinstance(seal, str) or not re.fullmatch(
        r"v1\.[A-Za-z0-9+/=_-]{40,64}\.[A-Za-z0-9_-]{1,64}", seal
    ):
        seal = None
    CONFIG.update(digest=digest, firewalls=firewalls, ports=ports, seal=seal)
    if intake is not None:
        tune_intake(intake)
        if hasattr(intake, "request_ports"):
            intake.request_ports(ports)
    if save and STATE["path"]:
        with suppress(OSError):
            target = Path(STATE["path"]) / CONFIG_FILE
            temporary = target.with_name("." + CONFIG_FILE + ".tmp")
            temporary.write_text(
                json.dumps(
                    {
                        "digest": digest,
                        "networks": networks,
                        "firewalls": sorted(firewalls),
                        "probe": pings,
                        "ports": ports,
                        "flows": flows,
                        "synthetics": checks,
                        "decrypted": copied,
                        "seal": seal,
                        "watch": watched,
                        "decoys": baits,
                        "feeds": feeds,
                        "web": page,
                        **names,
                    }
                ),
                encoding="utf-8",
            )
            os.replace(temporary, target)
    return True


def load_config():
    """The last settings the hub sent, so a restart without the hub keeps them."""
    if not STATE["path"]:
        return
    with suppress(OSError, ValueError):
        saved = json.loads((Path(STATE["path"]) / CONFIG_FILE).read_text("utf-8"))
        kept = {
            "ports",
            "flows",
            "synthetics",
            "decrypted",
            "watch",
            "seal",
            "decoys",
            "feeds",
            "web",
        } <= saved.keys()
        if apply_config(saved, save=False) and not kept:
            # Saved by a version that dropped one of these: ask the hub again.
            CONFIG["digest"] = None


def tune_intake(intake):
    """Give configured firewalls a larger syslog allowance than switches."""
    buckets = getattr(intake, "buckets", None)
    if site_receiver is None or not isinstance(buckets, dict):
        return
    base = getattr(site_receiver, "Bucket", None)
    if base is None:
        return

    class Firewall(base):
        def __init__(self):
            super().__init__()
            self.tokens = float(FIREWALL_BURST)

        def take(self):
            moment = time.monotonic()
            self.tokens = min(
                FIREWALL_BURST, self.tokens + (moment - self.at) * FIREWALL_RATE
            )
            self.at = moment
            if self.tokens >= 1:
                self.tokens -= 1
                return True
            return False

    for address in CONFIG["firewalls"]:
        if not isinstance(buckets.get(address), Firewall):
            buckets[address] = Firewall()


def batch_size():
    return FIREWALL_BATCH if CONFIG["firewalls"] else None


class Rotation:
    """One certificate rotation at a time: the key waits here for its certificate."""

    def __init__(self, folder, runtime):
        self.folder = Path(folder)
        self.state = runtime.state if runtime is not None else None
        self.writable = bool(
            runtime is not None and getattr(runtime, "writable", False)
        )
        self.key = None
        self.request = None
        self.problem = None
        self.best = "file"
        self.store = None  # of the identity this link presents; read once

    async def probe(self):
        """Find the best key store once, off the event loop (a TPM takes a moment)."""
        keys = connector_link.connector_keys
        if self.writable and keys is not None:
            with suppress(Exception):
                self.best = await asyncio.to_thread(keys.best)

    def report(self, ident):
        if not self.writable:
            return None
        value = {"rotate": 1, "expires": connector_link.identity_expires(ident)}
        # Where the key is now, and the best place this host could keep it. The
        # hub moves a key in a file to a protected store at the next rotation.
        if self.store is None:
            self.store = connector_link.key_store(ident)
        value["store"] = self.store
        value["best"] = self.best
        if self.problem:
            value["problem"] = self.problem
        return value

    async def start(self):
        if self.key is None:
            self.key, self.request = await asyncio.to_thread(
                connector_link.rotation_request
            )

    def finish(self, granted):
        """Store the hub's certificate for the waiting key. True when stored."""
        key, self.key, self.request = self.key, None, None
        if key is None:
            return False
        if not isinstance(granted, dict) or granted.get("error"):
            if isinstance(granted, dict):
                self.problem = str(granted["error"])[:120]
            self.discard(key)
            return False
        try:
            connector_link.store_identity(
                self.folder, self.state, key, granted.get("cert"), granted.get("ca")
            )
        except (TunnelRefused, ValueError, OSError, TypeError):
            self.problem = "The rotated certificate could not be stored."
            self.discard(key)
            return False
        self.problem = None
        return True

    def discard(self, key=None):
        """A key that never got its certificate must not stay in the TPM or Windows store."""
        if key is None:
            key, self.key, self.request = self.key, None, None
        if key is not None and hasattr(key, "destroy"):
            with suppress(Exception):
                key.destroy()


# How long the hub may take over one answer. Longer than a busy hub ever needs, so
# that a slow moment there is not taken for a lost link: reconnecting would only
# add to its load, and send again what it was still storing. A path that is really
# dead shows sooner, in the WebSocket pings (_dial).
REPLY_SECONDS = 30
# How long one feature may take over its share of an exchange, such as reading kept
# logs from a disk. After that the exchange goes on without it.
SHARE_SECONDS = 20
# When each feature's share last failed and was said in the log.
SPARED: dict = {}
SPARED_EVERY = 600
# When the link last did anything: an exchange, or an attempt to connect.
PULSE: dict = {"at": 0.0, "loop": 0.0}


def _spared(name, exc):
    t = time.monotonic()
    if t - SPARED.get(name, -SPARED_EVERY) >= SPARED_EVERY:
        SPARED[name] = t
        # A plain line: a new event would change events.py, and with it the
        # installers. Only the kind of error: a report can hold device data.
        logging.getLogger(__name__).warning(
            "The part '%s' of this Stratum Relay failed (%s) and was left out. "
            "It stays connected.",
            name,
            type(exc).__name__,
        )


def spared(name, work, *args):
    """One feature's share of an exchange. Its fault is said and costs that share
    only: the link, and the update that can repair the feature, go on."""
    try:
        return work(*args)
    except Exception as exc:  # noqa: BLE001 - whatever a feature does wrong
        _spared(name, exc)
        return None


async def spared_wait(name, work):
    """The same for a share that waits, on a disk or another program, with a limit."""
    try:
        return await asyncio.wait_for(work, SHARE_SECONDS)
    except Exception as exc:  # noqa: BLE001 - whatever a feature does wrong
        _spared(name, exc)
        return None


async def channel(
    host,
    port,
    context,
    folder,
    pending,
    connected,
    notify,
    runtime=None,
    intake=None,
    ident=None,
    agents=None,
    edge=None,
    steady=None,
):
    rotation = Rotation(folder, runtime)
    try:
        await _channel(
            host,
            port,
            context,
            folder,
            pending,
            connected,
            notify,
            runtime,
            intake,
            ident,
            agents,
            rotation,
            edge,
            steady,
        )
    finally:
        # A key made for a rotation the link did not live to finish.
        rotation.discard()


async def _channel(
    host,
    port,
    context,
    folder,
    pending,
    connected,
    notify,
    runtime,
    intake,
    ident,
    agents,
    rotation,
    edge=None,
    steady=None,
):
    ident = Path(ident or folder)
    await rotation.probe()
    async with outbound(host, port, context, ident) as ws:
        path = Path(folder) / "pairing-code"
        code = path.read_text(encoding="ascii").strip() if path.is_file() else ""
        await ws.send(code or "resume")
        del code
        if await asyncio.wait_for(ws.recv(), 8) != "paired":
            raise PermissionError()
        if runtime is not None:
            # The hub took this certificate: a rotated one is now the only one.
            with suppress(OSError):
                connector_link.confirm_identity(runtime.state)
        note(
            "connector.connected",
            "Connected to Stratum Core.",
            level=logging.INFO,
            transport="tunnel"
            if tunnel_mode()
            else "signed channel"
            if connector_link.protected(ident)
            else "mutual TLS",
            storage=connector_link.key_store(ident),
        )
        connected.set()
        if edge is not None:
            edge.ready.set()
        notify("connected")
        shown = "connected"
        exchanges = 0
        confirmed = False
        hold = False
        leaving = False
        while True:
            PULSE["at"] = time.monotonic()
            # Everything that signs in to a device runs on the server (site_relay.py).
            # "busy": a hub from before that hands this connector no such work.
            message = {"poll": "busy", "check": "busy"}
            # What keeps the connector itself alive goes first and plainly: its
            # version, its certificate and its updates. Every feature's share of the
            # exchange goes through spared(), so that a fault in one of them costs
            # that share only. The link stays up, and with it the update that
            # repairs the feature.
            task = pending.get("capture")
            if task is None or task.cancelled():
                message["capture"] = None
            elif not task.done():
                message["capture"] = "busy"
            else:
                message["capture"] = spared("capture", task.result)
            # The LAN address lets Switch setup aim syslog and SNMP here, never at the hub.
            lan = spared("lan", lan_address, ws)
            if lan:
                message["lan"] = LAN["said"] = lan
            if runtime is not None:
                # Lets the hub keep every connector on the central version.
                message["version"] = runtime.describe()
                if hold:
                    message["hold"] = True
            own = OUTER["own"]
            if own is not None and not leaving:
                outer = spared("outer", own.report)
                if outer is not None:
                    message["outer"] = outer
                if spared("outer", own.holding):
                    # An install is about to replace this program: take nothing new.
                    message["hold"] = True
            if leaving:
                # Uninstall requested: finish the jobs in hand, then confirm and stop.
                message["hold"] = True
                message["uninstall"] = "pending"
            # Before a restart the server finishes what it is doing at the devices.
            drained = edge is None or edge.hold(bool(message.get("hold")))
            if leaving and drained and not pending:
                message["uninstall"] = "done"
            if packet_probe is not None and exchanges % CAPTURE_STATUS_EVERY == 0:
                sources = await spared_wait(
                    "capture_sources", asyncio.to_thread(packet_probe.sources)
                )
                if sources is not None:
                    message["capture_sources"] = sources
            batch = []
            if intake is not None and not leaving:
                # Syslog and SNMP traps from this site's devices, inside the channel.
                size = spared("syslog", batch_size)
                batch = spared("syslog", intake.peek, *([size] if size else [])) or []
                if batch:
                    message["syslog"] = batch
                if exchanges % INTAKE_STATUS_EVERY == 0 or getattr(
                    intake, "changed", False
                ):
                    spared("intake", tune_intake, intake)
                    status = spared("intake", intake.status)
                    if status is not None:
                        message["intake"] = status
            spool = KEPT["spool"]
            if spool is not None and not leaving:
                # Logs from an outage, one chunk at a time and after the live ones.
                kept = await spared_wait(
                    "spool", asyncio.to_thread(spool.message, len(batch) > 500)
                )
                if kept:
                    message["spool"] = kept
            box = (
                spared("box", KEPT["box"].message) if KEPT["box"] is not None else None
            )
            if box:
                message["box"] = box
                if spool is not None:
                    held = await spared_wait(
                        "spool", asyncio.to_thread(spool.spool.status)
                    )
                    if held is not None:
                        box["spool"] = held
            speed = spared("speed", SPEED.message) if SPEED is not None else None
            if speed:
                message["speed"] = speed
            pinged = spared("ping", PINGS.message) if PINGS is not None else None
            if pinged:
                message["ping"] = pinged
            scanned = spared("site_scan", SCANS.message) if SCANS is not None else None
            if scanned:
                message["site_scan"] = scanned
            # Certificate rotation and pushed settings (hubs from 2026-12-19 on).
            identity = rotation.report(ident)
            if identity:
                message["identity"] = identity
                if rotation.request:
                    message["renew"] = rotation.request
            message["config"] = CONFIG["digest"]
            # DHCP/DNS agents of this site: their reports and pairings (dhcp_role.py).
            relayed = (
                spared("dhcp", agents.outgoing)
                if agents is not None and not leaving
                else None
            )
            if relayed:
                message["dhcp"] = relayed
            # Latency, jitter and loss of this site's internet connection.
            measured = (
                spared("probe", PROBER.message) if PROBER and not leaving else None
            )
            if measured:
                message["probe"] = measured
            flows = spared("flows", FLOWS.message) if FLOWS and not leaving else None
            if flows:
                message["flows"] = flows
            # What each listener receives, for the console (listeners.py).
            heard = (
                spared("listeners", ACTIVITY.message)
                if ACTIVITY and not leaving
                else None
            )
            if heard:
                message["listeners"] = heard
            # What guards this computer, and credentials found on it (site_box.py).
            boxed = (
                spared("box_security", BOX.message, folder)
                if BOX is not None and not leaving
                else None
            )
            if boxed:
                message["box"] = boxed
            checked = (
                spared("synthetics", SYNTHETICS.message)
                if SYNTHETICS and not leaving
                else None
            )
            if checked:
                message["synthetics"] = checked
            copied = (
                spared("decrypted", DECRYPTED.message)
                if DECRYPTED and not leaving
                else None
            )
            if copied:
                message["decrypted"] = copied
            watched = spared("watch", WATCH.message) if WATCH and not leaving else None
            if watched:
                message["watch"] = watched
            touched = (
                spared("decoys", DECOYS.message) if DECOYS and not leaving else None
            )
            if touched:
                message["decoys"] = touched
            served = spared("feeds", FEEDS.message) if FEEDS and not leaving else None
            if served:
                message["feeds"] = served
            resolved = spared("dns", DNS.message) if DNS and not leaving else None
            if resolved:
                message["dns"] = resolved
            accounted = (
                spared("radius", RADIUS.message) if RADIUS and not leaving else None
            )
            if accounted:
                message["radius"] = accounted
            told = spared("log", self_message)
            if told:
                message["self"] = told
            # Who signed in at the relay's own page, and sign-ins waiting for Stratum.
            paged = spared("web", WEB.message) if WEB and not leaving else None
            if paged:
                message["web"] = paged
            await asyncio.wait_for(ws.send(json.dumps(message)), REPLY_SECONDS)
            jobs = json.loads(await asyncio.wait_for(ws.recv(), REPLY_SECONDS))
            if not isinstance(jobs, dict):
                raise TypeError()
            if "config" in jobs:
                spared("config", apply_config, jobs.pop("config"), intake)
                RULES["after"] = LISTS["after"] = 0.0
            if not leaving:
                spared("feeds", lists_start, host, port, context, folder)
                await spared_wait("rules", rules_start(host, port, context, folder))
            if jobs.pop("rotate", None) is True and rotation.writable:
                await rotation.start()
            if "renewed" in jobs and rotation.request is not None:
                if rotation.finish(jobs.pop("renewed")):
                    note(
                        "connector.certificate.rotated",
                        "Stored a new Stratum Relay certificate. Reconnecting with it.",
                        level=logging.INFO,
                    )
                    rotated = True
                else:
                    rotated = False
            else:
                rotated = False
            if speed:
                spared("speed", SPEED.delivered, speed)
                spared("speed", SPEED.start, jobs.pop("speed", None), proxy_address())
            if pinged:
                spared("ping", PINGS.delivered, pinged)
                spared("ping", PINGS.start, jobs.pop("ping", None))
            if scanned:
                spared("site_scan", SCANS.delivered, scanned)
                spared("site_scan", SCANS.start, jobs.pop("site_scan", None))
            if jobs.get("uninstalled"):
                raise Uninstalled()
            if jobs.pop("uninstall", None) and not leaving:
                leaving = True
                notify("uninstalling")
                note(
                    "connector.uninstall",
                    "Stratum asked this Stratum Relay to uninstall. Finishing current work.",
                    level=logging.INFO,
                )
            if intake is not None:
                spared("syslog", intake.delivered, len(batch))
            del batch
            if spool is not None:
                spared("spool", spool.answered)
                await spared_wait(
                    "spool", asyncio.to_thread(spool.answer, jobs.pop("spooled", None))
                )
            if box:
                spared("box", KEPT["box"].delivered)
            if measured:
                spared("probe", PROBER.delivered, measured)
            if flows:
                spared("flows", FLOWS.delivered, flows)
            if heard:
                spared("listeners", ACTIVITY.delivered)
            if checked:
                spared("synthetics", SYNTHETICS.delivered, checked)
            if copied:
                spared("decrypted", DECRYPTED.delivered, copied)
            if watched:
                spared("watch", WATCH.delivered, watched)
            if touched:
                spared("decoys", DECOYS.delivered, touched)
            if resolved:
                spared("dns", DNS.delivered, resolved)
            if accounted:
                spared("radius", RADIUS.delivered, accounted)
            if RADIUS is not None and "radius" in jobs:
                spared("radius", RADIUS.apply, jobs.pop("radius"))
            if relayed:
                spared("dhcp", agents.delivered, relayed)
                spared("dhcp", agents.apply, jobs.pop("dhcp", None))
            if BOX is not None:
                spared("box_security", BOX.answered, boxed, jobs.pop("box", None))
            if told:
                trial = runtime is not None and runtime.mode == "trial"
                spared("log", self_answered, told, jobs.pop("self", None), trial)
            if WEB is not None and "web" in jobs:
                spared("web", WEB.apply, jobs.pop("web"))
            exchanges += 1
            PULSE["good"] = time.monotonic()
            if exchanges >= CONFIRM_AFTER and steady is not None:
                # The link works: the next loss starts again from a short wait.
                steady.set()
            if OUTER["own"] is not None:
                spared("outer", OUTER["own"].answered)
            spared(
                "outer",
                outer_start,
                host,
                port,
                context,
                ident,
                "own",
                jobs.pop("outer", None),
            )
            chosen = agents.outer if agents is not None else None
            if chosen and chosen.pop("fresh", False):
                spared(
                    "outer",
                    outer_start,
                    host,
                    port,
                    context,
                    ident,
                    "agents",
                    chosen["offer"],
                    chosen["name"],
                )
            offer = jobs.pop("update", None)
            if runtime is not None:
                if exchanges >= CONFIRM_AFTER and not confirmed:
                    missing = lost_listeners(runtime, intake)
                    confirmed = not missing
                    if confirmed:
                        runtime.healthy()
                    elif exchanges == CONFIRM_AFTER:
                        note(
                            "connector.update.incomplete",
                            "The update does not receive everything the version before "
                            "did. It is rolled back unless that changes.",
                            missing=", ".join(missing),
                        )
                if offer and not hold and runtime.stage(offer):
                    # Finish the jobs in hand, take no new ones, then restart on the release.
                    hold = True
                    notify("updating")
                # A speed or ping test takes about a minute and a security scan some
                # minutes, an hour at most: let it finish and report first.
                testing = any(
                    m and (m["busy"] or m["report"]) for m in (speed, pinged, scanned)
                )
                asked = SELF["power"] is not None and SELF["power"].wanted is not None
                if hold and drained and not pending and not testing and not asked:
                    remember_listeners(runtime, intake)
                    raise runtime.Restart()
                idle = drained and not pending and not testing
                power = SELF["power"]
                if power is not None and power.wanted is not None:
                    hold = True  # the server gives out nothing new
                    if power.due(idle):
                        remember_listeners(runtime, intake)
                        raise StartAgain()
                if (
                    own is not None
                    and own.ready
                    and own.handed is None
                    and idle
                    and message.get("hold")
                    and runtime.mode != "trial"
                ):
                    # The hub gives out nothing more, and nothing is under way.
                    try:
                        # The status stays "connected": the updater replaces only an
                        # install that works, and it may still refuse this one.
                        await asyncio.to_thread(own.hand_over)
                    except OSError:
                        own.drop("The update folder is not writable.")
            # The hub names a standby role when another connector covers the site.
            role = ROLES.get(jobs.pop("role", "active"), "connected")
            if role != shown:
                shown = role
                notify(role)
            if message["capture"] != "busy":
                pending.pop("capture", None)
                if "capture" in jobs:
                    task = asyncio.create_task(capture(jobs["capture"]))
                    pending["capture"] = task
                    asyncio.get_running_loop().call_later(
                        CAPTURE_LIMIT, expire, pending, "capture", weakref.ref(task)
                    )
            del jobs, message
            if rotated:
                # Jobs in hand keep running and report on the next session.
                raise Rotated()
            await asyncio.sleep(PERIOD)


class Uninstalled(Exception):
    """The hub revoked this connector after it confirmed an uninstall."""


# Written in the launcher's state folder (writable in Docker, Windows and native installs).
MARKER = "uninstalled"
# Pairing files. In Docker the folder is mounted read-only; the hub has revoked them anyway.
SECRETS = ("key.pem", "cert.pem", "pairing-code")


def marker(folder, runtime):
    return Path(runtime.state if runtime is not None else folder) / MARKER


def decommission(folder, runtime):
    """Leave this install inert: mark it, and remove the pairing where the folder allows."""
    if runtime is not None:
        # Rotated keys live in the writable state folder: always removable.
        connector_link.forget_identity(runtime.state)
        with suppress(OSError):
            (Path(runtime.state) / CONFIG_FILE).unlink(missing_ok=True)
        CONFIG["seal"] = None  # nothing more goes to disk
        if log_spool is not None:
            shutil.rmtree(Path(runtime.state) / log_spool.FOLDER, ignore_errors=True)
        if feed_serve is not None:
            shutil.rmtree(Path(runtime.state) / feed_serve.FOLDER, ignore_errors=True)
            if hasattr(feed_serve, "PAGE_TLS"):
                # The page's certificate and what somebody set on the page.
                shutil.rmtree(
                    Path(runtime.state) / feed_serve.PAGE_TLS, ignore_errors=True
                )
                for name in (feed_serve.PAGE_SETTINGS, "network-request.json"):
                    with suppress(OSError):
                        (Path(runtime.state) / name).unlink(missing_ok=True)
        if site_self is not None:
            shutil.rmtree(Path(runtime.state) / site_self.JOURNAL, ignore_errors=True)
    if DNS is not None:
        DNS.off()
    path = marker(folder, runtime)
    with suppress(OSError):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            "Uninstalled from Stratum. Remove this Stratum Relay from the host.\n",
            encoding="ascii",
        )
    for name in SECRETS:
        with suppress(OSError):
            (Path(folder) / name).unlink(missing_ok=True)


def self_message():
    """This connector's own log and what it says about restarts, for the server."""
    log, power = SELF["log"], SELF["power"]
    if power is None:
        return None
    if BOX is not None:
        power.guard(BOX.current.get("report"))
        log.host(site_self.computer_log())
    log.status()
    out = power.message()
    if lines := log.message():
        out["log"] = lines
    return out


def self_answered(sent, reply, trial):
    log, power = SELF["log"], SELF["power"]
    log.answered(reply)
    if isinstance(reply, dict):
        power.answered(sent)
        power.take(reply.get("order"), trial)


def self_start(runtime, state):
    """Open this connector's own log. Without a folder to keep it in there is none."""
    if site_self is None or state is None or not getattr(runtime, "writable", False):
        return
    SELF["log"] = log = site_self.Journal(state)
    SELF["power"] = site_self.Power(state, runtime.kind)
    root = logging.getLogger()
    if not root.handlers and logging.lastResort is not None:
        # Python prints warnings only while nobody listens. They must still show.
        root.addHandler(logging.lastResort)
    root.addHandler(log)
    about = runtime.describe()
    log.started(
        version=str(about.get("code") or "")[:12],
        mode=about.get("mode"),
        runs_as=about.get("kind"),
        **site_self.measures(state),
    )


def self_stop(words, runtime=None):
    log, error = SELF["log"], sys.exc_info()[1]
    SELF.update(log=None, power=None)
    if log is not None:
        if isinstance(error, asyncio.CancelledError):
            words = "The relay software was stopped by its computer."
        elif isinstance(error, Exception) and not isinstance(error, runtime.Restart):
            log.add(
                "The relay software ended because of a fault in it.",
                level="critical",
                trouble=site_self.where(error),
            )
        log.stopped(words)
        logging.getLogger().removeHandler(log)
        log.close()


async def stay_down(runtime):
    """Docker restarts an exited container, so idle there. Other installs simply stop."""
    if runtime is not None and runtime.kind == "docker":
        await asyncio.Event().wait()


def note(event, text, level=logging.WARNING, **fields):
    """A catalogued event when events.py is installed, else a plain log line."""
    if event.startswith("connector.link"):
        LINK["trouble"] = text
    elif event == "connector.connected":
        LINK["trouble"] = ""
    # An events.py installed before this event existed would reject the name.
    if events is not None and event in getattr(events, "CATALOG", {}):
        events.emit(event, text, **fields)
    else:
        logging.getLogger(__name__).log(level, text)


def validate(host, cidrs):
    if len(host) > 253 or any(
        not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", part)
        for part in host.split(".")
    ):
        raise ValueError(
            "Set CONNECTOR_HOST to the hub DNS name without a scheme or port."
        )
    networks = [IPv4Network(net.strip()) for net in cidrs.split(",") if net.strip()]
    if not networks or any(net.prefixlen == 0 for net in networks):
        raise ValueError("Set MANAGEMENT_CIDRS to explicit site networks.")
    return ",".join(map(str, networks))


AGENT_RELEASE: dict = {}


def agent_release(runtime):
    """(release code, signed bundle) of the release this connector runs, for its
    DHCP/DNS agents, or None. The bundle is the hub's own offer: the agent checks
    the hub's signature before it installs anything."""
    if runtime is None or not runtime.version or runtime.mode == "trial":
        return None
    version = runtime.version
    if AGENT_RELEASE.get("version") != version:
        import base64
        import zlib

        folder = Path(runtime.state) / "releases" / version
        try:
            manifest = json.loads((folder / "manifest.json").read_text("utf-8"))
            bundle = {
                "manifest": manifest,
                "signature": (folder / "signature").read_text("ascii").strip(),
                "key": base64.b64encode(runtime.key()).decode(),
                "files": {
                    name: base64.b64encode(
                        zlib.compress((folder / name).read_bytes(), 9)
                    ).decode()
                    for name in manifest["files"]
                },
            }
        except (OSError, ValueError, KeyError, TypeError):
            return None
        AGENT_RELEASE.clear()
        AGENT_RELEASE.update(version=version, bundle=bundle)
    return version, AGENT_RELEASE["bundle"]


def outer_ready(runtime):
    """Set up what brings outer installs, where the launcher keeps a state folder."""
    OUTER.update(own=None, agents=None, tasks={})
    if (
        outer_update is None
        or runtime is None
        or not getattr(runtime, "writable", False)
    ):
        return
    if outer_linux is not None and outer_linux.outer_update is not outer_update:
        # A code update in this process brought another outer_update, and the launcher
        # kept the installed outer_linux: it added the Linux service to the one before.
        importlib.reload(outer_linux)
    if runtime.kind in outer_update.FILES:
        # The Linux service says where its updater writes; the others are known.
        place = os.getenv("OUTER_STATUS") if outer_linux else None
        OUTER["own"] = outer_update.Courier(
            runtime.state, runtime.kind, Path(place) if place else None
        )
    OUTER["agents"] = outer_update.Courier(
        Path(runtime.state) / "for-agents", "windows"
    )


async def agent_listener(intake, runtime):
    """Listen for this site's DHCP/DNS agents on TCP 6516, or None when it cannot."""
    if dhcp_role is None or site_receiver is None:
        return None
    if os.getenv("CONNECTOR_AGENTS", "on") == "off":
        return None
    try:
        # The receiver's certificate: the one Stratum puts in agent setup codes.
        context = (intake or site_receiver.Intake()).tls_context()
        listener = dhcp_role.Listener(
            ssl_context=context,
            accept=site_receiver.inside,
            release=lambda: agent_release(runtime),
            state=STATE.get("path"),
        )
        listener.courier = OUTER["agents"]
        listener.web = FEEDS
        if FEEDS is not None:
            FEEDS.mutual = context.verify_mode == ssl.CERT_REQUIRED
        port = int(os.getenv("CONNECTOR_AGENT_PORT", "") or dhcp_role.PORT)
    except (OSError, ssl.SSLError, ValueError) as exc:
        note(
            "connector.agents.unavailable",
            "DHCP/DNS agents cannot reach this Stratum Relay: its certificate could not be read.",
            reason=type(exc).__name__,
        )
        return None
    try:
        await listener.start("0.0.0.0", port)
        if FEEDS is not None:
            FEEDS.listening = port
        return listener
    except OSError as exc:
        note(
            "connector.agents.unavailable",
            f"DHCP/DNS agents cannot reach this Stratum Relay: TCP {port} could not be "
            "opened. Another program may hold it. Trying again every minute.",
            reason=type(exc).__name__,
        )
        # Whatever held the port may let go: the agents then find the connector
        # without anyone restarting it.
        listener.retry = asyncio.create_task(agent_port(listener, port))
        return listener


async def agent_port(listener, port, every=60):
    while listener.server is None:
        await asyncio.sleep(every)
        with suppress(OSError):
            await listener.start("0.0.0.0", port)
            if FEEDS is not None:
                FEEDS.listening, FEEDS.fresh = port, True
            note(
                "connector.agents.listening",
                f"TCP {port} is free again. DHCP/DNS agents can reach this Stratum Relay.",
                level=logging.INFO,
            )


class Stalled(Exception):
    """The link did nothing for STALL_SECONDS and was stopped to start again."""


# Every wait of the link has a limit, and the longest are well under a minute. A
# link that still did nothing for this long hangs somewhere nobody foresaw.
STALL_SECONDS = 300
# After this many such stops in a row without one exchange, or when the program
# itself stands still for BLOCKED_SECONDS, only a new process helps. The service
# manager of every install starts it again: systemd (Restart=on-failure), Docker
# (restart: unless-stopped) and the Windows service (failure actions).
STALLS = 3
BLOCKED_SECONDS = 600
WATCH_EVERY = 5


def leave(reason):
    """End the process so that its service manager starts a fresh one."""
    logging.getLogger(__name__).critical(
        "This Stratum Relay %s. It ends here and is started again.", reason
    )
    logging.shutdown()
    # Not sys.exit: a thread that hangs would keep the process from ending.
    os._exit(1)


class Watch:
    """Notices a link that hangs, which no timeout in it caught, and restarts it.

    Losing the hub is not hanging: the link then keeps trying, and every try
    counts as movement. Hanging is when nothing is tried at all."""

    def __init__(self):
        self.link = None
        self.stalled = False
        self.again = False  # asked for on the relay's own page
        self.stalls = 0
        PULSE.update(at=time.monotonic(), loop=time.monotonic())
        self.stop = threading.Event()
        self.task = asyncio.create_task(self.run())
        self.thread = threading.Thread(
            target=self.outside, name="link-watch", daemon=True
        )
        self.thread.start()

    async def over(self, work):
        """Run the link so that it can be stopped alone, without stopping run()."""
        self.link = asyncio.ensure_future(work)
        try:
            return await self.link
        except asyncio.CancelledError:
            if self.again:
                raise StartAgain() from None
            if not self.stalled:
                self.link.cancel()
                raise
            self.stalled = False
            raise Stalled() from None
        finally:
            self.link = None

    async def run(self):
        good = PULSE.get("good")
        while True:
            await asyncio.sleep(WATCH_EVERY)
            t = PULSE["loop"] = time.monotonic()
            if PULSE.get("good") != good:
                good, self.stalls = PULSE.get("good"), 0
            if t - PULSE["at"] < STALL_SECONDS:
                continue
            self.stalls += 1
            if self.stalls >= STALLS or self.link is None:
                leave(f"stopped moving {self.stalls} times in a row")
                return
            PULSE["at"] = t
            self.stalled = True
            self.link.cancel()

    def outside(self):
        """From a thread: the event loop itself stands still, so run() cannot tell."""
        last, strikes = time.monotonic(), 0
        while not self.stop.wait(WATCH_EVERY * 6):
            t = time.monotonic()
            if t - last > WATCH_EVERY * 18:
                strikes = 0  # this thread stood still too: the computer slept
            elif t - PULSE["loop"] > BLOCKED_SECONDS:
                strikes += 1
            else:
                strikes = 0
            last = t
            if strikes >= 2:
                leave(f"stood still for {BLOCKED_SECONDS // 60} minutes")
                return

    def start_again(self):
        """Somebody at the site asked for it. Not through the hub: it may be away."""
        self.again = True
        if self.link is not None:
            self.link.cancel()

    def close(self):
        self.stop.set()
        self.task.cancel()


LISTENS = {
    "udp": "Syslog, UDP",
    "tcp": "Syslog, TCP",
    "tls": "Syslog over TLS, TCP",
    "snmp": "SNMP traps, UDP",
    "dhcp": "DHCP copies, UDP",
}


# Between the page and the screen program of a relay from Stratum's image (box_screen.py).
NETWORK_ASKED, NETWORK_SAID = "network-request.json", "box-network.json"


def _plain(value, limit):
    kept = "".join(ch for ch in str(value or "") if ch.isprintable())
    return kept.strip()[:limit]


class PageHost:
    """What the relay's own page (feed_serve.Page) may see and do here. No certificate,
    key or pairing code passes through it."""

    def __init__(self, host, folder, runtime, intake):
        self.hub, self.folder, self.runtime, self.intake = host, folder, runtime, intake
        self.began = int(time.time())

    def linked(self):
        return time.monotonic() - PULSE.get("good", -1e9) < 30

    def lan(self):
        fixed = os.getenv("CONNECTOR_LAN_ADDRESS", "").strip()
        if fixed and ":" not in fixed:
            return fixed
        return LAN.get("said") or next(
            iter(_routed(os.getenv("MANAGEMENT_CIDRS", ""))), None
        )

    def box(self):
        """Whether the box guard of a relay from Stratum's image restarts it."""
        if site_self is None:
            return False
        with suppress(ValueError, AttributeError, TypeError, LookupError, OSError):
            raw = site_self._read(site_self.REPORT, site_self.REPORT_BYTES)
            return json.loads(raw or b"{}")["reboot"]["able"] is True
        return False

    def about(self):
        runtime, label = self.runtime, ""
        if runtime is not None and runtime.version:
            with suppress(OSError, ValueError, AttributeError):
                place = Path(runtime.state) / "releases" / runtime.version
                label = json.loads((place / "manifest.json").read_text("utf-8")).get(
                    "label"
                )
        code = (runtime.describe().get("code") or "")[:12] if runtime else ""
        listening = getattr(self.intake, "listening", {}) or {}
        return {
            "now": int(time.time()),
            "state": LINK["state"]
            if not self.linked() or LINK["state"] != "retrying"
            else "connected",
            "trouble": LINK["trouble"],
            "hub": self.hub,
            "lan": self.lan(),
            "version": str(label or code or "as installed")[:40],
            "kind": runtime.kind if runtime is not None else "native",
            "since": self.began,
            "box": self.box(),
            "networks": os.getenv("MANAGEMENT_CIDRS", "")[:400],
            "listening": {
                LISTENS.get(kind, kind): port for kind, port in listening.items()
            },
            "installed_proxy": getattr(feed_serve, "_INSTALLED", {}).get(
                "CONNECTOR_PROXY"
            )
            or "",
        }

    async def test(self):
        """Every step from this computer to Stratum, until the first that fails."""
        steps = []

        def step(name, ok, text=""):
            steps.append({"name": name, "ok": ok, "text": text})
            return ok

        lan = self.lan()
        if not step(
            "This relay has a network address",
            bool(lan),
            lan or "No address was found. Check the cable and DHCP.",
        ):
            return steps
        try:
            proxy = proxy_address()
        except ValueError:
            proxy = None
        loop = asyncio.get_running_loop()
        if proxy:
            where = re.fullmatch(r"https?://([^\s/:@]+)(?::(\d{1,5}))?/?", proxy)
            target = (where[1], int(where[2] or 80)) if where else None
            try:
                sock = await asyncio.wait_for(
                    asyncio.to_thread(socket.create_connection, target, 8), 12
                )
                sock.close()
                step("The proxy answers", True, proxy)
            except (OSError, TimeoutError, TypeError):
                step("The proxy answers", False, f"{proxy} does not answer from here.")
                return steps
        else:
            try:
                found = await asyncio.wait_for(
                    loop.getaddrinfo(self.hub, PORT, type=socket.SOCK_STREAM), 12
                )
                address = found[0][4][0]
                step(
                    "The name of Stratum Core is found",
                    True,
                    f"{self.hub} is {address}",
                )
            except (OSError, TimeoutError, IndexError):
                step(
                    "The name of Stratum Core is found",
                    False,
                    f"{self.hub} was not found. Check the DNS server of this network. "
                    "The firewall may block DNS (port 53).",
                )
                return steps
            if not tunnel_mode():
                try:
                    sock = await asyncio.wait_for(
                        asyncio.to_thread(socket.create_connection, (address, PORT), 8),
                        12,
                    )
                    sock.close()
                    step("Stratum Core answers on TCP 443", True)
                except ConnectionRefusedError:
                    step(
                        "Stratum Core answers on TCP 443",
                        False,
                        "The connection was refused. Check that Stratum Core runs.",
                    )
                    return steps
                except (OSError, TimeoutError):
                    step(
                        "Stratum Core answers on TCP 443",
                        False,
                        "No answer. Allow outgoing TCP 443 from this relay in the firewall.",
                    )
                    return steps
        name = "Stratum knows this relay"
        state = self.runtime.state if self.runtime is not None else None
        try:
            ident = connector_link.active_identity(self.folder, state)
            await asyncio.wait_for(probe(self.hub, ident), 25)
            step(name, True, "The connection is encrypted and both sides were checked.")
        except (ssl.SSLCertVerificationError, TunnelRefused):
            step(
                name,
                False,
                "Something else answers in place of Stratum Core, or the clock of this "
                "relay is wrong. Turn off web filtering (HTTPS inspection) for this "
                f"relay. Its clock says {time.strftime('%Y-%m-%d %H:%M', time.gmtime())} UTC.",
            )
        except InvalidStatus as error:
            step(name, False, refusal(error)[1])
        except (PermissionError, ConnectionClosed):
            step(
                name,
                False,
                "Stratum does not accept this relay. It may have been removed there.",
            )
        except (OSError, WebSocketException, ValueError, TypeError, TimeoutError):
            step(name, False, "Stratum Core did not answer in time. Test again.")
        return steps

    def restart(self, what):
        """Restart as asked on the page. The sentence is shown there."""
        runtime, state = self.runtime, STATE["path"]
        if runtime is None or state is None or site_self is None:
            raise ValueError("This relay cannot be restarted from its page.")
        if runtime.mode == "trial":
            raise ValueError("It is trying out an update. Try again in a few minutes.")
        log = logging.getLogger(__name__)
        if what == "computer":
            if not self.box():
                raise ValueError(
                    "Only a relay that was installed from Stratum's own image can "
                    "restart its computer."
                )
            try:
                # The same request as an order from Stratum. The box guard decides.
                site_self._write(
                    Path(state) / site_self.REQUEST,
                    json.dumps({"id": secrets.token_hex(16), "at": int(time.time())}),
                )
            except OSError:
                raise ValueError("Its disk does not take new files.") from None
            log.warning("A restart of the whole relay was asked for on its own page.")
            return (
                "The relay restarts within two minutes. This page is back after that."
            )
        if not site_self.by_service():
            raise ValueError(
                "This relay was started by hand, so nothing would start it again."
            )
        watch = LINK["watch"]
        if watch is None:
            raise ValueError("It is still starting. Try again in a minute.")
        log.warning("A restart of the relay software was asked for on its own page.")
        # After the answer has left for the browser.
        asyncio.get_running_loop().call_later(1.5, watch.start_again)
        return "The relay software restarts. Sign in again in a minute."

    def network(self):
        """What the screen program of a relay from Stratum's image says about its
        network (box_screen.py), checked. None elsewhere and on an older install."""
        if site_self is None:
            return None
        try:
            said = json.loads(site_self._read(NETWORK_SAID, 8192) or b"null")
            now, last = said["now"], said.get("order") or {}

            def text(value, limit):
                return _plain(value, limit) if isinstance(value, str) else ""

            return {
                # Without a fresh word from it, nothing would hear a request.
                "able": said["able"] is True and abs(time.time() - said["at"]) < 300,
                "now": {
                    "card": text(now["card"], 15),
                    "address": text(now["address"], 18),
                    "router": text(now["router"], 15),
                    "dns": [text(item, 15) for item in now["dns"][:2]],
                    "fixed": now["fixed"] is True,
                },
                "cards": [
                    {
                        "name": text(card["name"], 15),
                        "cable": card["cable"] is True,
                        "mac": text(card["mac"], 17),
                    }
                    for card in said["cards"][:8]
                    if re.fullmatch(r"[A-Za-z0-9_-]{1,15}", str(card["name"]))
                ],
                "order": {
                    "id": text(last.get("id"), 32),
                    "state": text(last.get("state"), 10),
                    "why": text(last.get("why"), 200),
                    "at": last["at"] if type(last.get("at")) is int else 0,
                }
                if last
                else {},
            }
        except (ValueError, LookupError, TypeError, AttributeError, OSError):
            return None

    def network_ask(self, chosen):
        """Leave a request for the screen program, which checks all of it again."""
        state = STATE["path"]
        if state is None or site_self is None:
            raise ValueError("The network address of this relay is not set here.")
        number = secrets.token_hex(16)
        try:
            site_self._write(
                Path(state) / NETWORK_ASKED,
                json.dumps({"id": number, "at": int(time.time()), **chosen}),
            )
        except OSError:
            raise ValueError("Its disk does not take new files.") from None
        logging.getLogger(__name__).warning(
            "A new network address for the relay was asked for on its own page."
        )
        return number

    def log(self):
        journal, rows = SELF["log"], []
        if journal is None:
            return rows
        for name in ("previous.log", "current.log"):
            with suppress(OSError):
                text = (journal.folder / name).read_text("utf-8", "replace")
                for line in text.splitlines()[-400:]:
                    with suppress(ValueError, KeyError, TypeError):
                        row = json.loads(line)
                        rows.append(
                            {
                                "t": int(row["t"]),
                                "l": str(row["l"]),
                                "m": str(row["m"])[:500],
                            }
                        )
        return rows[-300:]


async def run(host, folder, *, port=PORT, notify=lambda state: None, runtime=None):
    folder = Path(folder)
    if marker(folder, runtime).exists():
        notify("uninstalled")
        note(
            "connector.uninstalled",
            "This Stratum Relay was uninstalled from Stratum. Remove it from this host.",
        )
        return await stay_down(runtime)
    state = runtime.state if runtime is not None else None
    STATE["path"] = state
    told = notify

    def notify(word):
        LINK["state"] = word
        told(word)

    if WEB is not None and state is not None and getattr(runtime, "writable", False):
        # A proxy or address that somebody set on the relay's own page.
        spared("web", feed_serve.local_start, state)
    # Networks the hub sent last time replace the ones from the install.
    load_config()
    validate(host, os.getenv("MANAGEMENT_CIDRS", ""))
    spared("log", self_start, runtime, state)
    pending: dict[str, asyncio.Task] = {}
    delay = 1
    intake = None
    if site_receiver is not None and site_receiver.enabled():
        intake = site_receiver.Intake()
        intake.request_ports(CONFIG["ports"])
        await intake.start()
        tune_intake(intake)
    if state is not None and getattr(runtime, "writable", False):
        if box_health is not None:
            KEPT["box"] = box_health.Box(state)
        if log_spool is not None and intake is not None:
            KEPT["spool"] = log_spool.Keeper(
                log_spool.Spool(Path(state) / log_spool.FOLDER),
                intake,
                lambda: CONFIG["seal"],
            ).start()
    outer_ready(runtime)
    agents = await agent_listener(intake, runtime)
    edge = connector_link.Edge(permitted, device_trust)
    if RADIUS is not None:
        RADIUS.hear = edge.hear  # the server checks and answers accounting
    relayed = asyncio.create_task(relay_link(host, port, folder, state, edge))
    stopping = stop_quietly() if runtime is not None else []
    watch = LINK["watch"] = Watch()
    paging = None
    if WEB is not None and state is not None and getattr(runtime, "writable", False):
        paging = asyncio.create_task(
            WEB.keep(state, PageHost(host, folder, runtime, intake))
        )
    again = False
    ending = "The relay software stopped."
    try:
        while True:
            if watch.again:
                again = True
                ending = "The relay software starts again, as asked on its own page."
                break
            connected = asyncio.Event()
            # Set once the link has carried a few exchanges, not just opened.
            steady = asyncio.Event()
            quick = False
            PULSE["at"] = time.monotonic()
            # The certificate to present: a rotated one when there is one. A new
            # one whose TPM or key storage does not sign is dropped before use.
            with suppress(OSError):
                if await asyncio.to_thread(connector_link.drop_unusable, state):
                    note(
                        "connector.certificate.reverted",
                        "The new key could not be used. Using the previous one.",
                    )
            ident = connector_link.active_identity(folder, state)
            try:
                context = context_for(ident)
                await watch.over(
                    channel(
                        host,
                        port,
                        context,
                        folder,
                        pending,
                        connected,
                        notify,
                        runtime,
                        intake,
                        ident,
                        agents,
                        edge,
                        steady,
                    )
                )
            except Stalled:
                notify("retrying")
                note(
                    "connector.link.down",
                    "The link stopped moving and was started again.",
                    level=logging.ERROR,
                    error="Stalled",
                    retry_seconds=delay,
                )
            except Uninstalled:
                if runtime is not None:
                    # The running code reached the hub; never roll back to code without this path.
                    runtime.healthy()
                decommission(folder, runtime)
                notify("uninstalled")
                note(
                    "connector.uninstalled",
                    "Uninstalled from Stratum. The pairing is revoked. Remove this Stratum Relay from the host.",
                )
                break
            except StartAgain:
                again = True
                ending = (
                    "The relay software starts again, as asked on its own page."
                    if watch.again
                    else "The relay software starts again, as asked in Stratum."
                )
                break
            except Rotated:
                quick = True
            except ConnectionClosed as error:
                code = error.rcvd.code if error.rcvd else None
                if code == 1000 and steady.is_set():
                    # Session renewal: fresh keys, same certificate, no state change.
                    quick = True
                elif code == 1008 and revert_identity(state, connected):
                    quick = True
                else:
                    notify("rejected" if code == 1008 else "retrying")
                    note(
                        "connector.link.down",
                        "Hub closed the connection. Check the pairing and service status.",
                        code=code,
                    )
            except InvalidStatus as error:
                reason, text = refusal(error)
                notify("retrying")
                note(
                    "connector.link.blocked",
                    text,
                    level=logging.ERROR,
                    reason=reason,
                    retry_seconds=delay,
                )
            except (ssl.SSLCertVerificationError, TunnelRefused):
                notify("certificate")
                note(
                    "connector.link.certificate",
                    "Hub certificate verification failed. Check DNS, clock and CA.",
                    level=logging.ERROR,
                )
            except PermissionError:
                if revert_identity(state, connected):
                    quick = True
                else:
                    notify("rejected")
                    note(
                        "connector.link.down",
                        "The hub refused this Stratum Relay. Check the pairing in Sites, Stratum Relays.",
                    )
            except (
                OSError,
                WebSocketException,
                ValueError,
                TypeError,
                TimeoutError,
            ) as exc:
                notify("retrying")
                note(
                    "connector.link.down",
                    "Link unavailable. Check TCP 443, certificates and pairing. Retrying.",
                    error=type(exc).__name__,
                    retry_seconds=delay,
                )
            except Exception as exc:
                if runtime is not None and isinstance(exc, runtime.Restart):
                    # An update is ready: the launcher starts the new code.
                    ending = "The relay software starts again on another version."
                    raise
                notify("retrying")
                note(
                    "connector.link.down",
                    "The link stopped unexpectedly. Retrying.",
                    level=logging.ERROR,
                    error=type(exc).__name__,
                    retry_seconds=delay,
                )
            finally:
                if intake is not None:
                    intake.flight = 0  # what was under way goes again
                if task := pending.pop("guard", None):
                    task.cancel()
                    await asyncio.gather(task, return_exceptions=True)
            if quick:
                delay = 1
                await asyncio.sleep(0.2 + random.random() * 0.5)
                continue
            if steady.is_set():
                delay = 1
            # A link that opens and fails at once waits longer each time, like one
            # that does not open: a hub in trouble is not helped by every site
            # asking again each second.
            await asyncio.sleep(delay + random.random())
            delay = min(30, delay * 2)
    finally:
        watch.close()
        LINK["watch"] = None
        if paging is not None:
            paging.cancel()
            await asyncio.gather(paging, return_exceptions=True)
        if WEB is not None:
            WEB.close()
        relayed.cancel()
        await asyncio.gather(relayed, return_exceptions=True)
        if PROBER is not None:
            PROBER.close()
        if FLOWS is not None:
            FLOWS.close()
        if DECRYPTED is not None:
            DECRYPTED.configure(None)
        if WATCH is not None:
            WATCH.configure(None)
        if DECOYS is not None:
            DECOYS.close()
        if DNS is not None:
            DNS.close()
        if SYNTHETICS is not None:
            SYNTHETICS.close()
        if RADIUS is not None:
            RADIUS.close()
        if intake is not None:
            intake.close()
        if KEPT["spool"] is not None:
            await KEPT["spool"].close()
        KEPT.update(spool=None, box=None)
        if agents is not None:
            agents.close()
        for task in pending.values():
            task.cancel()
        await asyncio.gather(*pending.values(), return_exceptions=True)
        if stopping:
            ending = "The relay software was stopped by its computer: a restart, an update of the install, or somebody there."
        spared("log", self_stop, ending, runtime)
        if stopping:
            raise SystemExit(0)
    if again:
        start_again(runtime)


def start_again(runtime):
    """End this program in order; its service manager starts a new one."""
    if site_self.by_service():
        logging.shutdown()
        # An error code: systemd starts it again on failure only (see leave).
        os._exit(1)
    # Started by hand: nobody would start it again, so only the code is loaded anew.
    raise runtime.Restart()


def stop_quietly():
    """On SIGTERM (a restart of the service or the computer) run() ends in order, so
    that messages still in memory reach the disk. The list fills when that happens."""
    asked: list[bool] = []
    task = asyncio.current_task()

    def stop():
        asked.append(True)
        if task is not None:
            task.cancel()

    # Windows has no such signal, and only the main thread may take one.
    with suppress(NotImplementedError, RuntimeError, ValueError):
        asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, stop)
    return asked


def remember_listeners(runtime, intake):
    """What this version receives, for the check of the next one."""
    with suppress(OSError):
        (Path(runtime.state) / BEFORE).write_text(
            json.dumps(sorted(getattr(intake, "listening", {}))), encoding="utf-8"
        )


def lost_listeners(runtime, intake):
    """Kinds the version before an update listened for and this one does not."""
    if runtime.mode != "trial":
        return []
    try:
        before = json.loads((Path(runtime.state) / BEFORE).read_text("utf-8"))
        return sorted(set(before) - set(getattr(intake, "listening", {})))
    except (OSError, ValueError, TypeError):
        return []  # the version before did not say


def revert_identity(state, connected):
    """A rotated certificate the hub refused before it ever worked: use the last one."""
    if state is None or connected.is_set():
        return False
    try:
        reverted = connector_link.revert_identity(state)
    except OSError:
        return False
    if reverted:
        note(
            "connector.certificate.reverted",
            "The hub refused the new certificate. Using the previous one.",
        )
    return reverted


if __name__ == "__main__":
    try:
        import events

        events.setup("connector", database=False)
    except ImportError:
        logging.basicConfig(level=logging.WARNING)
        logging.getLogger(__name__).setLevel(logging.INFO)
    asyncio.run(
        run(
            os.getenv("CONNECTOR_HOST", ""),
            Path(os.getenv("CONNECTOR_TLS", "connector-secrets/site")),
        )
    )
